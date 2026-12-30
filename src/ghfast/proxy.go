package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"strings"
	"time"
)

// startHTTPS 在 addr 上起一个 h2/http1.1 反代服务。证书照原样由 e.getCert 现签（受管域校验不变）。
func (e *engine) startHTTPS(network, addr string) error {
	ln, err := net.Listen(network, addr)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler: e,
		TLSConfig: &tls.Config{
			GetCertificate: e.getCert,
			MinVersion:     tls.VersionTLS12,
		},
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          log.New(engLogWriter{e}, "", 0),
	}
	e.logf("监听 %s（http 反代）", addr)
	go func() {
		if err := srv.ServeTLS(ln, "", ""); err != nil && err != http.ErrServerClosed {
			e.logf("%s 服务退出：%v", addr, err)
		}
	}()
	return nil
}

// ---------------------------------------------------------------- HTTP 反代层 ----
//
// 这一层是 上游实现 `EnableConnectionPool = true`（HttpProxyServiceImpl.cs:97）的搬法。
//
// 之前的实现是 TLS 字节直通：一条客户端连接 ↔ 一条上游连接，引擎不理解 HTTP 请求边界，
// 请求什么时候结束、连接能不能还回去都不知道，池化无从谈起。
//
// 换成反向代理后，池的粒度必须和 Titanium 一致：**按 UpStreamEndPoint（IP:Port）**。
// 云端把 15 个 `*.githubusercontent.com` 指向同一个 23.235.37.133，Titanium 的池只建
// 一条到该端点的连接；若按域名分池（本模块 1.2.3 及以前），就是 15 条连接各自对着
// 这个间歇不通的 IP 握手，把浏览器的并发槽位全部占死——2026-12-29 18:51 实测就是这样
// 出现的「先无样式、几秒后正常」。
// 所以这里：Director 把 URL.Host 改写成上游端点、Host 头保留原域名，Transport 按端点
// 缓存共享，同一端点的所有域共用一条连接（h2 下多路复用整页资源）。

type engLogWriter struct{ e *engine }

func (w engLogWriter) Write(p []byte) (int, error) {
	w.e.logf("http: %s", strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

// endpointRT 按当前上游端点选 Transport，让同一端点的多个域名落在同一个连接池里。
type endpointRT struct{ e *engine }

func (r endpointRT) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host == "" {
		// 这次一条都没实测出来：直接回错，让 ErrorHandler 立刻 502。
		// 绝不能退化成"用域名连"——那会经系统解析连回本机 443 自己，
		// 变成 http2 等响应头挂死（2026-12-30 实测 github.io 就是这个死法，6 秒白等）。
		return nil, errors.New("实测没选出可用上游")
	}
	// SNI 跟着域名走：req.Host 是保留下来的原始域名，用它取该域自己的 SNI，
	// 不能按端点取（同端点被多域共用时会串，见 endpointFor 注释）。
	host := strings.ToLower(strings.TrimSuffix(req.Host, "."))
	// 首字节对冲只对无请求体的方法：GET/HEAD 天然幂等，重发一份不产生副作用。
	// 目的就是砍掉"TCP 通、HTTP 静默"这种僵尸地址带来的等满 5 秒才换人的白屏。
	if (req.Method == http.MethodGet || req.Method == http.MethodHead) && r.e.online() {
		return r.roundTripHedged(req, host)
	}
	return r.roundTripOnce(req, host)
}

// roundTripOnce 是「发一次 → 真取不回就当场重测换人再发一次」的原始路径。
func (r endpointRT) roundTripOnce(req *http.Request, host string) (*http.Response, error) {
	resp, err := r.e.transportForEndpoint(req.URL.Host, host).RoundTrip(req)
	if err == nil {
		return resp, nil
	}
	// 这条上游真取不回内容了（响应头超时 / 连接被重置 / 正文提前断）：作废它，
	// 用这次的真实请求路径当场重测换人，再发一次。这就是"现测现用"：
	// 上游只在上一条真能取回内容时被复用，一旦取不回就换，不留到下一次。
	// 只重试一次、只对无请求体的方法，避免把带 body 的请求重放。
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		return nil, err
	}
	if errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "context canceled") || req.Context().Err() != nil {
		return nil, err // 客户端自己走了，不是上游的错，不重测
	}
	addr, _ := r.e.rematerialize(host, req.URL.Path)
	if addr == "" {
		// 这个域刚被重测过（5 秒防抖），说明换人已经在别处完成或正在进行。
		// 先挂到正在进行的那一轮上等结果（有界），别让同批并发请求各自 502；
		// 没有正在测的才只读缓存，缓存里空就快速失败，不让每个请求各测一遍。
		if addr = r.e.joinProbe(host, 3*time.Second); addr == "" {
			if addr, _ = r.e.cachedUpstream(host); addr == "" {
				return nil, err
			}
		}
	}
	req.URL.Host = net.JoinHostPort(addr, "443")
	return r.e.transportForEndpoint(req.URL.Host, host).RoundTrip(req)
}

// roundTripHedged 是首字节对冲：请求发出 1 秒还没拿到响应头，就向另一条候选并行发同一请求，
// 先到者胜、另一条取消。用户 2026-12-30 拍定阈值 1 秒、每域并行上限 2 条。
func (r endpointRT) roundTripHedged(req *http.Request, host string) (*http.Response, error) {
	// 同一域并发对冲闸：首屏几十个资源同时慢下来时，不加这道闸就是请求整体翻倍。
	if !r.e.hedgeAcquire(host) {
		return r.roundTripOnce(req, host)
	}
	defer r.e.hedgeRelease(host)

	ctx := req.Context()
	type out struct {
		resp *http.Response
		err  error
		alt  bool
	}
	ch := make(chan out, 2)

	// 第一份：走当前缓存端点，立刻发（内部含失败即重测换人）。
	gen1 := req.Clone(ctx)
	go func() {
		resp, err := r.roundTripOnce(gen1, host)
		ch <- out{resp: resp, err: err}
	}()

	timer := time.NewTimer(hedgeDelay)
	defer timer.Stop()
	select {
	case first := <-ch:
		return first.resp, first.err
	case <-timer.C:
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	curIP := req.URL.Host
	if h, _, err := net.SplitHostPort(curIP); err == nil {
		curIP = h
	}
	altIP, _ := r.e.pickAlternate(host, curIP)
	if altIP == "" {
		// 没有第二条候选：退回等第一份，不做无意义的翻倍。
		first := <-ch
		return first.resp, first.err
	}

	altCtx, altCancel := context.WithCancel(ctx)
	defer altCancel()
	gen2 := req.Clone(altCtx)
	gen2.Body = nil
	gen2.URL.Host = net.JoinHostPort(altIP, "443")
	r.e.logf("对冲：%s 首字节 1 秒未到，并行改试 %s", host, altIP)
	go func() {
		resp, err := r.e.transportForEndpoint(gen2.URL.Host, host).RoundTrip(gen2)
		ch <- out{resp: resp, err: err, alt: true}
	}()

	remaining, lastErr := 2, error(nil)
	for remaining > 0 {
		select {
		case x := <-ch:
			remaining--
			if x.resp != nil {
				altCancel()
				if x.alt {
					r.e.logf("对冲：%s 由备选 %s 胜出", host, altIP)
				}
				// 落败的那份若稍后才返回，把它的正文关掉，避免连接泄漏。
				go func() {
					select {
					case y := <-ch:
						if y.resp != nil {
							y.resp.Body.Close()
						}
					case <-time.After(5 * time.Second):
					}
				}()
				return x.resp, nil
			}
			lastErr = x.err
			if x.alt {
				// 备选也取不回：后台把这个域立刻重测一遍，别让缓存里留着慢地址。
				go r.e.rematerializeAsync(host, req.URL.Path)
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return nil, lastErr
}

// ServeHTTP 是 443 的入口（http.Server 的 Handler）。
func (e *engine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		http.Error(w, "no host", http.StatusBadRequest)
		return
	}
	// 照 上游实现的 TryGetDomainConfig：只服务清单里的域名，不做开放代理。
	if !e.managed(host) {
		e.logf("未受管域名 %q，拒绝服务", host)
		http.Error(w, "not managed", http.StatusNotImplemented)
		return
	}
	if e.modeRelay() {
		http.Error(w, "relay mode", http.StatusNotImplemented)
		return
	}
	// 下载域（objects / release-assets）两条腿互为备用：
	//   镜像开 → 先走镜像站代取，镜像失败（站不可达 / 3xx 指向站外）就落直连；
	//   直连模式下 → 先走直连，拿不到可用上游时由 ErrorHandler 回镜像。
	// 两条腿各有一次机会，靠 mirrorTriedKey 标记避免来回打转。
	// 资源 URL 留在原域、字节由本进程取回后回吐（照 上一代版本 的 RS_MIRROR_HARD）。
	if e.isDownloadHost(host) && e.mirrorEnabled() {
		if e.serveMirror(w, r, host) {
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), mirrorTriedKey{}, true))
	}
	e.proxyFor(host).ServeHTTP(w, r)
}

func (e *engine) modeRelay() bool {
	v := strings.TrimSpace(os.Getenv("GHRP_MODE"))
	if v == "" {
		return false // 默认走 HTTP 反代（带连接池）
	}
	return strings.EqualFold(v, "relay")
}

// proxyFor 每个受管域一个 ReverseProxy（Director 用得到域名），但 Transport 按上游端点共享。
func (e *engine) proxyFor(host string) *httputil.ReverseProxy {
	e.proxyMu.Lock()
	defer e.proxyMu.Unlock()
	if p, ok := e.proxies[host]; ok {
		return p
	}
	p := &httputil.ReverseProxy{
		Director:      e.proxyDirector(host),
		Transport:     endpointRT{e},
		ErrorLog:      log.New(engLogWriter{e}, "", 0),
		FlushInterval: 100 * time.Millisecond,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			// 下载域的另一条腿：直连没拿到可用上游（或真取不回内容）时，改用镜像站代取。
			// 这里用 mirrorFallbackOn（不看 mirror.mode）：手动选 direct 只是「直连先走」，
			// 兜底这条腿必须还在，否则该请求只能 502。
			// 镜像已经在入口那条腿试过就不再回，避免两边来回打转。
			if e.isDownloadHost(host) && e.mirrorFallbackOn() {
				if v, _ := r.Context().Value(mirrorTriedKey{}).(bool); !v {
					if e.serveMirror(w, r, host) {
						return
					}
				}
			}
			// 浏览器自己取消的请求不是故障（Firefox 的 collector 上报之类），
			// 照 上游实现 不逐条记日志：一页能刷上万行，把整机 IO 拖慢。
			if err != nil && !errors.Is(err, context.Canceled) && !strings.Contains(err.Error(), "context canceled") {
				e.logf("反代失败 %s%s：%v", host, r.URL.Path, err)
			}
			w.WriteHeader(http.StatusBadGateway)
		},
	}
	e.proxies[host] = p
	return p
}

func (e *engine) proxyDirector(host string) func(*http.Request) {
	return func(req *http.Request) {
		// URL.Host 用上游端点，这样 Transport 的池 key 就是「IP:Port」，
		// 与 Titanium 的 UpStreamEndPoint 同粒度；Host 头保留原域名，GitHub 按它路由。
		ep, _ := e.endpointFor(host, req.URL.Path)
		req.URL.Scheme = "https"
		req.URL.Host = ep
		req.Host = host
		// 去掉反代痕迹：GitHub 用 Host 路由，不需要 X-Forwarded-*。
		req.Header.Del("X-Forwarded-For")
		req.Header.Del("X-Forwarded-Host")
		req.Header.Del("X-Forwarded-Proto")
	}
}

// endpointFor 返回该域这次要连的上游端点 "ip:443" 与连它时的 SNI。
//
// 没有表：第一次访问该域时现场实测一条（官方网段 / 该域在 53 上的解析，并发连打，首通即用），
// 之后直接复用缓存，不再在请求路径上做 TCP 探测；缓存地址真取不回内容才作废换人。
// 不落盘、不预扫、不建候选池。
func (e *engine) endpointFor(host, path string) (string, string) {
	if ip, sni := e.liveUpstream(host, path); ip != "" {
		ep := net.JoinHostPort(ip, "443")
		e.epMu.Lock()
		// 键必须带域名：同一个 Fastly 端点（185.199.108.0/22）会被 githubassets、
		// github.io 等多个域共用，只按端点存 SNI 会让后写的域顶掉前一个域的 SNI，
		// 拿错 SNI 连边缘就收不到响应头（2026-12-30 实测：githubassets 整批 http2 头超时）。
		e.epSni[ep+"|"+host] = sni
		e.epMu.Unlock()
		return ep, sni
	}
	// 这次一条都没测出来：返回空端点，由 endpointRT 直接判失败（快速 502）。
	// 以前的写法是回落到"用域名连"，结果连回本机自己把请求挂死，已废弃。
	return "", ""
}

// transportForEndpoint 每个上游端点一份 Transport＝一份连接池。
// 同一端点的所有受管域共用它，这就是 Titanium 连接池的粒度。
func (e *engine) transportForEndpoint(ep, host string) *http.Transport {
	e.epMu.Lock()
	sni := e.epSni[ep+"|"+host]
	e.epMu.Unlock()
	// 缓存的键必须带上 SNI：同一 IP 可能被两个域用不同的 SNI 命中
	// （github.com 用空 SNI、gist.github.com 用 github.com 当 SNI），
	// 只按端点缓存会让后建的 Transport 顶掉先建的那个，两个域互相串。
	key := ep + "|" + sni
	e.proxyMu.Lock()
	defer e.proxyMu.Unlock()
	if t, ok := e.transports[key]; ok {
		return t
	}
	epHost, epPort, err := net.SplitHostPort(ep)
	if err != nil {
		epHost, epPort = ep, "443"
	}

	t := &http.Transport{
		// 用 DialContext 而不是 DialTLSContext：TLS 交给 Transport 自己握手，
		// 这样 Go 才会按 ALPN 启用 h2 多路复用。自定义 DialTLSContext 时 Transport
		// 会把连接当 h1.1 用（实测：103 个资源建了 48 条连接，不是 1 条）。
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := net.Dialer{Timeout: upConnTimeout}
			c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(epHost, epPort))
			if err != nil {
				e.logf("上游连不上 %s：%v", ep, err)
				return nil, err
			}
			return c, nil
		},
		TLSClientConfig: &tls.Config{
			// 照 HttpProxyServiceImpl:268-284：连上游时改写或删除 ClientHello 的 server_name。
			ServerName:         sni,
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true,
			NextProtos:         upstreamALPN(),
		},
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 8 * time.Second,
		// 上游实现 客户端源码一处超时都没设，超时全在 Titanium 库默认：建连 5000ms、socket 读 100s。
		// Go 的 Transport 没有"每次读超时"，只有"响应头总超时"，不设就是无限等（比 Titanium 的 100s 还差）。
		// 因此这里取它库里的建连超时值 5 秒，只在上游已连上却不回响应头时生效。
		ResponseHeaderTimeout: 5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	e.transports[key] = t
	return t
}

// itoa 避免为了一个整数再引 strconv 到本文件。
func itoa(n int) string {
	if n <= 0 {
		return "443"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
