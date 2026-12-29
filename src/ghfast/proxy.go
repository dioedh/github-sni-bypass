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

// epHostKey 把「这个请求原本要访问哪个受管域」带进 Transport 的 DialContext。
// 端点字符串被 endpointFor 定成了第一条 IP，DialContext 只看得到 IP，
// 首选连不上时就找不到同域的其他候选（换族要用它）。
type epHostKey struct{}

func (r endpointRT) RoundTrip(req *http.Request) (*http.Response, error) {
	// 照 上游实现 的 OnRequest：一次请求首先对着一个上游端点连。
	// 但「这个端点能不能用」不能只看 TCP 握手成不成——蜂窝网络上最常见的是 TCP 通、
	// 到 TLS/响应头阶段被对端直接 reset（实测 IPv6 整族都是连上即 reset），
	// 只按 dial 成败换候选会把这种情况整批漏过去，首屏 CSS 全灭、页面乱序。
	// 所以判据放在整个请求上：读响应头之前任一步失败，就在本次请求内换下一条候选，
	// 最多 upCandidates 条，跨族也换。候选不落盘、不跨请求。
	eps := r.e.candidateEndpoints(req)
	var lastErr error
	for i, ep := range eps {
		rq := req
		if i > 0 {
			rq = req.Clone(req.Context())
			rq.URL.Host = ep
			rq.Host = req.Host
		}
		resp, err := r.e.transportForEndpoint(ep).RoundTrip(rq)
		if err == nil {
			if i > 0 {
				r.e.logf("上游 %s 换成 %s 后成功", eps[0], ep)
			}
			return resp, nil
		}
		lastErr = err
		if !retryableReq(req, err) || i+1 >= len(eps) {
			break
		}
		r.e.logf("上游 %s 请求失败（%v），换 %s", ep, err, eps[i+1])
	}
	return nil, lastErr
}

// candidateEndpoints 给出这次请求可以依次尝试的端点：第一条是 endpointFor 定下的首选
// （照 `?.First()`），后面按解析顺序补同域其它地址。结果按「域|端口」缓存一秒，
// 避免整页资源各查一次 DNS。
func (e *engine) candidateEndpoints(req *http.Request) []string {
	first := req.URL.Host
	h, _ := req.Context().Value(epHostKey{}).(string)
	if h == "" {
		return []string{first}
	}
	return e.candidateEndpointsFor(h, first)
}

// candidateEndpointsFor 按域名与首选端点算候选。规则只有一条硬要求：
// **候选里必须有另一族的一条**。双网下最常见的就是一族整族被对端 reset
// （实测蜂窝：IPv6 能连上就秒 reset），而同族地址往往有 4 个、把名额全占满，
// 光按解析顺序往里填，换族永远换不过去——2026-12-29 流量下首屏 CSS 全灭就是撞在这。
// 首选成的那条永远是第一条，WiFi 下第一条就成，行为与之前完全一致。
func (e *engine) candidateEndpointsFor(h, first string) []string {
	_, port, err := net.SplitHostPort(first)
	if err != nil {
		port = "443"
	}
	key := h + "|" + port

	e.epMu.Lock()
	if ent, ok := e.candCache[key]; ok && time.Now().Before(ent.exp) {
		out := make([]string, 0, len(ent.eps)+1)
		out = append(out, first)
		out = append(out, ent.eps...)
		e.epMu.Unlock()
		return out
	}
	e.epMu.Unlock()

	// 首选在哪个族：另一族就是「跨族」要优先占位的那一边。
	firstIsV6 := true
	if fh, _, err := net.SplitHostPort(first); err == nil {
		if p := net.ParseIP(fh); p != nil && p.To4() != nil {
			firstIsV6 = false
		}
	}
	var v6, v4 []string
	seen := map[string]bool{first: true}
	for _, ip := range e.lookupHost(h) {
		p := net.ParseIP(ip)
		if p == nil || p.IsLoopback() || p.IsPrivate() || p.IsUnspecified() {
			continue
		}
		cand := net.JoinHostPort(ip, port)
		if seen[cand] {
			continue
		}
		seen[cand] = true
		if p.To4() == nil {
			v6 = append(v6, cand)
		} else {
			v4 = append(v4, cand)
		}
	}
	same, other := v6, v4
	if !firstIsV6 {
		same, other = v4, v6
	}

	// 另一族先给两条余地，再用同族补满；总数不超过 upCandidates（含首选）。
	var extra []string
	for _, c := range other {
		if len(extra)+1 >= upCandidates-1 {
			break
		}
		extra = append(extra, c)
	}
	if len(other) > 0 && len(extra) == 0 {
		extra = append(extra, other[0])
	}
	for _, c := range same {
		if len(extra)+1 >= upCandidates {
			break
		}
		extra = append(extra, c)
	}

	e.epMu.Lock()
	e.candCache[key] = candEntry{eps: extra, exp: time.Now().Add(endpointTTL)}
	e.epMu.Unlock()

	out := make([]string, 0, len(extra)+1)
	out = append(out, first)
	return append(out, extra...)
}

// retryableReq 只放行「整请求可重放」的请求：GET/HEAD 且没有 body。
// POST/PUT 之类重试会有副作用（用户点了 star、发了评论），宁可失败一次也不重复提交。
func retryableReq(req *http.Request, err error) bool {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		return false
	}
	if req.Body != nil && req.Body != http.NoBody {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if strings.Contains(err.Error(), "context canceled") {
		return false
	}
	return true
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
	// 下载域（objects / release-assets）走镜像站代取：资源 URL 留在原域，
	// 字节由本进程从镜像站取回后回吐（照 上一代版本 的 RS_MIRROR_HARD）。
	// 镜像这条路失败就落回下面的直连反代，不阻断。
	if e.isMirrorHost(host) && e.serveMirror(w, r, host) {
		return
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
		ep, _ := e.endpointFor(host)
		req.URL.Scheme = "https"
		req.URL.Host = ep
		req.Host = host
		// 把原域名带下去：首选端点连不上时，DialContext 要按这个域再取候选。
		*req = *req.WithContext(context.WithValue(req.Context(), epHostKey{}, host))
		// 去掉反代痕迹：GitHub 用 Host 路由，不需要 X-Forwarded-*。
		req.Header.Del("X-Forwarded-For")
		req.Header.Del("X-Forwarded-Host")
		req.Header.Del("X-Forwarded-Proto")
	}
}

// endpointFor 返回该域在连接池里使用的上游端点 "ip:port" 与上游 SNI。
// 缓存按**云端条目**（addr|port|sni）而不是按域名：同一组里的十几个域名共用一次解析结果，
// 才不会出现「同组域名各解析到一个不同 IP、各建一条池」的情况（实测：4 个 IP 各建十来条连接）。
func (e *engine) endpointFor(host string) (string, string) {
	up, hasCloud := e.cloudFor(host)
	ckey := net.JoinHostPort(host, "443") + "|" + host
	if hasCloud && up.addr != "" {
		port := up.port
		if port <= 0 {
			port = 443
		}
		ckey = up.addr + "|" + itoa(port) + "|" + up.sni
	}

	e.epMu.Lock()
	if ent, ok := e.epCache[ckey]; ok && time.Now().Before(ent.exp) {
		e.epMu.Unlock()
		return ent.ep, ent.sni
	}
	e.epMu.Unlock()

	ep, sni := net.JoinHostPort(host, "443"), host
	if hasCloud && up.addr != "" {
		port := up.port
		if port <= 0 {
			port = 443
		}
		addr := up.addr
		// 云端给的是转发域名（ForwardDomainName）：照 上游实现 GetReverseProxyIp 解析，
		// 解析结果按原顺序取第一条（Implementation_DnsAnalysisServiceImpl 的 `?.First()`）。
		if net.ParseIP(addr) == nil {
			if ips := e.lookupHost(addr); len(ips) > 0 {
				addr = ips[0]
			} else if ips := e.lookupHost(host); len(ips) > 0 {
				addr = ips[0]
			} else {
				addr = host
			}
		}
		ep, sni = net.JoinHostPort(addr, itoa(port)), up.sni
	}

	e.epMu.Lock()
	e.epCache[ckey] = epEntry{ep: ep, sni: sni, exp: time.Now().Add(endpointTTL)}
	e.epSni[ep] = sni
	e.epMu.Unlock()
	return ep, sni
}

// transportForEndpoint 每个上游端点一份 Transport＝一份连接池。
// 同一端点的所有受管域共用它，这就是 Titanium 连接池的粒度。
func (e *engine) transportForEndpoint(ep string) *http.Transport {
	e.proxyMu.Lock()
	defer e.proxyMu.Unlock()
	if t, ok := e.transports[ep]; ok {
		return t
	}
	epHost, epPort, err := net.SplitHostPort(ep)
	if err != nil {
		epHost, epPort = ep, "443"
	}
	e.epMu.Lock()
	sni := e.epSni[ep]
	e.epMu.Unlock()

	t := &http.Transport{
		// 用 DialContext 而不是 DialTLSContext：TLS 交给 Transport 自己握手，
		// 这样 Go 才会按 ALPN 启用 h2 多路复用。自定义 DialTLSContext 时 Transport
		// 会把连接当 h1.1 用（实测：103 个资源建了 48 条连接，不是 1 条）。
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// 首选端点是 endpointFor 定下的第一条地址（照 `?.First()`）。
			// 首选连不上时在同一次请求内按候选顺序换下一条，换族也换（候选算法见
			// candidateEndpointsFor：另一族必须占一条）。候选只在本次请求内用，不落盘、不跨请求。
			self := net.JoinHostPort(epHost, epPort)
			cands := []string{self}
			if h, ok := ctx.Value(epHostKey{}).(string); ok {
				cands = e.candidateEndpointsFor(h, self)
			}
			var lastErr error
			for _, cand := range cands {
				ip, cport, err := net.SplitHostPort(cand)
				if err != nil {
					continue
				}
				d := net.Dialer{Timeout: upConnTimeout}
				c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, cport))
				if err == nil {
					if cand != self {
						e.logf("上游 %s 首选 %s 连不上，换 %s", ep, self, cand)
					}
					return c, nil
				}
				lastErr = err
				e.logf("上游连不上 %s @ %s：%v", ep, cand, err)
			}
			return nil, lastErr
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
	e.transports[ep] = t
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
