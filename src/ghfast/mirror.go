// 下载域镜像：objects / release-assets / codeload / raw 四个域先交给镜像站代取。
//
// 本段是从旧件（/data 旧模块 v6.2.4 的 ghrp/mirror.go）整体搬过来的对接链路，
// 只删掉了与手机无关的部分，机制一条没改：
//   - http.Transport 连接池 + h2 多路复用，不再每条请求重新握手；
//   - 站级 Transport 以「站名 + 本轮 IP 列表」为 key，IP 换了就关掉旧池；
//   - DialContext 对同站多个边缘并行竞速，谁快用谁，死的那条只在本次请求内被淘汰；
//   - 同站 3xx 最多跟 3 跳，跨站一律不跟——GitHub 的 CSP 只认原域，甩到镜像域会被拒绝执行；
//   - 硬镜像域（本模块四个：三个下载域加 raw）镜像回 4xx/5xx 就是最终答案，回落直连只会白等超时；
//   - 指纹资源（内容寻址）由镜像站降级成的 60 秒缓存提升为一年 immutable，
//     浏览器本地命中后 0 请求，页面子页不再反复重取同一批 chunk。
//
// 代取的意义在于资源 URL 全程留在原域：镜像站只是「本机替客户端去取字节」的一条腿，
// 不做 302 跳转。镜像腿失败落回直连，直连再拿不到可用上游才失败。
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// 镜像腿的时间档与上游同一口径，不为镜像单独放宽。
	headerSlowMirror = 10 * time.Second
	dialPerIPMirror  = 5 * time.Second
)

// errNoMirrorRoots 根池为空时不连镜像站：宁可直接回落直连，也不在无校验的情况下传字节。
var errNoMirrorRoots = errStr("镜像根池为空（<state>/ca/store 没有可用 PEM）")

// errMirrorMiss 表示这条镜像路本次没给合格响应（不是镜像坏了，只是这次不走它）。
var errMirrorMiss = errStr("镜像未提供合格响应")

// mirrorUps 按「站名|IP 列表」缓存出站 Transport，连接池跨请求复用。
var (
	mirrorUpsMu sync.Mutex
	mirrorUps   = map[string]*http.Transport{}
)

// mirrorHard 判断一个域是否固定先走镜像。
func mirrorHard(host string) bool {
	for _, d := range conff.mirrorHard {
		if d == host {
			return true
		}
	}
	return false
}

// mirrorStations 返回可用的镜像站候选：配置里写的主站排第一。
func mirrorStations() []string {
	s := strings.TrimSpace(conff.mirrorStation)
	if s == "" {
		return nil
	}
	return []string{s}
}

// mirrorTransport 取连镜像站的出站 Transport（按站缓存，连接池跨请求复用）。
// 每次请求都新建 Transport 会把 TLS 握手与连接池全部丢掉，几十个静态资源就是几十次握手。
func mirrorTransport(station string, ips []string) *http.Transport {
	// key 必须带上这一轮的 IP 列表。旧写法只按 station 做 key，transport 里
	// 捕获的是创建那一刻的 ips 切片——刷新后哪怕拿到新地址，命中旧 key 也只会
	// 继续往那批旧 IP 上 dial。
	key := "mirror|" + station + "|" + strings.Join(ips, ",")
	mirrorUpsMu.Lock()
	defer mirrorUpsMu.Unlock()
	if tr, ok := mirrorUps[key]; ok {
		return tr
	}
	// 同站换了 IP 列表：先关掉并摘除旧条目，否则按站名累积的 transport 会一直挂在 map 里。
	oldPrefix := "mirror|" + station + "|"
	for k, v := range mirrorUps {
		if k != key && strings.HasPrefix(k, oldPrefix) {
			v.CloseIdleConnections()
			delete(mirrorUps, k)
		}
	}
	tr := &http.Transport{
		// 镜像站挂在 Cloudflare 后面，h2 多路复用能让几十个资源共用一个连接。
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     90 * time.Second,
		// 半死不活的镜像站（TCP 通、一个字节不回）不能让请求一直挂着：
		// 握手与响应头都设上限，与上游同一档。
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: headerSlowMirror,
		// 原始压缩体透传，避免本进程解压再压（大 JS 解压一次多花几十毫秒）。
		DisableCompression: true,
		TLSClientConfig: &tls.Config{
			ServerName: station,
			RootCAs:    stationRootsPool(),
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"h2", "http/1.1"},
		},
		// 并行竞速拨号：池里/解析出的多个地址是同一个镜像站的不同边缘，
		// 本就该同时打、谁快用谁。按串行试的话，撞上一条连不通的边缘就要白等 5 秒。
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			n := len(ips)
			if n == 0 {
				return nil, &net.OpError{Op: "dial", Net: network, Err: errNoMirror}
			}
			type dialRes struct {
				c   net.Conn
				err error
			}
			ch := make(chan dialRes, n)
			dctx, cancel := context.WithCancel(ctx)
			defer cancel()
			for i := 0; i < n; i++ {
				go func(ip string) {
					d := net.Dialer{Timeout: dialPerIPMirror}
					c, err := d.DialContext(dctx, "tcp", net.JoinHostPort(ip, "443"))
					ch <- dialRes{c: c, err: err}
				}(ips[i])
			}
			var firstErr error
			for i := 0; i < n; i++ {
				r := <-ch
				if r.err == nil {
					cancel()
					// 收掉其余还在路上的结果：连上的必须关，否则句柄外泄。
					go func(rest int) {
						for j := 0; j < rest; j++ {
							if rr := <-ch; rr.c != nil {
								rr.c.Close()
							}
						}
					}(n - i - 1)
					return r.c, nil
				}
				if firstErr == nil {
					firstErr = r.err
				}
			}
			return nil, firstErr
		},
	}
	mirrorUps[key] = tr
	return tr
}

// mirrorFetch 把这条请求打到镜像站、拿到一个合格响应头，不碰回吐。
// 返回错误表示镜像腿本次没成，调用方接着走直连。
func mirrorFetch(req *http.Request, host, station string, ips []string) (*http.Response, error) {
	// 必须在副本上改写目标：失败回落直连时不能带着镜像站的 Host/SNI
	// 去连原域候选 IP（那会报 certificate is valid for *.githubusercontent.com, not gh-proxy.com），
	// 直连那条路就整条作废了。
	m := req.Clone(req.Context())
	raw := req.URL.EscapedPath()
	if raw == "" {
		raw = "/"
	}
	// 镜像站的寻址形式是「站名 + /https://原域 + 原路径」，签名参数留在 query 里原样不动。
	m.URL.Scheme = "https"
	m.URL.Host = station
	m.Host = station
	m.URL.Path = "/https://" + host + req.URL.Path
	if raw != req.URL.Path {
		m.URL.RawPath = "/https://" + host + raw
	} else {
		m.URL.RawPath = ""
	}

	tr := mirrorTransport(station, ips)
	resp, err := tr.RoundTrip(m)
	if err != nil {
		logf("镜像取回失败 host=%s station=%s: %v", host, station, err)
		return nil, err
	}
	// 镜像站对少数路径会回 3xx（把对象转到自己的另一条路径）。这个 3xx 不能原样交给浏览器：
	// Location 一旦指向镜像域，浏览器按 CSP 会直接拒绝。只跟同站，最多 3 跳；跨站一律不跟。
	for hop := 0; hop < 3 && resp.StatusCode >= 300 && resp.StatusCode < 400; hop++ {
		loc := resp.Header.Get("Location")
		resp.Body.Close()
		if loc == "" {
			logf("镜像 3xx 无 Location，放弃镜像 host=%s station=%s", host, station)
			return nil, errMirrorMiss
		}
		nu, perr := m.URL.Parse(loc)
		if perr != nil || !strings.EqualFold(nu.Host, station) {
			logf("镜像 3xx 指向站外，不跟（走直连）host=%s loc=%q", host, loc)
			return nil, errMirrorMiss
		}
		nr := m.Clone(m.Context())
		nr.URL = nu
		nr.Host = nu.Host
		resp, err = tr.RoundTrip(nr)
		if err != nil {
			logf("镜像跟随 3xx 失败 host=%s loc=%q: %v", host, loc, err)
			return nil, err
		}
	}

	// 镜像回 4xx/5xx：硬镜像域（三个下载域）直连本来也拿不到字节，镜像就是唯一上游，
	// 4xx/5xx 直接透传，回落直连只会白等超时（现场：objects 根路径镜像回 404 →
	// 回落直连 → 12s 超时，而正确行为是 404 秒回）。
	if resp.StatusCode >= 400 {
		if mirrorHard(host) {
			return resp, nil
		}
		code := resp.StatusCode
		resp.Body.Close()
		logf("镜像回 %d，走直连 host=%s station=%s", code, host, station)
		return nil, errMirrorMiss
	}
	return resp, nil
}

// serveMirror 用镜像站代取一个请求。成功返回 nil 表示已把响应写回客户端；
// 返回错误表示镜像腿没成，调用方接着走直连。
// host 必须是这次请求的真实主机名（SNI），不是清单里的规则表达式：
// *.githubusercontent.com 这类通配规则拿去拼镜像 URL 会拼出
// https://<站>/https://*.githubusercontent.com/...，镜像站回 404；
// 硬镜像域的 4xx 透传判据也一样判不中（2027-01-01 现场就是这么白等 12 秒的）。
func serveMirror(w io.Writer, r *domainRule, host string, req *http.Request) error {
	stations := mirrorStations()
	if len(stations) == 0 {
		return errNoMirror
	}
	if stationRootsPool() == nil {
		logf("镜像：%s 跳过（%v）", host, errNoMirrorRoots)
		return errNoMirrorRoots
	}
	var lastErr error = errNoMirror
	for _, st := range stations {
		ips := resolveStation(st)
		if len(ips) == 0 {
			logf("镜像站 %s 解析不到地址（系统解析器与 53 接管者都没给答案）", st)
			lastErr = errNoMirror
			continue
		}
		resp, err := mirrorFetch(req, host, st, ips)
		if err != nil {
			lastErr = err
			continue
		}
		// 指纹资源（文件名末段就是内容哈希）本该长缓存，但经镜像站代取后被降级成
		// `public, max-age=60`，60 秒后浏览器必须回源再验一遍——同一个 chunk 反复重下，
		// 表现就是子页一直转圈。文件名与内容绑定、内容永不变，这里提升为一年 + immutable。
		if isFingerprinted(req.URL.Path) {
			resp.Header.Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		t0 := time.Now()
		cw := &countWriter{w: w}
		werr := writeUpstreamResp(cw, resp, noBodyResp(req, resp))
		resp.Body.Close()
		if werr != nil {
			logf("镜像回吐中断 host=%s station=%s 已发 %d 字节: %v", host, st, cw.n, werr)
			return werr
		}
		logf("镜像代取 %s%s via %s -> %d %d 字节 %.0fms", host, req.URL.RequestURI(), st, resp.StatusCode, cw.n, float64(time.Since(t0).Microseconds())/1000)
		return nil
	}
	return lastErr
}

// assetExt 是构建产物的扩展名。/assets/ 下的文件全部由打包器产出，内容寻址。
var assetExt = []string{
	".js", ".mjs", ".css", ".woff", ".woff2", ".ttf", ".otf",
	".svg", ".png", ".webp", ".jpg", ".gif", ".json", ".map",
}

func hasAssetExt(base string) bool {
	lb := strings.ToLower(base)
	for _, e := range assetExt {
		if strings.HasSuffix(lb, e) {
			return true
		}
	}
	return false
}

func isFingerprinted(p string) bool {
	base := p
	if i := strings.LastIndexByte(base, '/'); i >= 0 {
		base = base[i+1:]
	}
	// 判据一（不依赖命名格式）：构建产物目录 /assets/ 下的静态文件。
	// 打包器产物一律落在 assets/，内容一变文件名就变、同名内容永不变，这是
	// 「内容寻址」这件事本身，不是对某种命名的猜测。
	if strings.HasPrefix(p, "/assets/") && hasAssetExt(base) {
		return true
	}
	dot := strings.LastIndexByte(base, '.')
	if dot <= 0 {
		return false
	}
	stem := base[:dot]
	dash := strings.LastIndexByte(stem, '-')
	if dash < 0 || dash == len(stem)-1 {
		return false
	}
	h := stem[dash+1:]
	if len(h) < 8 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

// resolveStation 解析镜像站自身的地址。
//
// 与候选解析同一口径：以普通应用身份跟随 53 的实际监听者。
// 引擎自己是 root(uid0+gid0)，AdGuard 的放行条件是 uid0+gid9000，直接问会被 REFUSED
// （2027-01-01 实测日志：镜像站 gh-proxy.com 解析不到地址 → codeload 落直连）。
// resolveStation 解析镜像站自身的地址，直接问 dnscrypt（DoH 加密上游）。
//
// 镜像站不在受管清单里，若照旧「以普通应用身份问本机 53」，现在会绕
// AdGuard -> 本模块 -> dnscrypt 一整圈才回来，多一跳还多一次被过滤的机会。
func resolveStation(name string) []string {
	if !dnscryptListening() {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, qt := range []uint16{1, 28} {
		ips, _ := dnscryptResolve(name, qt)
		for _, ip := range ips {
			if seen[ip] {
				continue
			}
			seen[ip] = true
			out = append(out, ip)
		}
	}
	return out
}

// stationRootsPool 返回校验镜像站证书用的根池，来源与证书链同一个真源：
// 模块把系统信任库整份拷进 <state>/ca/store（146 张，含公共 CA），镜像站由公共 CA 签发，
// 直接可验。不跳过校验——镜像腿承载的是下载正文，跳过等于给中间人开门。
var (
	stationRootsOnce sync.Once
	stationRoots     *x509.CertPool
)

func stationRootsPool() *x509.CertPool {
	stationRootsOnce.Do(func() {
		dir := filepath.Join(stateDir, "ca", "store")
		ents, err := os.ReadDir(dir)
		if err != nil {
			logf("镜像根池：读 %s 失败 %v", dir, err)
			return
		}
		pool := x509.NewCertPool()
		n := 0
		for _, e := range ents {
			if e.IsDir() {
				continue
			}
			b, rerr := os.ReadFile(filepath.Join(dir, e.Name()))
			if rerr != nil {
				continue
			}
			if pool.AppendCertsFromPEM(b) {
				n++
			}
		}
		if n == 0 {
			logf("镜像根池：%s 里没有可用 PEM", dir)
			return
		}
		stationRoots = pool
		logf("镜像根池：载入 %d 张根证书", n)
	})
	return stationRoots
}

// buildQueryType 组指定记录类型的查询包：1=A，28=AAAA。
// 两种都要查：FastGithub 的 GetAddressRecordsAsync 同样 A 与 AAAA 都取；
// 2027-01-01 实测 WiFi 下 185.199.x 的 IPv4 段整段不可达，同域 IPv6 却 302/1.2s，
// 只要 A 记录就等于把这些域判死。
func buildQueryType(name string, qtype uint16) []byte {
	b := make([]byte, 0, 64)
	b = append(b, 0x42, 0x42, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	for _, part := range strings.Split(name, ".") {
		if len(part) > 63 {
			return nil
		}
		b = append(b, byte(len(part)))
		b = append(b, part...)
	}
	// qname 终止符 + QTYPE(2 字节) + QCLASS(2 字节)。
	// 2027-01-01 查出这里多写过一个 0x00：QTYPE 被读成 0（query.log 里全是 None），
	// dnscrypt 转发这种查询一律被上游拒绝，表现为 40ms 的 NETWORK_ERROR。
	b = append(b, 0x00, byte(qtype>>8), byte(qtype), 0x00, 0x01)
	return b
}

// parseAnswers 从应答里取 A/AAAA 记录（CNAME 目标被丢弃，见 parseRecords）。
func parseAnswers(msg []byte) []string {
	out, _ := parseRecords(msg)
	return out
}

// parseRecords 取应答里的地址与第一个 CNAME 目标（TTL 由 parseRecordsEx 带出）。
func parseRecords(msg []byte) ([]string, string) {
	out, cn, _ := parseRecordsEx(msg)
	return out, cn
}

// parseRecordsEx 取应答里的地址、第一个 CNAME 目标，以及答案记录中最小的 TTL。
// TTL 用于 DNS 查询缓存：对齐 FastGithub 的 DnsClient.dnsLookupCache，
// 按记录 TTL 缓存，再夹在 minTimeToLive(30 秒) 与 maxTimeToLive(10 分钟) 之间。
// 返回 -1 表示没取到 TTL。
func parseRecordsEx(msg []byte) ([]string, string, time.Duration) {
	if len(msg) < 12 {
		return nil, "", -1
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	p := 12
	for i := 0; i < qd && p < len(msg); i++ {
		for p < len(msg) && msg[p] != 0 {
			if msg[p]&0xc0 == 0xc0 {
				p++
				break
			}
			p += int(msg[p]) + 1
		}
		p++
		p += 4
	}
	var out []string
	var cname string
	ttl := time.Duration(-1)
	for i := 0; i < an && p+10 <= len(msg); i++ {
		// 跳过名字（可能是压缩指针）
		if msg[p]&0xc0 == 0xc0 {
			p += 2
		} else {
			for p < len(msg) && msg[p] != 0 {
				p += int(msg[p]) + 1
			}
			p++
		}
		if p+10 > len(msg) {
			break
		}
		typ := binary.BigEndian.Uint16(msg[p : p+2])
		// 记录 TTL 在 TYPE/CLASS 之后的 4 字节（p+4 ~ p+8）
		if secs := binary.BigEndian.Uint32(msg[p+4 : p+8]); int64(secs) > 0 {
			d := time.Duration(secs) * time.Second
			if ttl < 0 || d < ttl {
				ttl = d
			}
		}
		rdlen := int(binary.BigEndian.Uint16(msg[p+8 : p+10]))
		p += 10
		if p+rdlen > len(msg) {
			break
		}
		if typ == 1 && rdlen == 4 {
			out = append(out, net.IPv4(msg[p], msg[p+1], msg[p+2], msg[p+3]).String())
		} else if typ == 28 && rdlen == 16 {
			ip := make(net.IP, 16)
			copy(ip, msg[p:p+16])
			if ip.To4() == nil {
				out = append(out, ip.String())
			}
		} else if typ == 5 && cname == "" {
			// CNAME 目标：gist.github.io、github.io、github.githubassets.com 这类域
			// 只回 CNAME 不回 A/AAAA，不跟随就等于「该域没有答案」。
			cname, _ = readName(msg, p)
		}
		p += rdlen
	}
	return out, cname, ttl
}

// readName 读一个域名（支持压缩指针），返回名字与原始位置后的偏移。
func readName(msg []byte, p int) (string, int) {
	var sb strings.Builder
	for hops := 0; hops < 8; hops++ {
		if p >= len(msg) {
			return sb.String(), p
		}
		l := int(msg[p])
		if l == 0 {
			p++
			break
		}
		if l&0xc0 == 0xc0 {
			if p+1 >= len(msg) {
				return sb.String(), p
			}
			off := int(msg[p]&0x3f)<<8 | int(msg[p+1])
			p = off
			continue
		}
		p++
		if p+l > len(msg) {
			return sb.String(), p
		}
		if sb.Len() > 0 {
			sb.WriteByte('.')
		}
		sb.Write(msg[p : p+l])
		p += l
	}
	return sb.String(), p
}

// countWriter 记实际写出的字节数：镜像腿日志里要的是「真发出去多少」，
// 不是响应头声明的 Content-Length（大文件传一半断掉时两者差得远）。
type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

var errNoMirror = errStr("没有可用镜像站")
