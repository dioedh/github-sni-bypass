// 下载域镜像：命中镜像域的请求由本进程去镜像站取，再把字节原样回吐给客户端。
//
// 为什么不再 302（v5.9.2 的做法，2026-12-20 现场推翻）：
// github.com 的 CSP 是 `script-src github.githubassets.com`、`style-src ... github.githubassets.com`。
// 浏览器收到 githubassets 的脚本/样式请求后，本进程回 302 指向 `https://gh-proxy.com/https://...`，
// 浏览器按 CSP 校验的是**最终 URL**，gh-proxy.com 不在白名单里，脚本与样式被直接拒绝执行。
// 网络层 94/99 资源都是 200（curl 实测），页面却缺 JS/CSS——表现就是「子域加载不出来、排序错乱」。
// 只要镜像的落点是另一个域，这条链路就不可能过 CSP；唯一合规形态是**让资源 URL 保持在原域**，
// 由本进程代取。直连那条路走不通：Fastly 185.199.x 段实测 6–15s/个且频繁超时，比镜像慢 5–10 倍。
//
// 代取要解决两件降权带来限制（ghrp 是 uid2000）：自己做不了 DNS、也没有系统根池路径。
// 两件都在池里/本进程侧解决，不新增外部依赖：
//   - 镜像站 IP：由 hint 侧（有 DNS）解析后写进池的镜像条目 `域 mirror:站@ip1,ip2;`，
//     本进程只按 IP dial，SNI 仍用站名，节流/换 IP 全在本地；
//   - 根证书：复用本进程已有的 p.roots（模块把 /system/etc/security/cacerts 拷进 ca/store，
//     现役二进制自检 ROOTS=146），镜像站是公共 CA 签发，直接可验。
package main

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"crypto/tls"
)

// mirrorTransport 取连镜像站的出站 Transport（按站缓存，连接池跨请求复用）。
// 每次请求都新建 Transport 会把 TLS 握手与连接池全部丢掉，98 个静态资源就是 98 次握手。
func (p *proxy) mirrorTransport(station string, ips []string) *http.Transport {
	key := "mirror|" + station
	p.upMu.Lock()
	defer p.upMu.Unlock()
	if tr, ok := p.ups[key]; ok {
		return tr
	}
	var mu sync.Mutex
	idx := 0
	tr := &http.Transport{
		// 上游也走 h2：镜像站挂在 Cloudflare 后面，h2 多路复用能让几十个资源共用一个连接。
		ForceAttemptHTTP2: true,
		MaxIdleConns:       64,
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:    90 * time.Second,
		// 原始压缩体透传，避免本进程解压再压（大 JS 解压一次要多花几十毫秒）。
		DisableCompression: true,
		TLSClientConfig: &tls.Config{
			ServerName: station,
			RootCAs:    p.roots,
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"h2", "http/1.1"},
		},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var lastErr error
			n := len(ips)
			if n == 0 {
				return nil, &net.OpError{Op: "dial", Net: network, Err: errNoMirrorIP}
			}
			for i := 0; i < n; i++ {
				mu.Lock()
				ip := ips[idx%n]
				idx++
				mu.Unlock()
				d := net.Dialer{Timeout: 8 * time.Second}
				c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, "443"))
				if err == nil {
					return c, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
	p.ups[key] = tr
	return tr
}

type mirrorErr string

func (e mirrorErr) Error() string { return string(e) }

const errNoMirrorIP = mirrorErr("镜像站这一轮没有可用 IP（池里 mirror 条目缺 @ip）")

// headerPass 回吐时透传的响应头。少一个 Content-Length 浏览器就得等连接关闭才知道结束；
// 少 Cache-Control/ETag 则每次刷新都重新取一遍（这正是 302 时代「同一 JS 被请求 3 次」的原因）。
var headerPass = []string{
	"Content-Type", "Content-Length", "Content-Encoding", "Content-Range",
	"Cache-Control", "ETag", "Last-Modified", "Expires", "Vary",
	"Accept-Ranges", "Access-Control-Allow-Origin", "Cross-Origin-Resource-Policy",
}

// serveMirror 代取镜像内容。返回 true 表示响应已写出（含错误页），调用方直接返回；
// 返回 false 表示镜像这条路这次没成，调用方继续走原有直连竞速。
func (p *proxy) serveMirror(w http.ResponseWriter, r *http.Request, host, station string, ips []string, out *http.Request) bool {
	// 必须在副本上改写目标：out 是调用方的请求对象，就地改成镜像站以后，
	// 一旦这里返回 false（镜像 404 / 取回失败），调用方拿着同一个 out 去直连回落，
	// Host/SNI 已经是镜像站，却连的是原域的候选 IP——实测报
	// `certificate is valid for *.githubusercontent.com, not gh-proxy.com`，
	// 回落直连整条路作废，页面资源只能等重放超时（仓库页 20–30s）。
	req := out.Clone(out.Context())
	raw := r.URL.EscapedPath()
	if raw == "" {
		raw = "/"
	}
	// 镜像站的寻址形式是「站名 + /https://原域 + 原路径」，签名参数留在 query 里原样不动。
	req.URL.Scheme = "https"
	req.URL.Host = station
	req.Host = station
	req.URL.Path = "/https://" + host + r.URL.Path
	if raw != r.URL.Path {
		req.URL.RawPath = "/https://" + host + raw
	} else {
		req.URL.RawPath = ""
	}

	tr := p.mirrorTransport(station, ips)
	t0 := time.Now()
	resp, err := tr.RoundTrip(req)
	if err != nil {
		log.Printf("镜像取回失败 host=%s station=%s: %v", host, station, err)
		return false
	}
	// 镜像站对少数路径会回 3xx（把对象转到自己的另一条路径）。这个 3xx 不能原样交给浏览器：
	// Location 一旦指向镜像域，浏览器按 CSP 会直接拒绝（与 302 时代同一个失败面）。
	// 这里只跟随「同站」重定向，最多 3 跳；跨站的一律不跟，交给下面的回落直连——
	// 宁可这一条慢，也不把资源甩到 CSP 之外的域上（甩过去的结果是页面缺件，比慢更糟）。
	for hop := 0; hop < 3 && resp.StatusCode >= 300 && resp.StatusCode < 400; hop++ {
		loc := resp.Header.Get("Location")
		resp.Body.Close()
		if loc == "" {
			break
		}
		nu, perr := req.URL.Parse(loc)
		if perr != nil || !strings.EqualFold(nu.Host, station) {
			log.Printf("镜像 3xx 指向站外，不跟（回落直连）host=%s loc=%q", host, loc)
			return false
		}
		nr := req.Clone(req.Context())
		nr.URL = nu
		nr.Host = nu.Host
		resp, err = tr.RoundTrip(nr)
		if err != nil {
			log.Printf("镜像跟随 3xx 失败 host=%s loc=%q: %v", host, loc, err)
			return false
		}
	}

	// 镜像站对某些文件本身就是 404（实测 githubassets 的 tile-gradient webp、favicon），
	// 这类不算「镜像坏了」，但也不该把 404 当最终答案——回落直连再试一次，
	// 直连若也 404 才是真不存在。5xx/429 同理回落。
	if resp.StatusCode >= 400 {
		code := resp.StatusCode
		resp.Body.Close()
		log.Printf("镜像回 %d，回落直连 host=%s station=%s uri=%q", code, host, station, r.RequestURI)
		return false
	}
	defer resp.Body.Close()

	for _, h := range headerPass {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	var n int64
	if r.Method != http.MethodHead {
		n, err = io.Copy(w, resp.Body)
	}
	if err != nil {
		log.Printf("镜像回吐中断 host=%s station=%s 已发 %d 字节: %v", host, station, n, err)
	} else {
		log.Printf("镜像代取 %s%s via %s -> %d %d 字节 %.0fms", host, r.RequestURI, station, resp.StatusCode, n, float64(time.Since(t0).Microseconds())/1000)
	}
	return true
}

// mirrorSplit 把池里的镜像条目值拆成「站名 + IP 列表」。
// 值是 v5.9.2 的 `站` 时 IP 为空（那一版没有 IP，只能走 302）；带 `站@ip1,ip2` 才能代取。
func mirrorSplit(v string) (string, []string) {
	station, ipPart, ok := strings.Cut(strings.TrimSpace(v), "@")
	station = strings.ToLower(strings.TrimSpace(station))
	if !ok {
		return station, nil
	}
	var ips []string
	for _, s := range strings.Split(ipPart, ",") {
		s = strings.TrimSpace(s)
		if net.ParseIP(s) != nil {
			ips = append(ips, s)
		}
	}
	return station, ips
}
