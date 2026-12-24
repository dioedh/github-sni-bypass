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
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"crypto/tls"
)

// mirrorTransport 取连镜像站的出站 Transport（按站缓存，连接池跨请求复用）。
// 每次请求都新建 Transport 会把 TLS 握手与连接池全部丢掉，98 个静态资源就是 98 次握手。
func (p *proxy) mirrorTransport(station string, ips []string, h1 bool) *http.Transport {
	// key 必须带上这一轮的 IP 列表。旧写法只按 station 做 key，transport 里
	// 捕获的是创建那一刻的 ips 切片——池刷新后哪怕拿到新地址，命中旧 key 也只会
	// 继续往那批旧 IP 上 dial（实测：镜像行 4 个边缘都通，进程仍报取回失败）。
	// 协议档也进 key：硬档走 h1.1、软档走 h2，两条不能共用同一个连接池。
	proto := "h2"
	if h1 {
		proto = "h1"
	}
	key := "mirror|" + station + "|" + proto + "|" + strings.Join(ips, ",")
	p.upMu.Lock()
	defer p.upMu.Unlock()
	if tr, ok := p.ups[key]; ok {
		return tr
	}
	// 同站换了 IP 列表：先关掉并摘除旧条目，否则按站名累积的 transport 会一直挂在 map 里。
	oldPrefix := "mirror|" + station + "|"
	for k, v := range p.ups {
		if k != key && strings.HasPrefix(k, oldPrefix) {
			v.CloseIdleConnections()
			delete(p.ups, k)
		}
	}
	// 协议按档分（2026-12-24 现场实测）：
	//   硬档（objects / release-assets：下载物）走 HTTP/1.1。镜像站挂在 Cloudflare 后面，
	//     到 CF 边缘的 RTT 实测 231ms，h2 的流控窗口在这个延迟下把大文件吞吐压到
	//     约 64KB/0.23s ≈ 280KB/s：同一个 4MB release 资产，5 秒只下到 896KB（220KB/s）、
	//     整包 19s；而同一 URL 用 h1.1 直取 5 秒就拉完 4MB（>800KB/s）。日志里反复出现的
	//     `http2: timeout awaiting response headers` 也是这条通道 h2 层的问题。
	//   软档（静态小资源）继续走 h2：几十个 JS/CSS 共用一个连接，小文件不受窗口限制，
	//     多路复用的收益才是主要的。
	nextProtos := []string{"h2", "http/1.1"}
	if h1 {
		nextProtos = []string{"http/1.1"}
	}
	tr := &http.Transport{
		ForceAttemptHTTP2:   !h1,
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     90 * time.Second,
		// 这条通道原来只有 dial 8s，握手与响应头不设限：镜像站半死不活时（TCP 通、
		// 一个字节不回）请求会一直挂着，直连那一枪已经失败，用户只能看白屏。
		// 两个上限取与上游同一档（headerSlow 10s），不为了镜像单独放宽口径。
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: headerSlow,
		// 原始压缩体透传，避免本进程解压再压（大 JS 解压一次要多花几十毫秒）。
		DisableCompression: true,
		TLSClientConfig: &tls.Config{
			ServerName: station,
			RootCAs:    p.roots,
			MinVersion: tls.VersionTLS12,
			NextProtos: nextProtos,
		},
		// 并行竞速拨号（2026-12-24 现场）：池里 mirror 行的多个地址是同一个镜像站的
		// 不同边缘（Cloudflare），本就该同时打、谁快用谁。
		// 旧写法按 ips[idx%n] 串行试、每个超时 8s：蜂窝下实测池里 104.18.42.54 连 TCP
		// 都不通，撞上就白等 8s，两轮旋转再叠响应头 10s，于是 github.githubassets.com
		// 单次请求 18s 才吐 502（2026-12-24 11:47 日志 wait=18180ms）。
		// 这里不落黑名单、不记死地址：死的那条自然被最快成功的碾过，只在本次请求内被淘汰，
		// 与「池里只留本轮能用的地址、命中一条达到要求的」同口径。
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			n := len(ips)
			if n == 0 {
				return nil, &net.OpError{Op: "dial", Net: network, Err: errNoMirrorIP}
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
					d := net.Dialer{Timeout: dialPerIPSlow}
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
	p.ups[key] = tr
	return tr
}

type mirrorErr string

func (e mirrorErr) Error() string { return string(e) }

const errNoMirrorIP = mirrorErr("镜像站这一轮没有可用 IP（池里 mirror 条目缺 @ip）")

// headerPass 回吐时透传的响应头。少一个 Content-Length 浏览器就得等连接关闭才知道结束；
// 少 Cache-Control/ETag 则每次刷新都重新取一遍（这正是 302 时代「同一 JS 被请求 3 次」的原因）。
// isFingerprinted 判断资源路径末段是否为内容指纹（主干 + '-' + ≥8 位字母数字）。
// GitHub 的 assets 全部这么命名（index-plbD5oZY.js、96683-4e0d0bbb3a2d927d.js）：
// 内容一变文件名就变，同名内容永远不会改，所以可以放心给长缓存。
// 头像（/u/171681107?s=64）、favicon-32.png 这类不满足长度，保持镜像站原值。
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
	// 「内容寻址」这件事本身，不是对某种命名的猜测。GitHub 换打包器、分隔符
	// 从 '-' 变 '.', 甚至缩到 6 位哈希，这一条照样命中——而下面按文件名猜的
	// 判据会静默失灵，且失灵时不报错，只是悄悄退回镜像站的短缓存。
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

var headerPass = []string{
	"Content-Type", "Content-Length", "Content-Encoding", "Content-Range",
	// Content-Disposition 决定浏览器存盘时的文件名与「附件/内联」语义。
	// release 资产的上游 URL 是 /github-production-release-asset/<id>/<uuid>，
	// 路径本身没有任何扩展名，文件名只存在于这个头里（实测镜像站原样返回
	// `attachment; filename=jq-linux-amd64`）。漏掉它，浏览器只能按路径末段
	// 猜名，用户看到的就是「下的不是 zip / 不是原格式」——字节其实是完整的
	// （实测 2,319,424B、ELF 头 7f454c46、sha256 与官方发布值一致）。
	"Content-Disposition",
	"Cache-Control", "ETag", "Last-Modified", "Expires", "Vary",
	"Accept-Ranges", "Access-Control-Allow-Origin", "Cross-Origin-Resource-Policy",
}

// serveMirror 代取镜像内容。返回 true 表示响应已写出（含错误页），调用方直接返回；
// mirrorFetch 只做「把这条请求打到镜像站、拿到一个合格响应头」，不碰 ResponseWriter。
// 拆成两段是为了让软镜像域和直连并行竞速（2026-12-22 用户口径）：两条通道各自只抢响应头，
// 谁先给出合格响应头谁上场写回，另一条就地丢弃。镜像站从此只是「多出来的一条渠道」，
// 等同于多一个节点；它倒了，这条域照旧走直连竞速，不会被单点带走。
// 硬镜像域（objects / release-assets）仍由 serveMirror 串行使用：那两族直连拿不到字节，
// 镜像就是唯一上游。
func (p *proxy) mirrorFetch(r *http.Request, out *http.Request, host, station string, ips []string) (*http.Response, error) {
	// 必须在副本上改写目标：out 是调用方的请求对象，就地改成镜像站以后，
	// 一旦这里返回失败（镜像 404 / 取回失败），调用方拿着同一个 out 去直连回落，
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

	tr := p.mirrorTransport(station, ips, isAssetHost(host))
	resp, err := tr.RoundTrip(req)
	if err != nil {
		log.Printf("镜像取回失败 host=%s station=%s: %v", host, station, err)
		return nil, err
	}
	// 镜像站对少数路径会回 3xx（把对象转到自己的另一条路径）。这个 3xx 不能原样交给浏览器：
	// Location 一旦指向镜像域，浏览器按 CSP 会直接拒绝（与 302 时代同一个失败面）。
	// 这里只跟随「同站」重定向，最多 3 跳；跨站的一律不跟，交给直连——
	// 宁可这一条慢，也不把资源甩到 CSP 之外的域上（甩过去的结果是页面缺件，比慢更糟）。
	for hop := 0; hop < 3 && resp.StatusCode >= 300 && resp.StatusCode < 400; hop++ {
		loc := resp.Header.Get("Location")
		resp.Body.Close()
		if loc == "" {
			log.Printf("镜像 3xx 无 Location，放弃镜像 host=%s station=%s", host, station)
			return nil, errMirrorMiss
		}
		nu, perr := req.URL.Parse(loc)
		if perr != nil || !strings.EqualFold(nu.Host, station) {
			log.Printf("镜像 3xx 指向站外，不跟（走直连）host=%s loc=%q", host, loc)
			return nil, errMirrorMiss
		}
		nr := req.Clone(req.Context())
		nr.URL = nu
		nr.Host = nu.Host
		resp, err = tr.RoundTrip(nr)
		if err != nil {
			log.Printf("镜像跟随 3xx 失败 host=%s loc=%q: %v", host, loc, err)
			return nil, err
		}
	}

	// 镜像站对某些文件本身就是 404（实测 githubassets 的 tile-gradient webp、favicon），
	// 这类不算「镜像坏了」，但也不该把 404 当最终答案——直连再试一次，
	// 直连若也 404 才是真不存在。5xx/429 同理。
	// 硬镜像域（objects / release-assets）例外：那两族直连拿不到字节（Fastly 被墙），
	// 镜像就是唯一上游。镜像回 4xx/5xx 就是最终答案，直接透传，回落直连只会白等超时
	// （现场：objects 根路径镜像回 404 → 回落直连 → 12s 超时，而正确行为是 404 秒回）。
	if resp.StatusCode >= 400 {
		if isAssetHost(host) {
			return resp, nil
		}
		code := resp.StatusCode
		resp.Body.Close()
		log.Printf("镜像回 %d，走直连 host=%s station=%s uri=%q", code, host, station, r.RequestURI)
		return nil, errMirrorMiss
	}
	return resp, nil
}

// writeMirrorResp 把镜像取回的响应原样回吐给客户端，顺带做指纹资源长缓存与可缓存对象落盘。
// 只有一条通道能调它（谁先拿到合格响应头谁调），所以这里可以独占 ResponseWriter。
func (p *proxy) writeMirrorResp(w http.ResponseWriter, r *http.Request, host, station string, resp *http.Response, t0 time.Time) {
	defer resp.Body.Close()

	for _, h := range headerPass {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	// 指纹资源（文件名末段就是内容哈希）本该长缓存，但经镜像站代取后被降级成
	// `public, max-age=60, s-maxage=60`，60 秒后浏览器必须回源再验一遍。
	// 现场读数（2026-12-20 23:12–23:13，WiFi，PKR110）：同一个 index-plbD5oZY.js
	// （424KB）在五分钟内被完整下载 5 次，每次 1.8–2.8s；仓库子页（文件夹/发布/
	// Packages）点一下就要重新走一遍这些 chunk，这就是「子页一直转圈」的账面。
	// 文件名与内容绑定、内容永不变，这里对这类资源提升为一年 + immutable，
	// 浏览器本地命中后 0 请求、0 等待；头像等非指纹路径不动，保持镜像站原值。
	if isFingerprinted(r.URL.Path) {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	w.WriteHeader(resp.StatusCode)
	var n int64
	var err error
	if r.Method != http.MethodHead {
		if cacheable(r, resp.StatusCode, resp.Header) {
			// 可缓存对象一次性读进内存（上限 cacheMaxObj），写回客户端的同时落盘：
			// 下一次同一资源直接走 cacheGet 从磁盘回吐，不再经镜像站。
			body, rerr := io.ReadAll(io.LimitReader(resp.Body, cacheMaxObj+1))
			if rerr == nil && int64(len(body)) <= cacheMaxObj {
				n = int64(len(body))
				if _, werr := w.Write(body); werr != nil {
					err = werr
				} else {
					p.cachePut(host, r, resp.StatusCode, resp.Header, body)
				}
			} else {
				// 超过单对象上限：已读部分先写出去，剩余继续流式，本轮不缓存。
				n, err = io.Copy(w, io.MultiReader(bytes.NewReader(body), resp.Body))
				if err == nil && rerr != nil {
					err = rerr
				}
			}
		} else {
			n, err = io.Copy(w, resp.Body)
		}
	}
	if err != nil {
		log.Printf("镜像回吐中断 host=%s station=%s 已发 %d 字节: %v", host, station, n, err)
	} else {
		log.Printf("镜像代取 %s%s via %s -> %d %d 字节 %.0fms", host, r.RequestURI, station, resp.StatusCode, n, float64(time.Since(t0).Microseconds())/1000)
	}
}

// serveMirror 是硬镜像域（RS_MIRROR_HARD：objects / release-assets）的串行通道：
// 镜像主路，这条没成就返回 false 让调用方回落直连竞速。
// 软镜像域不走这里——它们由 ServeHTTP 起两条并行通道竞速，镜像只是多一个候选。
// 硬档两族（下载物）的出站固定走 h1.1（见 mirrorTransport），下载地址始终留在原域、
// 由本进程代取回吐：镜像站原生 5 秒拉完 4MB，本进程只多一段本地回环，不再被 h2
// 流控窗口拖成 19 秒。
func (p *proxy) serveMirror(w http.ResponseWriter, r *http.Request, host, station string, ips []string, out *http.Request) bool {
	t0 := time.Now()
	resp, err := p.mirrorFetch(r, out, host, station, ips)
	if err != nil {
		return false
	}
	p.writeMirrorResp(w, r, host, station, resp, t0)
	return true
}

// errMirrorMiss 表示这条镜像路本次没给合格响应（不是镜像坏了，只是这次不走它）。
var errMirrorMiss = errors.New("mirror 未提供合格响应")

// raceRes 是一条并行通道抢到的结果（软镜像域的直连/镜像竞速用）。
type raceRes struct {
	resp *http.Response
	err  error
}

// drainRace 收掉没上场的那条通道：响应体必须关，否则连接会一直挂在池子里。
func drainRace(ch chan raceRes) {
	select {
	case r := <-ch:
		if r.resp != nil {
			r.resp.Body.Close()
		}
	case <-time.After(20 * time.Second):
	}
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
