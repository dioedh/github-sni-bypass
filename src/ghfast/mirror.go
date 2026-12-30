package main

// ---------------------------------------------------------------- 下载域镜像 ----
//
// 照旧模块 上一代版本 的 src/ghrp/mirror.go（RS_MIRROR_HARD）搬入，范围只留两个下载域：
//   objects.githubusercontent.com、release-assets.githubusercontent.com
//
// 为什么不用 302（上一代版本 现场推翻过一次）：github.com 的 CSP 是
// script-src/style-src github.githubassets.com，浏览器按“最终 URL”校验。
// 302 到镜像域会让脚本/样式被直接拒绝执行——网络层 200、页面却缺件。
// 唯一合规形态是资源 URL 留在原域、由本进程代取后回吐。
//
// 镜像站寻址：https://<站>/https://<原域><原路径>，query（签名参数）原样保留。
// 出站固定 h1.1：镜像站挂在 Cloudflare 后面，h2 的流控窗口在 200ms+ RTT 下
// 把大文件吞吐压到 ~280KB/s（上一代版本 实测：同一个 4MB 资产 h2 19s、h1.1 5s）。
//
// 站名与域名清单都从环境变量来（conf/config.conf -> service.sh export）：
//   GHRP_MIRROR_HARD     空格/逗号分隔的域名清单
//   GHRP_MIRROR_STATION  镜像站名（代码里不写死任何站名）

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// mirrorHeaderPass 回吐时透传的响应头。
// 少一个 Content-Length 浏览器就得等连接关闭才知道结束；少 Cache-Control/ETag
// 则每次刷新都重新取一遍。
var mirrorHeaderPass = []string{
	"Content-Type", "Content-Length", "Content-Encoding", "Content-Range",
	// release 资产的上游路径没有扩展名，文件名只在这个头里
	// （镜像站原样返回 attachment; filename=jq-linux-amd64）。
	// 漏掉它，浏览器只能按路径末段猜名，用户看到的就是“下的不是原格式”。
	"Content-Disposition",
	"Cache-Control", "ETag", "Last-Modified", "Expires", "Vary",
	"Accept-Ranges", "Content-Language",
	"Access-Control-Allow-Origin", "Cross-Origin-Resource-Policy",
}

// loadMirrorConfig 读镜像开关。GHRP_MIRROR_STATION 为空即整体关闭，行为与没有这层时完全一致。
func (e *engine) loadMirrorConfig() {
	e.mirrorStation = strings.TrimSpace(os.Getenv("GHRP_MIRROR_STATION"))
	e.mirrorHard = map[string]bool{}
	raw := strings.ReplaceAll(os.Getenv("GHRP_MIRROR_HARD"), ",", " ")
	for _, h := range strings.Fields(raw) {
		e.mirrorHard[strings.ToLower(h)] = true
	}
	if e.mirrorStation == "" || len(e.mirrorHard) == 0 {
		e.mirrorStation = ""
		e.logf("下载域镜像：未启用（GHRP_MIRROR_STATION / GHRP_MIRROR_HARD 为空）")
		return
	}
	names := make([]string, 0, len(e.mirrorHard))
	for h := range e.mirrorHard {
		names = append(names, h)
	}
	e.logf("下载域镜像：站=%s 域=%s", e.mirrorStation, strings.Join(names, ","))
	// 运行期开关的初始态：镜像开。文件存在且写着 direct 时才关，
	// 所以老用户不建这个文件、行为与之前完全一致。
	e.mirrorModeOn = true
	e.mirrorModeExp = time.Time{}
}

// mirrorSwitchOn 读运行期开关。文件 <state>/mirror.mode 首行小写比较：
//   direct / off / 0  = 下载域走自己的反代（现场实测官方 IP）
//   mirror / on / 1   = 下载域交镜像站代取（默认，文件不存在也按这个）
//
// 1 秒缓存：一次 stat 加几十字节读，40 并发下也就每秒一次 IO，不会成为请求路径上的开销；
// 换来的是 action.sh 写完文件后下一枪就按新模式走，不用重启引擎、不断线。
func (e *engine) mirrorSwitchOn() bool {
	e.mirrorMu.Lock()
	defer e.mirrorMu.Unlock()
	now := time.Now()
	if now.Before(e.mirrorModeExp) {
		return e.mirrorModeOn
	}
	on := true
	if e.state != "" {
		if b, err := os.ReadFile(e.state + "/mirror.mode"); err == nil {
			switch strings.ToLower(strings.TrimSpace(string(b))) {
			case "direct", "off", "0":
				on = false
			}
		}
	}
	if on != e.mirrorModeOn {
		if on {
			e.logf("下载方式切换：镜像站（%s）", e.mirrorStation)
		} else {
			e.logf("下载方式切换：官方 IP 直连（镜像层关闭）")
		}
	}
	e.mirrorModeOn = on
	e.mirrorModeExp = now.Add(time.Second)
	return on
}

func (e *engine) mirrorEnabled() bool {
	if e.mirrorStation == "" || len(e.mirrorHard) == 0 {
		return false
	}
	return e.mirrorSwitchOn()
}

// mirrorFallbackOn 是「镜像腿能不能当兜底用」，只看配置、不看运行期开关。
//
// 手动切到 direct 的语义是「先走直连」，不是「把兜底拆掉」：直连这条腿
// 拿不到可用边缘时，请求只剩镜像这一条路，否则只能回 502。
// 两条腿互为备用（双向），每请求每条腿最多一次，靠 mirrorTriedKey 防打转。
func (e *engine) mirrorFallbackOn() bool {
	return e.mirrorStation != "" && len(e.mirrorHard) > 0
}

func (e *engine) isMirrorHost(host string) bool {
	if !e.mirrorEnabled() {
		return false
	}
	return e.mirrorHard[strings.ToLower(strings.TrimSuffix(host, "."))]
}

// isDownloadHost 判断是不是那两个下载域，与运行期开关无关。
//
// 直连模式下它们同样是「只有镜像站代取才有意义」的域：实测证明主站 web 段
// 不托管这两个 Host（用它必得 404），53 给的那几条也不一定服务它们。
// 所以判据不能被 mirror.mode 关掉，否则直连模式又会把请求配到错的边缘上。
func (e *engine) isDownloadHost(host string) bool {
	return e.mirrorHard[strings.ToLower(strings.TrimSuffix(host, "."))]
}

// mirrorTriedKey 是「这条请求已经走过镜像腿」的上下文标记。
//
// 下载域的两条腿互为备用：镜像失败落直连、直连拿不到可用上游回镜像。
// 不标记的话两边会互相调用来回打转（镜像失败→直连失败→又回镜像），
// 所以同一请求内每条腿最多走一次。
type mirrorTriedKey struct{}

// mirrorIPs 解析镜像站地址，v4/v6 都收。
// 列表不再按协议族筛选：下面的 mirrorTransport 是多条并行竞速拨号、谁快用谁、
// 死地址只在本次请求内淘汰，所以 v6 进来了连不上就自然被竞速甩掉，不会拖坏请求。
// （此前这里硬筛 v4 的依据是当时观测到 v6 000/无路由；2026-12-30 复测本机已有
//  240e 双栈地址、ping6 正常，那个观测前提已经不成立，不该继续当死规矩。）
func (e *engine) mirrorIPs() []string {
	e.mirrorMu.Lock()
	defer e.mirrorMu.Unlock()
	if len(e.mirrorIPList) > 0 && time.Now().Before(e.mirrorIPExp) {
		return e.mirrorIPList
	}
	list := normIPs(e.lookupHost(e.mirrorStation))
	e.mirrorIPList = list
	e.mirrorIPExp = time.Now().Add(60 * time.Second)
	return list
}

// mirrorTransport 取连镜像站的出站 Transport：按 IP 列表缓存（列表变了就换一份），
// 固定 h1.1，多个边缘并行竞速拨号——照 上一代版本 mirror.go 的做法，谁快用谁，
// 死地址只在本次请求内被淘汰，不落黑名单、不影响下一轮。
func (e *engine) mirrorTransport(ips []string) *http.Transport {
	key := strings.Join(ips, ",")
	e.mirrorMu.Lock()
	defer e.mirrorMu.Unlock()
	if e.mirrorTr != nil && e.mirrorTrKey == key {
		return e.mirrorTr
	}
	if e.mirrorTr != nil {
		e.mirrorTr.CloseIdleConnections()
	}
	station := e.mirrorStation
	roots := e.roots
	tr := &http.Transport{
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		// 原始压缩体透传，本进程不做解压再压。
		DisableCompression: true,
		TLSClientConfig: &tls.Config{
			ServerName:         station,
			MinVersion:         tls.VersionTLS12,
			NextProtos:         []string{"http/1.1"},
			RootCAs:            roots,
			InsecureSkipVerify: roots == nil,
		},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			n := len(ips)
			if n == 0 {
				return nil, errors.New("镜像站这一轮没有可用地址")
			}
			type dialRes struct {
				c   net.Conn
				err error
			}
			ch := make(chan dialRes, n)
			dctx, cancel := context.WithCancel(ctx)
			defer cancel()
			for _, ip := range ips {
				go func(ip string) {
					d := net.Dialer{Timeout: 3 * time.Second}
					c, err := d.DialContext(dctx, "tcp", net.JoinHostPort(ip, "443"))
					ch <- dialRes{c: c, err: err}
				}(ip)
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
	e.mirrorTr = tr
	e.mirrorTrKey = key
	return tr
}

// serveMirror 代取镜像内容。返回 true 表示响应已写出（含 4xx/5xx 透传）；
// 返回 false 让调用方回落直连反代（镜像站不可达、或 3xx 指向站外）。
func (e *engine) serveMirror(w http.ResponseWriter, r *http.Request, host string) bool {
	station := e.mirrorStation
	ips := e.mirrorIPs()
	if len(ips) == 0 {
		e.logf("镜像站 %s 没有可用地址，回落直连：%s", station, host)
		return false
	}
	t0 := time.Now()

	// 必须在副本上改写目标：就地改了调用方的请求，一旦这里失败回落直连，
	// Host/SNI 已经是镜像站，却连的是原域候选 IP，回落整条路作废（上一代版本 踩过）。
	req := r.Clone(r.Context())
	raw := r.URL.EscapedPath()
	if raw == "" {
		raw = "/"
	}
	req.URL.Scheme = "https"
	req.URL.Host = station
	req.Host = station
	req.URL.Path = "/https://" + host + r.URL.Path
	if raw != r.URL.Path {
		req.URL.RawPath = "/https://" + host + raw
	} else {
		req.URL.RawPath = ""
	}
	for _, h := range []string{
		"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto",
		"Connection", "Proxy-Connection", "Keep-Alive", "Transfer-Encoding", "Upgrade",
	} {
		req.Header.Del(h)
	}

	tr := e.mirrorTransport(ips)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		e.logf("镜像取回失败 %s%s：%v", host, r.URL.Path, err)
		return false
	}
	// 同站 3xx 最多跟 3 跳；跨站一律不跟——交给直连，宁可这一条慢，
	// 也不把资源甩到 CSP 之外的域上（甩过去的结果是页面缺件，比慢更糟）。
	for hop := 0; hop < 3 && resp.StatusCode >= 300 && resp.StatusCode < 400; hop++ {
		loc := resp.Header.Get("Location")
		resp.Body.Close()
		if loc == "" {
			e.logf("镜像 3xx 无 Location，放弃镜像：%s", host)
			return false
		}
		nu, perr := req.URL.Parse(loc)
		if perr != nil || !strings.EqualFold(nu.Host, station) {
			e.logf("镜像 3xx 指向站外，不跟（走直连）：%s loc=%q", host, loc)
			return false
		}
		nr := req.Clone(req.Context())
		nr.URL = nu
		nr.Host = nu.Host
		resp, err = tr.RoundTrip(nr)
		if err != nil {
			e.logf("镜像跟随 3xx 失败 %s：%v", host, err)
			return false
		}
	}
	defer resp.Body.Close()

	for _, h := range mirrorHeaderPass {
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
		e.logf("镜像回吐中断 %s%s 已发 %d 字节：%v", host, r.URL.Path, n, err)
		return true
	}
	e.logf("镜像代取 %s%s via %s -> %d %d 字节 %.0fms",
		host, r.URL.Path, station, resp.StatusCode, n,
		float64(time.Since(t0).Microseconds())/1000)
	return true
}
