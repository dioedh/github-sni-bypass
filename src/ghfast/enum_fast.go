package main

// 实测这一层：把 FastGithub 的「实用实测」搬进来（源码口径见 shiftwinting/FastGithub 的 FastGithub.Scanner）。
//
//   - 候选来源：GitHub 官方 meta.json 的 web / api 段（按段展开成每个地址）；
//     其它受管域用它自己在设备 53 上的解析结果当候选。不拉任何第三方 IP 表。
//   - 实测（GithubScanService 的管线）：TCP 443 限 1 秒（PortScanMiddleware），
//     再以 IP 字面量发请求（Host 头填域名）限 httpsScanTimeout，
//     要求状态码 2xx/3xx/429；第一个通过的直接采用，不等全部测完（首通即用）。
//   - 单条地址整程上限 probeBudget：超过就判死换下一条，慢的直接淘汰，
//     不需要把整轮测完再比谁最快。
//
// 与 FastGithub 的差异只有形态：它是 DNS 服务器，把通过实测的 IP 作为解析应答；
// 本模块在请求期现场实测，把通过的那条直接交给 443 反代连（不落表、不留池）。

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	metaCacheFile    = "meta.json"
	metaURI          = "https://api.github.com/meta"
	enumConcurrency  = 16              // 并发连打的上限：同时最多 16 条在测
	portScanTimeout  = 1 * time.Second // TCP 443 单条上限（FastGithub 的 PortScanMiddleware）
	httpsScanTimeout = 3 * time.Second // TCP 通了以后发请求等响应的上限
	enumRangeMaxSize = 4096            // 单个段最多展开 4096 个地址（/20），防止误把 /8 全展开
	probeBudget      = 2 * time.Second // 单条地址整程上限：2 秒内算快，超过即判死换下一条（2026-12-30 用户口径：慢的直接排掉）
	enumBudget       = 2 * time.Second // 整圈窗口：与单条判死同一个口径——一圈 16 路并发跑一波正好 2 秒。2026-12-31 用户口径：既然超过 2 秒的地址本来就不用，整圈再留 8 秒就是让首枪白等四波
	fetchProbeMinBody = 64 << 10 // 完整校验必须真搬回的正文字节数：读到这么多或读到正文结束都算通
	// sieveProbeMinBody 是筛选阶段要搬的正文量：多路并发只是"挑最快的那条"，
	// 不该每条都搬 64KB。2026-12-31 实机（移动流量）：16 路并发各搬 64KB ≈ 瞬时 1MB，
	// 窄带宽被自己占满，github.com 的全部候选都在 2 秒预算内被判死 → 反代 502 →
	// 页面资源静默缺失（乱序）。筛选只搬首个正文块，选中那条再由 probeFirst 的
	// 二次确认搬满 fetchProbeMinBody 做完整校验，两层分工，判定仍然是真实正文。
	sieveProbeMinBody = 8 << 10
	// verifyProbeBudget 是"选中那条做完整校验"的整程上限，不能沿用筛选的 2 秒：
	// 2026-12-31 实机 -stages：20.205.243.166 搬满 64KB 要 total=2460ms，套 2 秒
	// 会把可用地址直接判死 → 该域回到"全灭"→ 页面乱序。筛选仍按 2 秒挑最快，
	// 完整校验只对一条做，放宽到与静态资源域同量级（6s）。
	verifyProbeBudget = 6 * time.Second
)

// 静态资源域（githubassets）专用时间口径。
//
// 2026-12-30 实机 -stages 实测（真实页面资源 /assets/react-8fde0d8abb63d2b8.js）：
//
//	IPv6 2606:50c0:8003::215  tcp=1228ms tls=957ms  firstbyte=2555ms total=2556ms code=200
//	IPv6 2606:50c0:8002::215  tcp=315ms  tls=1892ms firstbyte=2893ms total=2893ms code=200
//	IPv6 2606:50c0:8000::215  tcp=1222ms tls=839ms  firstbyte=3461ms total=3960ms code=200
//	IPv6 2606:50c0:8001::215  tcp=314ms  tls=1870ms firstbyte=3996ms total=3996ms code=200
//	IPv4 185.199.108~111.215 四条全部 12 秒超时，一条都取不回
//
// 也就是说这个域只有 IPv6 能取，而 IPv6 的首字节要 2.5~4.0 秒。
// 全局口径（1s / 3s / 2s）会把四条能用的 IPv6 全部判死 → 8 条候选全灭
// → 反代 502 → CSS/JS 缺件 → 页面乱序。所以只放宽这一个域，其余域沿用全局口径。
const (
	assetTCPTimeout    = 2 * time.Second // 实测 v6 建连最长 1228ms
	assetHeaderTimeout = 5 * time.Second // 实测 v6 首字节最长 3996ms
	assetProbeBudget   = 6 * time.Second  // 整程：3996ms + 正文余量
	assetEnumBudget    = 10 * time.Second // 整圈窗口：单条最长 6s 且要二次确认，8s 会卡在边界上
)

// isStaticAssetHost 判断是否静态资源域（githubassets 及其子域）。
func isStaticAssetHost(domain string) bool {
	d := strings.ToLower(strings.TrimSuffix(domain, "."))
	return d == "githubassets.com" || strings.HasSuffix(d, ".githubassets.com")
}

// probeLimits 给出该域实测的三段上限：TCP 建连、等响应头、单条整程。
func probeLimits(domain string) (tcp, hdr, total time.Duration) {
	if isStaticAssetHost(domain) {
		return assetTCPTimeout, assetHeaderTimeout, assetProbeBudget
	}
	return portScanTimeout, httpsScanTimeout, probeBudget
}

// metaSeedIPs 是 api.github.com 的已知地址，用来在设备解析还不通时直接打（不发 SNI + Host 头）。
var metaSeedIPs = []string{"20.205.243.168", "20.205.243.166"}

type metaDoc struct {
	Web   []string `json:"web"`
	Api   []string `json:"api"`
	Pages []string `json:"pages"`
}

type enumHit struct {
	ip      string
	elapsed time.Duration
	tried   int // 这一域在通过之前一共实测了几条地址（取证用）
}

// loadMeta 取 meta.json：先打已知地址（不发 SNI + Host 头），再走模块解析路径，最后读上次缓存。
func (e *engine) loadMeta(state string) *metaDoc {
	for _, ip := range metaSeedIPs {
		if b := getMetaPinned(ip); b != nil {
			if m := parseMeta(b); m != nil {
				e.writeMetaCache(state, b)
				return m
			}
		}
	}
	if b := e.getMetaViaDialer(); b != nil {
		if m := parseMeta(b); m != nil {
			e.writeMetaCache(state, b)
			return m
		}
	}
	if b, err := os.ReadFile(filepath.Join(state, metaCacheFile)); err == nil {
		if m := parseMeta(b); m != nil {
			e.logf("实测：用盘上 meta.json 缓存（%d 字节）", len(b))
			return m
		}
	}
	return nil
}

func (e *engine) writeMetaCache(state string, b []byte) {
	if err := os.MkdirAll(state, 0o755); err != nil {
		return
	}
	_ = os.WriteFile(filepath.Join(state, metaCacheFile), b, 0o644)
}

// getMetaPinned 直接连 ip:443，Host 头写 api.github.com；ServerName 为空即不发 SNI。
func getMetaPinned(ip string) []byte {
	d := net.Dialer{Timeout: upConnTimeout}
	raw, err := d.Dial("tcp", net.JoinHostPort(ip, "443"))
	if err != nil {
		return nil
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(httpsScanTimeout))
	tc := tls.Client(raw, &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
		NextProtos:         []string{"http/1.1"},
	})
	if err := tc.Handshake(); err != nil {
		return nil
	}
	req, err := http.NewRequest("GET", metaURI, nil)
	if err != nil {
		return nil
	}
	req.Host = "api.github.com"
	req.Header.Set("User-Agent", ghUserAgent)
	req.Header.Set("Accept", "application/vnd.github+json")
	if err := req.Write(tc); err != nil {
		return nil
	}
	resp, err := http.ReadResponse(bufio.NewReader(tc), req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	return readLimited(resp.Body)
}

// getMetaViaDialer 走模块自己的解析路径（跟随设备上接管 53 的解析器）取 meta.json。
func (e *engine) getMetaViaDialer() []byte {
	tr := &http.Transport{
		DialContext: e.dialModule,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true,
		},
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   httpsScanTimeout,
		ResponseHeaderTimeout: httpsScanTimeout,
	}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: 2 * httpsScanTimeout}
	req, err := http.NewRequest("GET", metaURI, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", ghUserAgent)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := c.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	return readLimited(resp.Body)
}

func readLimited(r io.Reader) []byte {
	b, err := io.ReadAll(io.LimitReader(r, 4<<20))
	if err != nil || len(b) == 0 {
		return nil
	}
	return b
}

func parseMeta(b []byte) *metaDoc {
	var m metaDoc
	if err := json.Unmarshal(b, &m); err != nil {
		return nil
	}
	if len(m.Web) == 0 && len(m.Api) == 0 {
		return nil
	}
	return &m
}

// enumerateRanges 把 meta 里的段展开成一个个地址：显式 /32 先全部排在前面
// （meta 里那 200 多条 /32 就是 GitHub 真正的边缘地址，命中率高），再展开大段
// （每段上限 enumRangeMaxSize）；IPv6 段不展开（理由见函数内）。
//
// 为什么 /32 要提前：2026-12-30 实测 gist.github.com 的 53 答案被污染成 46.82.174.68，
// 退到官方网段时按原顺序先撞到 140.82.112.x 段首（不可用），3 秒预算内一条都没测到。
// /32 提前后同样的预算就能命中真边缘。
func enumerateRanges(cidrs []string) []string {
	var exact, broad []string
	seen := map[string]bool{}
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(strings.TrimSpace(c))
		if err != nil {
			continue
		}
		if n.IP.To4() == nil {
			// IPv6 段不在这里展开，原因跟接管能力无关（v6 出站是通的）：
			// meta 里的 v6 段是 /32、/48 这种巨段，段网络地址（如 2606:50c0:8000::）
			// 本身不是真实边缘主机；要凑出一条能用的就得靠"v4 末位对位到 v6"去猜，
			// 那属于造机制。v6 候选只取 53 的真实 AAAA 答案（见 candidates/normIPs），
			// 实测通就用，不通自然淘汰。
			continue
		}
		if ones, _ := n.Mask.Size(); ones == 32 {
			if ip := n.IP.String(); !seen[ip] {
				seen[ip] = true
				exact = append(exact, ip)
			}
			continue
		}
		cur := make(net.IP, 4)
		copy(cur, n.IP.To4())
		for i := 0; i < enumRangeMaxSize && n.Contains(cur); i++ {
			if ip := cur.String(); !seen[ip] {
				seen[ip] = true
				broad = append(broad, ip)
			}
			if !incIP(cur) {
				break
			}
		}
	}
	return append(exact, broad...)
}

func incIP(ip net.IP) bool {
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			return true
		}
	}
	return false
}

// candidates 取该域可实测的地址：唯一来源是设备上接管 53 的那个解析器
// （127.0.0.1:53，内核把包转给真正在处理 53 的程序）。
// A 与 AAAA 的答案全收，IPv4 / IPv6 一视同仁 —— 选路按实测耗时定，不按协议族定。
// 不吃 system hosts（已被本模块钉在 127.0.0.1），也不内置任何公共 DNS / DoH。
func candidates(domain string) []string { return normIPs(udpLookupVia(port53Listeners(), domain)) }

// normIPs 统一地址写法并去重：IPv4 成点分，IPv6 成标准压缩形式。
//
// 这里不再按协议族筛选。原因：接管层（iptables）确实只认 IPv4，但那只约束
// 「哪些目的地址能被拦进本模块」，不约束「模块自己出站连哪条上游」——
// 出站 TCP 走 IPv6 根本不需要 nat 表（2026-12-30 实机：本机有 240e 双栈地址，
// ping6 到 CF 85ms 正常）。把 v6 在这一层砍掉，等于用接管层的限制去否决选路层，
// 结果是把一条连通性可能更好的上游提前扔掉。
// 真正的边界放在两处各自该放的地方：
//   - ruleAdd 只写 v4（v6 写进 iptables 会 not found，见 redirect.go）
//   - 反代上游 v4/v6 都能 dial，由实测决定用哪条
func normIPs(ips []string) []string {
	out := make([]string, 0, len(ips))
	seen := make(map[string]bool, len(ips))
	for _, s := range ips {
		ip := net.ParseIP(strings.TrimSpace(s))
		if ip == nil {
			continue
		}
		var v string
		if v4 := ip.To4(); v4 != nil {
			v = v4.String()
		} else {
			v = ip.String()
		}
		if seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

// probeFirst 并发实测候选，第一个通过的立刻返回，其余当场取消（首通即用，不等全部测完）。
// path 是这次要实测的真实请求路径（反代失败重测时传当前那条 URL 的 Path）；
// 空串按 "/" 处理。
func (e *engine) probeFirst(domain string, ips []string, conc int, sni, path string) *enumHit {
	return e.probeFirstWithin(domain, ips, conc, sni, path, 0)
}

// probeFirstWithin 是 probeFirst 的实现体，budget 是这一圈的截止时间。
//
// 为什么要把预算交出去：原来每圈各占一个 8 秒窗口，一次现场实测最多三圈串行，
// 再加两轮退避重测，换网后那一枪最坏要等七十多秒（2026-12-31 实测：客户端
// 20 秒就断，用户口径是"探测超时当场判定，不要等"）。所以由调用方给总预算，
// 各圈共用剩余时间，到点即判失败；budget 传 0 时仍按域取默认整圈窗口。
func (e *engine) probeFirstWithin(domain string, ips []string, conc int, sni, path string, budget time.Duration) *enumHit {
	// 所有候选来源（53 答案 / 落盘地址 / 官方网段）都从这里进实测，IPv4 与 IPv6
	// 一起测、按耗时定胜负，不按协议族预设优先级（v6 出站不需要 nat 表，见 normIPs）。
	ips = normIPs(ips)
	if len(ips) == 0 {
		return nil
	}
	if conc <= 0 || conc > len(ips) {
		conc = len(ips)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	jobs := make(chan string)
	res := make(chan enumHit, 1)
	var tried atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < conc; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case ip, ok := <-jobs:
					if !ok {
						return
					}
					n := int(tried.Add(1))
					d, pass := e.probeOneBody(domain, ip, sni, path, sieveProbeMinBody)
					if pass {
						// 二次确认：2026-12-30 实测有地址探针 969ms 通过、反代随即
						// i/o timeout（github.io / camo 各一次）。测一次通过不算数，
						// 紧接着再走一遍，两遍都过才用——否则接着测下一条。
						d2, pass2 := e.probeOne(domain, ip, sni, path)
						if !pass2 {
							continue
						}
						if d2 > d {
							d = d2
						}
					}
					if pass {
						select {
						case res <- enumHit{ip: ip, elapsed: d, tried: n}:
						default:
						}
						cancel()
						return
					}
				}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, ip := range ips {
			select {
			case <-ctx.Done():
				return
			case jobs <- ip:
			}
		}
	}()
	go func() { wg.Wait() }()

	if budget <= 0 {
		budget = enumBudget
		if isStaticAssetHost(domain) {
			// 该域单条实测 2.5~4.0 秒，二次确认要再走一遍，8 秒窗口会卡边界。
			budget = assetEnumBudget
		}
	}
	select {
	case h := <-res:
		return &h
	case <-time.After(budget):
		return nil
	}
}

// probeOne 实测单条地址：与反代用同一套 HTTP 协议栈，协议由 ALPN 现场协商
// （h2 通了就走 h2，协商不成自然落到 h1），不预设、不写死。
//
// 判据：这条地址真把该域的内容送回来 —— 读到响应头，2xx 还要读到正文首字节；
// 400（不认这个 Host）与 5xx（边缘自己坏了）判死。只看状态码不行：CDN 根路径
// 本来就回 404，那是正常服务；只握手也不行：2026-12-30 实测 gist 握手能过、
// 真发数据立刻被 RST。
//
// 为什么必须和反代同一套协议栈：此前实测固定协商 h1、反代协商 h2，于是出现
// "实测判活、反代 http2 头超时"的错位（githubassets 整批 502）。两边用同一个
// upstreamALPN()，测出来的才是用户真实会走的那条路。
func (e *engine) probeOne(domain, ip, sni, path string) (time.Duration, bool) {
	return e.probeOneBody(domain, ip, sni, path, fetchProbeMinBody)
}

// probeOneBody 是 probeOne 的实现体：minBody 决定"要真搬回多少正文才算通"。
// 多路筛选传 sieveProbeMinBody（只挑最快，不把带宽占满），选中那条再传
// fetchProbeMinBody 走一遍完整校验（见 probeFirst 的二次确认）。
func (e *engine) probeOneBody(domain, ip, sni, path string, minBody int) (time.Duration, bool) {
	t0 := time.Now()
	// 时间口径按域取：静态资源域用放宽口径（见 assetProbeBudget 处的实测记录），
	// 其余域沿用全局 1s / 3s / 2s。
	tcpLimit, hdrLimit, totalLimit := probeLimits(domain)
	// 完整校验（搬满 fetchProbeMinBody）不套筛选的 2 秒：2 秒是"挑最快"的口径，
	// 只对一条做校验时用它，会把 2.5 秒才搬完 64KB 的可用地址判死（2026-12-31 实机 2460ms）。
	if minBody >= fetchProbeMinBody && totalLimit < verifyProbeBudget {
		totalLimit = verifyProbeBudget
	}
	if path == "" {
		path = "/"
	}
	verify := domain
	if sni != "" && sni != domain {
		verify = sni
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := net.Dialer{Timeout: tcpLimit}
			return d.DialContext(ctx, "tcp", net.JoinHostPort(ip, "443"))
		},
		TLSClientConfig: &tls.Config{
			ServerName:         sni,
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, // 域名交给下面的 VerifyConnection 单独核对
			NextProtos:         upstreamALPN(),
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return errors.New("上游没给证书")
				}
				return cs.PeerCertificates[0].VerifyHostname(verify)
			},
		},
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   tcpLimit,
		ResponseHeaderTimeout: hdrLimit,
		DisableKeepAlives:     true,
	}
	defer tr.CloseIdleConnections()
	c := &http.Client{
		Transport: tr,
		Timeout:   totalLimit,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequest("GET", "https://"+domain+path, nil)
	if err != nil {
		return time.Since(t0), false
	}
	req.Host = domain
	req.Header.Set("User-Agent", ghUserAgent)
	req.Header.Set("Accept", "*/*")
	resp, err := c.Do(req)
	if err != nil {
		return time.Since(t0), false
	}
	defer resp.Body.Close()
	code := resp.StatusCode
	// 4xx 一律判死：边缘不认这个 Host（404）、拒绝这个签名（403）、资源已删（410），
	// 换一次请求都不会变好。2026-12-30 实机根因：下载域被配到主站 web 段 20.x，
	// 那一段对这个 Host 就回 404，而旧判据只把 400 与 5xx 判死，把 404 当"可用"，
	// 浏览器收到的就是 404。
	if code >= 400 {
		return time.Since(t0), false
	}
	if code >= 300 {
		// 3xx 不能见头就算通：跟一次 Location，按最终响应判。只跟一次，避免重定向环。
		loc := resp.Header.Get("Location")
		if loc == "" {
			return time.Since(t0), false
		}
		next, perr := req.URL.Parse(loc)
		if perr != nil {
			return time.Since(t0), false
		}
		req2, rerr := http.NewRequestWithContext(req.Context(), http.MethodGet, next.String(), nil)
		if rerr != nil {
			return time.Since(t0), false
		}
		req2.Header.Set("User-Agent", ghUserAgent)
		req2.Header.Set("Accept", "*/*")
		resp2, derr := c.Do(req2)
		if derr != nil {
			return time.Since(t0), false
		}
		defer resp2.Body.Close()
		code = resp2.StatusCode
		if code < 200 || code >= 300 {
			return time.Since(t0), false
		}
		if _, err := io.CopyN(io.Discard, resp2.Body, int64(minBody)); err != nil && err != io.EOF {
			return time.Since(t0), false
		}
	} else if code >= 200 {
		// 必须真把正文搬回来一段，只拿到响应头不算通。
		// 2026-12-30 实机：2606:50c0:8003::215 探针 461ms 判活，紧接着反代
		// read: connection reset by peer 与 dial i/o timeout 连着来 —— 只握个手、
		// 读一个字节，分辨不出"能传数据"和"只肯给个头"。
		// 口径：读到 minBody 或正文结束（EOF）任一达成即算通；中途读错误判死。
		// 筛选传 sieveProbeMinBody（8KB），选中后的完整校验传 fetchProbeMinBody（64KB）。
		if _, err := io.CopyN(io.Discard, resp.Body, int64(minBody)); err != nil && err != io.EOF {
			return time.Since(t0), false
		}
	}
	dur := time.Since(t0)
	if dur > totalLimit {
		return dur, false
	}
	return dur, true
}
