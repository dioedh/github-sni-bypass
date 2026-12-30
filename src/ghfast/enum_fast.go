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
	enumBudget       = 8 * time.Second // 整圈窗口：单条 2 秒判死、但一整圈（含官方网段全部 /32）要留够时间，否则测不完就回落成连自己
	fetchProbeMinBody = 64 << 10 // 实测必须真搬回的正文字节数：读到这么多或读到正文结束都算通
)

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
					d, pass := e.probeOne(domain, ip, sni, path)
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

	select {
	case h := <-res:
		return &h
	case <-time.After(enumBudget):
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
	t0 := time.Now()
	if path == "" {
		path = "/"
	}
	verify := domain
	if sni != "" && sni != domain {
		verify = sni
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := net.Dialer{Timeout: portScanTimeout}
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
		TLSHandshakeTimeout:   portScanTimeout,
		ResponseHeaderTimeout: httpsScanTimeout,
		DisableKeepAlives:     true,
	}
	defer tr.CloseIdleConnections()
	c := &http.Client{
		Transport: tr,
		Timeout:   probeBudget,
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
	if code >= 500 || code == 400 {
		return time.Since(t0), false
	}
	if code >= 200 && code < 300 {
		// 必须真把正文搬回来一段，只拿到响应头不算通。
		// 2026-12-30 实机：2606:50c0:8003::215 探针 461ms 判活，紧接着反代
		// read: connection reset by peer 与 dial i/o timeout 连着来 —— 只握个手、
		// 读一个字节，分辨不出"能传数据"和"只肯给个头"。
		// 口径：读到 16KB 或正文结束（EOF）任一达成即算通；中途读错误判死。
		if _, err := io.CopyN(io.Discard, resp.Body, int64(fetchProbeMinBody)); err != nil && err != io.EOF {
			return time.Since(t0), false
		}
	}
	dur := time.Since(t0)
	if dur > probeBudget {
		return dur, false
	}
	return dur, true
}
