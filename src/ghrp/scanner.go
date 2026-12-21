// scanner.go —— 移植自 FastGithub 的「后台扫描 + 请求侧查表」层。
//
// 真源（shiftwinting/FastGithub，master）：
//   FastGithub.Scanner/GithubContext.cs                     → scanCtx
//   FastGithub.Scanner/GithubContextCollection.cs           → scanIndex.FindFastAddress
//   FastGithub.Scanner/GithubScanService.cs                 → scanAll / scanResults
//   FastGithub.Scanner/GithubOptions.cs                     → 四个判据常量（原样照搬）
//   FastGithub.Scanner/Middlewares/PortScanMiddleware.cs    → 443 端口，1s
//   FastGithub.Scanner/Middlewares/HttpsScanMiddleware.cs   → TLS + 首响应，5s
//   FastGithub.Scanner/Middlewares/ScanElapsedMiddleware.cs → Elapsed = 总耗时
//
// 结构差别只有一处（必须写明，不许含糊）：FastGithub 的扫描表只建 github.com 与
// api.github.com 两个域，其余域 FindFastAddress 返回空、回落到上游 DNS；
// 本模块是纯反代，36 个受管域都必须有表，所以把 Meta.ToGithubContexts 的展开算法
// 按 GHRP_DOMAINS 全量铺开，而不是只铺两个域。
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"fmt"
	"net/http"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 判据常量：与 FastGithub.Scanner/GithubOptions.cs 的默认值逐项一致。
// 改这里等于改扫描口径，必须同步 changelog 与静态断言。
const (
	scanPortTimeout  = 1 * time.Second // PortScanTimeout
	scanHTTPSTimeout = 5 * time.Second // HttpsScanTimeout
	scanPara         = 16              // 并发上限（对应 ConcurrentMiddleware）
	// scanKeepPerHost 是每域保留的可用边缘总数，取「候选面全部」：
	// 测过能用的地址一条都不丢，按实测耗时每 4 条切一组，组数不设上限
	// （上限只由 scanCandPerHost 候选面自然决定）；最后一组不满 4 条也保留。
	// 竞速时组内 4 条并发、组间串行：第 1 组全失败换第 2 组，再败换第 3 组……
	// 这样换链路或边缘劣化时永远是「换到下一组实测过的地址」，
	// 而不是回落到未实测的池子盲试。注意这不等于「一次全打」，见 raceN / raceWaves。
	scanKeepPerHost  = scanCandPerHost // 每域保留 = 每域试过的候选上限（全部可用都留）
	// scanGroupSize 是分组粒度：一组 4 条并发握手，全败才换下一组。
	// 组内并发、组间串行，这是「不一次全打」与「有备份可换」的折中。
	scanGroupSize    = 4
	// scanProbeEvery 是体检周期：每域只验当前生效的第 1 组（scanGroupSize 条），一小时一次。
	// 它不是「刷新全部数据」，而是兜住「某域长期没人访问、名单悄悄全坏」这个空窗：
	// 没有它，那类域第一次打开会先撞一次超时再补扫，用户感知就是「卡一下」。
	// 代价 14 域 × 4 条 × 约 6KB ≈ 336KB/小时 ≈ 8MB/天，
	// 比原来「每分钟一组」的 50MB/小时低 150 倍，也远低于「全量 16 条」的 0.84MB/次。
	scanProbeEvery   = 1 * time.Hour
	scanCandPerHost  = 16               // 每域每轮最多试 16 条候选（v6 单点在前，够覆盖活位，又不把后台拖成十几分钟）
	// scanStateTTL 是落盘扫描结果的有效期。重启不等于换网，名单必须直接复用；
	// 只有超过这个时长的旧结论才扔掉重扫。24 小时足够跨过任何一次手机重启，
	// 且 scanResults（1 小时体检）会持续刷新正在生效的那组的时间戳。
	scanStateTTL = 24 * time.Hour
)

// scanCtx 对应 GithubContext：可用性是 (域, IP) 二元组的属性，不是 IP 的属性。
type scanCtx struct {
	domain string
	ip     string
	avail  bool
	elaps  time.Duration
}

// scanIndex 对应 GithubContextCollection：扫描结果的唯一真源。
type scanIndex struct {
	mu    sync.Mutex
	set   map[string]*scanCtx  // 键 domain|ip
	cache map[string]string    // 域 → 上次选的 IP（对应 domainAdressCache）
	done  map[string]time.Time // 域 → 最近一次扫完的时刻，区分「没扫过」与「扫过但全不可用」
	// last 是「上轮实测通过过」的条目，照 GithubContextCollection 的集合语义：
	// Available 只在 true/false 之间翻转，条目不会因为一次失败从集合里消失。
	// 本轮全灭时先拿它顶上，再交给后台补扫，而不是立刻回 502。
	last map[string][]string
}

func newScanIndex() *scanIndex {
	return &scanIndex{set: map[string]*scanCtx{}, cache: map[string]string{}, done: map[string]time.Time{}, last: map[string][]string{}}
}

func scanKey(domain, ip string) string { return domain + "|" + ip }

// loadScanState 把上一轮落盘的「实测通过」名单读回扫描表。
//
// 口径：重启是重启，不是换网。用户重启手机，链路、运营商、基站都没变，
// 上一轮验过的边缘照样可用，没有任何理由把它扔掉再花几十秒全量重扫。
// 只有盘上没有文件（第一次装模块）才是真的冷启动。
//
// 不按时间丢弃：候选面永远来自权威段（meta）+ hint + 系统 DNS，这是「有哪些 IP」；
// 名单只回答「哪个快」。关机很久后旧 IP 变慢或不可达，请求侧竞速与 rankEdges 的
// 下沉会把它挤到候选末尾，不会卡住请求；反过来按时间把名单扔一次，换到的
// 只是一次几十秒全量扫描，净亏。真正该只看时间的只有一件事——别让 done 陈旧，
// 所以这里把各域的最近扫完时刻记为「刚接受」，由持续复扫不断刷新。
func (p *proxy) loadScanState() {
	if p.scanPath == "" {
		return
	}
	b, err := os.ReadFile(p.scanPath)
	if err != nil {
		log.Printf("[scan] 无历史扫描结果（首次装模块或已被清除），本轮走全量扫描")
		return
	}
	now := time.Now()
	n := 0
	for _, ln := range strings.Split(string(b), "\n") {
		fs := strings.Fields(ln)
		if len(fs) < 4 {
			continue
		}
		ms, e1 := strconv.ParseInt(fs[2], 10, 64)
		if e1 != nil {
			continue
		}
		d := strings.ToLower(fs[0])
		ip := fs[1]
		p.scan.set[scanKey(d, ip)] = &scanCtx{domain: d, ip: ip, avail: true, elaps: time.Duration(ms) * time.Millisecond}
		p.scan.rememberGood(d, ip)
		n++
	}
	// 各域一律记为「刚接受」：名单已经读进来了，就不该在第一轮 scanAll 里再被扫一遍。
	// 之后的 scanResults（1 小时体检）会带着新实测结果刷新这个时刻。
	for d := range p.scan.last {
		p.scan.done[d] = now
	}
	log.Printf("[scan] 载入上一轮扫描结果 %d 条 / %d 域（耗时将在使用时按当前链路实测刷新）", n, len(p.scan.done))
}

// saveScanState 把当前「实测通过」的 (域,IP) 连同耗时与最近扫完时刻整体落盘。
// 写临时文件再 rename，避免掉电/被 kill 时留下半个文件把下次启动读崩。
func (p *proxy) saveScanState() {
	if p.scanPath == "" {
		return
	}
	p.scan.mu.Lock()
	var b strings.Builder
	for _, c := range p.scan.set {
		if !c.avail {
			continue
		}
		at := p.scan.done[c.domain]
		if at.IsZero() {
			at = time.Now()
		}
		fmt.Fprintf(&b, "%s %s %d %d\n", c.domain, c.ip, c.elaps.Milliseconds(), at.Unix())
	}
	p.scan.mu.Unlock()
	if b.Len() == 0 {
		return
	}
	tmp := p.scanPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o666); err != nil {
		return
	}
	_ = os.Chmod(tmp, 0o666)
	if err := os.Rename(tmp, p.scanPath); err != nil {
		return
	}
	_ = os.Chmod(p.scanPath, 0o666)
}

// scanFresh 判断某域是否已有「足够新」的实测结论，有就跳过本轮全量扫描。
// 这是「重启不再扫几十秒」的执行点：loadScanState 把名单填进来之后，
// scanAll 逐域问一遍，全都有新鲜数据就一条都不扫。
func (p *proxy) scanFresh(host string) bool {
	p.scan.mu.Lock()
	defer p.scan.mu.Unlock()
	t, ok := p.scan.done[host]
	if !ok || time.Since(t) > scanStateTTL {
		return false
	}
	return len(p.scan.last[host]) > 0
}

// topPerDomain 按域取「实测耗时最短的 n 条」，即该域当前生效的第 1 组。
// 体检只用它：只验正在被用的那一组，不碰备份组。
func (s *scanIndex) topPerDomain(n int) []*scanCtx {
	s.mu.Lock()
	defer s.mu.Unlock()
	byDom := map[string][]*scanCtx{}
	for _, c := range s.set {
		if !c.avail {
			continue
		}
		byDom[c.domain] = append(byDom[c.domain], c)
	}
	var out []*scanCtx
	for _, list := range byDom {
		for i := 1; i < len(list); i++ {
			for j := i; j > 0 && list[j].elaps < list[j-1].elaps; j-- {
				list[j], list[j-1] = list[j-1], list[j]
			}
		}
		if len(list) > n {
			list = list[:n]
		}
		out = append(out, list...)
	}
	return out
}

// addOrUpdate 对应 GithubContextCollection.AddOrUpdate：已有条目只更新耗时与可用性。
func (s *scanIndex) addOrUpdate(c *scanCtx) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := scanKey(c.domain, c.ip)
	if old, ok := s.set[k]; ok {
		old.elaps = c.elaps
		old.avail = c.avail
	} else {
		s.set[k] = c
	}
	// 集合语义：本条这一轮通过，就记进该域的「上轮已验活」，条目永不因一次失败被删。
	if c.avail {
		s.rememberGood(c.domain, c.ip)
	}
}

// rememberGood 把一条已验活的 IP 记进 last（按耗时旧序保留、去重、最多 4 条）。
// 调用方已持锁。
func (s *scanIndex) rememberGood(domain, ip string) {
	list := s.last[domain]
	for _, x := range list {
		if x == ip {
			return
		}
	}
	list = append(list, ip)
	if len(list) > scanKeepPerHost {
		list = list[len(list)-scanKeepPerHost:]
	}
	s.last[domain] = list
}

// findFastAddress 照抄 GithubContextCollection.FindFastAddress 的选优规则：
//  ① 上次给该域用的 IP 若这一轮仍标 Available，就继续用它（避免同域来回跳）；
//  ② 否则在该域所有 Available 里取 Elapsed 最小的那条，并写回 cache；
//  ③ 一条可用都没有就清掉 cache、返回空。
func (s *scanIndex) findFastAddress(domain string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ip, ok := s.cache[domain]; ok {
		if c, ok := s.set[scanKey(domain, ip)]; ok && c.avail {
			return ip
		}
	}
	var best *scanCtx
	for _, c := range s.set {
		if !c.avail || c.domain != domain {
			continue
		}
		if best == nil || c.elaps < best.elaps {
			best = c
		}
	}
	if best == nil {
		delete(s.cache, domain)
		return ""
	}
	s.cache[domain] = best.ip
	return best.ip
}

// fastList 取该域可用边缘的前 n 条（按耗时升序）。FastGithub 只回一条 IP，这里多留
// 几条是因为 Android 上单条 v6 边缘连用会劣化（实测 190ms → 3.5s），需要一次备用，
// 但绝不允许再退回「铺全族现场盲试」。
func (s *scanIndex) fastList(domain string, n int) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	type kv struct {
		ip string
		ms time.Duration
	}
	var list []kv
	for _, c := range s.set {
		if c.avail && c.domain == domain {
			list = append(list, kv{c.ip, c.elaps})
		}
	}
	for i := 1; i < len(list); i++ {
		for j := i; j > 0 && list[j].ms < list[j-1].ms; j-- {
			list[j], list[j-1] = list[j-1], list[j]
		}
	}
	out := make([]string, 0, n)
	for i, v := range list {
		if i >= n {
			break
		}
		out = append(out, v.ip)
	}
	// 本轮一条可用都没有：先用「上轮已验活」顶上（Available 翻转语义），
	// 真没有历史再返回空，交给 dialUpstream 秒级失败 + kickScan。
	if len(out) == 0 {
		if l := s.last[domain]; len(l) > 0 {
			return append([]string{}, l...)
		}
	}
	return out
}

// scanned 判断该域是否已扫过至少一轮：区分「冷启动，还没表」与「扫过但全不可用」。
func (s *scanIndex) scanned(domain string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.done[domain]
	return ok
}

func (s *scanIndex) markDone(domain string) {
	s.mu.Lock()
	s.done[domain] = time.Now()
	s.mu.Unlock()
}

// prune 把该域可用条目裁到 scanKeepPerHost 条（留最快的）。
func (s *scanIndex) prune(domain string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var av []*scanCtx
	for _, c := range s.set {
		if c.domain == domain && c.avail {
			av = append(av, c)
		}
	}
	for i := 1; i < len(av); i++ {
		for j := i; j > 0 && av[j].elaps < av[j-1].elaps; j-- {
			av[j], av[j-1] = av[j-1], av[j]
		}
	}
	for i := scanKeepPerHost; i < len(av); i++ {
		delete(s.set, scanKey(domain, av[i].ip))
	}
}

// ---------- 扫描管道：PortScan → HttpsScan → ScanElapsed ----------

// scanOne 对一条 (域,IP) 走完整管道。ok=false 表示端口阶段就失败（不进集合）。
func (p *proxy) scanOne(ctx context.Context, host, ip string) (*scanCtx, bool) {
	c := &scanCtx{domain: host, ip: ip, avail: false}
	t0 := time.Now()

	// ① PortScanMiddleware：443 端口连通，1s 预算。
	pctx, pcancel := context.WithTimeout(ctx, scanPortTimeout)
	conn, err := p.dialRaw(pctx, host, ip)
	pcancel()
	if err != nil {
		return c, false
	}
	conn.Close()

	// ② HttpsScanMiddleware：TLS + 首响应，5s 预算；判据=「这条边缘在服务这个域」。
	hctx, hcancel := context.WithTimeout(ctx, scanHTTPSTimeout)
	c.avail = p.probeHTTPS(hctx, host, ip)
	hcancel()

	// ③ ScanElapsedMiddleware：总耗时即 Elapsed（端口 + 握手 + 首响应）。
	c.elaps = time.Since(t0)
	return c, true
}

// dialRaw 建一条到 ip:443 的 TCP 连接：-direct 清单内的域先直连，失败再走本地 SOCKS
// （ciadpi 分片会打断这类域的握手，与 dialUpstream 的 directHost 口径一致）。
func (p *proxy) dialRaw(ctx context.Context, host, ip string) (net.Conn, error) {
	direct := false
	for _, d := range p.direct {
		if strings.TrimSpace(d) == host {
			direct = true
			break
		}
	}
	if direct {
		if c, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(ip, "443")); err == nil {
			return c, nil
		}
	}
	return dialTarget(ctx, ip, "443")
}

// probePathFor 是「按域分口径」的探针路径。FastGithub 只给 github.com / api.github.com
// 建表，这两个域根路径本来就 200，所以它 `HttpsScan` 里一行 `RequestUri = https://{ip}`
// 就够；资源族根路径在 Fastly 上不是稳定答案（同一 POP 上 raw 一族可能回 400），
// 这一半它没写，是我们按域语义补的：探针走一条真实存在的公开资源路径。
// 实际使用的路径会随判死日志一起打出来，便于对账。
func probePathFor(host string) string {
	switch host {
	case "raw.githubusercontent.com", "raw.github.com":
		return "/github/gitignore/main/README.md"
	}
	return "/"
}

// looksLikePagesNoSite 认 GitHub Pages 的「没有这个站点」错误页（正文级指纹）。
func looksLikePagesNoSite(body string) bool {
	sl := strings.ToLower(body)
	return strings.Contains(sl, "site not found") || strings.Contains(sl, "github pages site here")
}

// looksLikeEmptyAck 认「共享前置接住请求但不服务本域」的空壳应答：
// 状态 200、正文只有 OK 这类几个字节的占位，且没有该域任何真实内容。
// 这是与 looksLikePagesNoSite 同一类的判定——都在回答「这条边缘到底在不在服务这个前端」，
// 只是一种给 HTML 错误页，一种给空壳。
// 只留字母再判：探针读的是裸流，chunked 应答会把长度行带进正文（实测 "4 OK 0"，
// 即 chunk 4 + OK + 结束块），直接比字符串会漏判——2026-12-21 现场 avatars 20.207.73.89
// 就是以 "4 OK 0" 被判成可用。真实资源域的任何答案（README、头像、包体、404 文本）
// 去字母后都远不止 "ok"，误杀面为零。
func looksLikeEmptyAck(body string) bool {
	var b strings.Builder
	for _, r := range strings.ToLower(body) {
		if r >= 'a' && r <= 'z' {
			b.WriteRune(r)
		}
	}
	sl := b.String()
	return sl == "" || sl == "ok"
}
// probeHTTPS 是 HttpsScanMiddleware 的 Go 版：
// 建 TLS（SNI/front 口径与出站一致）→ 按域探针路径发 GET 且 `Host: host` → 读状态行与 Server 头。
// 判据与 FastGithub 对齐，并按本模块的域语义收敛：
//   - 400/405/501 这类协议级错误码判死（边缘不在服务这个前端）；
//   - 主域（github.com 等严格根路径）4xx 判死；
//   - githubusercontent 族根路径 404 是正常业务答案（该族根路径本来就 404），放行；
//   - 其余 2xx/3xx 直接可用。
var probeLogMu sync.Mutex
var probeLogged = map[string]bool{}

// logProbeOnce 每域只记一条判死/通过样例：一次扫描 576 条，全记会把日志冲掉，
// 但每个域的第一条样例足以判定「判据错」还是「候选真死」。
func logProbeOnce(kind, host, ip, why string) {
	probeLogMu.Lock()
	k := kind + host
	if probeLogged[k] {
		probeLogMu.Unlock()
		return
	}
	probeLogged[k] = true
	probeLogMu.Unlock()
	log.Printf("[scan] %s样例 %s %s: %s", kind, host, ip, why)
}

func (p *proxy) probeHTTPS(ctx context.Context, host, ip string) bool {
	raw, err := p.dialRaw(ctx, host, ip)
	if err != nil {
		logProbeOnce("判死", host, ip, "建连:"+err.Error())
		return false
	}
	tc := tls.Client(raw, &tls.Config{
		ServerName: frontFor(host),
		RootCAs:    p.roots,
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
	})
	defer tc.Close()
	if herr := tc.HandshakeContext(ctx); herr != nil {
		logProbeOnce("判死", host, ip, "握手:"+herr.Error())
		return false
	}
	_ = tc.SetDeadline(time.Now().Add(scanHTTPSTimeout))
	req := "GET " + probePathFor(host) + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: ghrp-scan\r\nAccept: */*\r\nConnection: close\r\n\r\n"
	if _, werr := io.WriteString(tc, req); werr != nil {
		logProbeOnce("判死", host, ip, "写请求:"+werr.Error())
		return false
	}
	code, server, body := readStatusAndServer(tc)
	// 资源族（Fastly usercontent / githubassets）判据只看两件事：
	//   1) 连不上（dial / 握手 / 写请求失败）= 死；
	//   2) 回 GitHub Pages「没有这个站点」页 = 这条边缘不服务这个前端 = 死。
	// 其余状态码一律算活：这一族根路径（以及任何探针路径）的 400/403/404/500 都是
	// 它对「这条具体请求」的业务答案，拿它们判死会把整表扫空——v5.5.0 掉到 22 通
	// 就是这套判据被当成扫描判据用出来的。
	if isFastlyFamily(host) {
		if code == 0 || looksLikePagesNoSite(body) || (code == http.StatusOK && looksLikeEmptyAck(body)) {
			logProbeOnce("判死", host, ip, fmt.Sprintf("状态码=%d 路径=%s 正文=%q", code, probePathFor(host), body))
			return false
		}
		logProbeOnce("可用", host, ip, fmt.Sprintf("状态码=%d server=%q 路径=%s 正文=%q", code, server, probePathFor(host), body))
		return true
	}
	if code == 0 || badEdgeStatus(code) {
		logProbeOnce("判死", host, ip, fmt.Sprintf("状态码=%d server=%q 路径=%s 正文=%q", code, server, probePathFor(host), body))
		return false
	}
	if _, isCore := coreHost(host); isCore && code >= 400 && code < 500 {
		logProbeOnce("判死", host, ip, fmt.Sprintf("核心域4xx=%d 路径=%s", code, probePathFor(host)))
		return false
	}
	// Fastly 族回 Pages 的「没有这个站点」错误页 = 这条边缘不服务这个前端，
	// 不能因为「404 是资源域正常业务答案」就把它放进表里（放进去浏览器就会拿到 404/慢超时）。
	if code == http.StatusNotFound && isFastlyFamily(host) && looksLikePagesNoSite(body) {
		logProbeOnce("判死", host, ip, "Pages无此站点:"+body)
		return false
	}
	// FastGithub 用 `Server: GitHub.com` 确认「这条边缘确实在服务 GitHub」。
	// 本模块的硬校验是 TLS（RootCAs + SNI=front），Server 只做软校验：
	// 头为空不判（不同 Fastly POP 的响应头不全），明确是别家服务端才判死。
	if sl := strings.ToLower(server); sl != "" &&
		!strings.Contains(sl, "github") && !strings.Contains(sl, "varnish") && !strings.Contains(sl, "fastly") {
		logProbeOnce("判死", host, ip, "别家服务端 server="+server)
		return false
	}
	logProbeOnce("可用", host, ip, fmt.Sprintf("状态码=%d server=%q 路径=%s 正文=%q", code, server, probePathFor(host), body))
	return true
}

// readStatusAndServer 读状态行与响应头里的 Server（不读正文）。
// 保留 Server 是照 FastGithub HttpsScanMiddleware 的口径——它用 Server: GitHub.com
// 判定「这条边缘确实在服务 GitHub」；本模块的等价判定由 TLS 校验（RootCAs + SNI）承担，
// Server 只作日志取证。
func readStatusAndServer(r io.Reader) (int, string, string) {
	br := bufio.NewReader(r)
	line, err := br.ReadString('\n')
	if err != nil && line == "" {
		return 0, "", ""
	}
	code := 0
	if f := strings.Fields(line); len(f) >= 2 {
		code, _ = strconv.Atoi(f[1])
	}
	server := ""
	for i := 0; i < 32; i++ {
		h, herr := br.ReadString('\n')
		if herr != nil && h == "" {
			break
		}
		h = strings.TrimRight(h, "\r\n")
		if h == "" {
			break
		}
		if len(h) > 7 && strings.EqualFold(h[:7], "server:") {
			server = strings.TrimSpace(h[7:])
		}
	}
	// 2xx 也要读一小段正文：共享前置「接住但不服务本域」时，状态行与响应头全正常
	// （连 x-github-request-id 都有），只有正文能认出来。实测 2026-12-21：
	// 20.205.243.169 对 raw 的探针路径回 200 + "OK" 4 字节，照旧判据把它当活位，
	// 直连竞速选中后浏览器永远拿 4 字节 "OK"，raw 内容一条都取不到。
	// 非 2xx/3xx 时读正文的另一半用途不变：400 的来源只有靠正文能区分
	// （Fastly「unknown domain」/ 前端拒 SNI / 本地代理回错都会给 400，头可能一模一样）。
	if code >= 400 || code == http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(br, 700))
		cleaned := strings.Join(strings.Fields(string(raw)), " ")
		if cleaned != "" {
			return code, server, cleaned
		}
	}
	return code, server, ""
}

// ---------- 扫描有三个触发点，没有高频周期任务 ----------
// 与 FastGithub 的差别就在这一节：那边是 GithubFullScanHostedService(2h) +
// GithubResultScanHostedService(1min) 两条常驻循环。这边是——
//   ① 启动时一次 scanAll（盘上有名单即整域跳过，等价于「只有第一次装模块才全量扫」）；
//   ② 请求侧即时探测（dialUpstreamRace 发现已知好 IP 偏慢/超时时调 kickScan）；
//   ③ 每 scanProbeEvery(1h) 一次体检（scanResults），只验每域当前生效的第 1 组。
// ③ 存在的唯一理由是兜住「某域长期没人访问、名单悄悄全坏」这个瞬时探测覆盖不到的空窗。
// 为什么不是「全量复扫」：全量是每域 16 条、一次 0.84MB；只验第 1 组是每域 4 条、
// 0.336MB 每小时。备份组不体检，其时效由「第 1 组出现坏点即 kickScan 整域重扫」保证。

// scanResultLoop 是体检线：每 scanProbeEvery 对每域当前生效的第 1 组复测一次。
// 它不追求「数据全新鲜」，只追求「正在被用的那几条不会悄悄死掉」。
func (p *proxy) scanResultLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(scanProbeEvery):
		}
		p.scanResults(ctx)
	}
}

// scanResults 体检一轮：每域只测「实测耗时最短的 scanGroupSize 条」。
// 任一条失败即判该域出现坏点，交给 kickScan 把整域候选面重扫——
// 备份组本身不体检，它们的新鲜度靠这条路补，而不是每次把 16 条全测一遍。
func (p *proxy) scanResults(ctx context.Context) {
	list := p.scan.topPerDomain(scanGroupSize)
	if len(list) == 0 {
		return
	}
	sem := make(chan struct{}, scanPara)
	var wg sync.WaitGroup
	var fmu sync.Mutex
	failed := map[string]bool{}
	for _, c := range list {
		wg.Add(1)
		sem <- struct{}{}
		go func(c *scanCtx) {
			defer wg.Done()
			defer func() { <-sem }()
			n, ok := p.scanOne(ctx, c.domain, c.ip)
			if !ok || !n.avail {
				if ok {
					// 端口通但 TLS/首响应不合格：这是明确的坏点，记成不可用。
					p.scan.addOrUpdate(n)
				}
				fmu.Lock()
				failed[c.domain] = true
				fmu.Unlock()
				return
			}
			p.scan.addOrUpdate(n)
			// 体检成功同样是一次「该域结论刚被刷新」，必须刷 done：
			// 不刷的话 scanFresh 会在 scanStateTTL 之后变 false，scanAll 又把整域重扫。
			p.scan.markDone(n.domain)
		}(c)
	}
	wg.Wait()
	for h := range failed {
		p.kickScan(h)
	}
	p.saveScanState()
	log.Printf("[scan] 体检完成：%d 条（每域第 1 组），发现坏点 %d 域已触发重扫", len(list), len(failed))
}

func (p *proxy) scanAll(ctx context.Context, hosts []string) {
	// 每个域自成一组：**该域扫完就 markDone**，不等其余域全部扫完。
	// 域内同样是逐条流式写入（scanOne 一返回就 addOrUpdate），所以第一条可用边缘
	// 被验出的一刻，fastList / 竞速立刻就能用上它——不必等整域、更不必等整轮扫完。
	sem := make(chan struct{}, scanPara)
	scanHost := func(h string) {
		ips := p.scanOrder(p.poolFor(h))
		if len(ips) == 0 {
			p.scan.markDone(h)
			return
		}
		var (
			hw      sync.WaitGroup
			cmu     sync.Mutex
			nAvail  int
			stopped bool
		)
		for _, ip := range ips {
			cmu.Lock()
			stop := stopped
			cmu.Unlock()
			if stop {
				break
			}
			hw.Add(1)
			sem <- struct{}{}
			go func(ip string) {
				defer hw.Done()
				defer func() { <-sem }()
				c, ok := p.scanOne(ctx, h, ip)
				if !ok {
					return
				}
				p.scan.addOrUpdate(c)
				if c.avail {
					cmu.Lock()
					nAvail++
					if nAvail >= scanKeepPerHost {
						stopped = true
					}
					cmu.Unlock()
				}
			}(ip)
		}
		hw.Wait()
		p.scan.prune(h)
		p.scan.markDone(h)
	}
	// 主站与 API 先扫完再放其余：这两个域决定「第一次能不能打开仓库子页」，
	// 让它们独占那 16 个探测位，而不是跟十几个后台域一起抢。
	// 其余域照常并发，谁先测出可用边缘谁先进表，不存在「全部测完才启用」。
	lead := 2
	if len(hosts) < lead {
		lead = len(hosts)
	}
	skipped := 0 // 只在主循环里累加，不进 goroutine，无竞态
	var wg sync.WaitGroup
	for i, h := range hosts {
		// 已有上一轮实测结论就直接沿用：重启不重扫，这是本函数的唯一例外，
		// 也是「开机不再挂几十秒」的关键。名单过期（scanStateTTL）或为空才扫。
		if p.scanFresh(h) {
			skipped++
			continue
		}
		if i < lead {
			scanHost(h)
			continue
		}
		wg.Add(1)
		go func(h string) {
			defer wg.Done()
			scanHost(h)
		}(h)
	}
	wg.Wait()
	if skipped > 0 {
		log.Printf("[scan] 全量扫描完成：%d 域（另有 %d 域沿用上一轮结果，未重扫）", len(hosts)-skipped, skipped)
	} else {
		log.Printf("[scan] 全量扫描完成：%d 域", len(hosts))
	}
	p.saveScanState()
}

// scanOrder 照 FastGithub `IPRange.From(...).OrderBy(item => item.Size)` 的口径：
// 小段（单点/窄段）先扫、大段垫后。落到我们的候选面上等价于
// 「IPv6 单点优先 → v4 单点优先 → 段族模板垫后」，并把上限截到 scanCandPerHost。
// 原来「内置模板优先、活位排在 8 条之后」正是活位永远进不了扫描表的原因。
func (p *proxy) scanOrder(ips []string) []string {
	var v6, v4 []string
	seen := make(map[string]bool, len(ips))
	for _, ip := range ips {
		if ip == "" || seen[ip] {
			continue
		}
		seen[ip] = true
		if strings.Contains(ip, ":") {
			v6 = append(v6, ip)
			continue
		}
		v4 = append(v4, ip)
	}
	out := make([]string, 0, len(v6)+len(v4))
	out = append(out, v6...)
	out = append(out, v4...)
	if len(out) > scanCandPerHost {
		out = out[:scanCandPerHost]
	}
	return out
}

// kickScan 在某域可用集全空、或已知好 IP 明显劣化时唤醒一次后台补扫
func (p *proxy) kickScan(host string) {
	p.kickMu.Lock()
	if p.kickAt == nil {
		p.kickAt = map[string]time.Time{}
	}
	// 同一域的补扫防抖：一次补扫要扫满该域候选面（约 16 条 ≈ 100KB 的 TLS 握手），
	// 30 秒一档会让持续偏慢的域每分钟烧掉几百 KB。10 分钟一档既保证「慢了就会换」，
	// 又不会在后台造成可观流量。
	if t, ok := p.kickAt[host]; ok && time.Since(t) < 10*time.Minute {
		p.kickMu.Unlock()
		return
	}
	p.kickAt[host] = time.Now()
	p.kickMu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		ips := p.scanOrder(p.poolFor(host))
		var wg sync.WaitGroup
		for _, ip := range ips {
			wg.Add(1)
			go func(ip string) {
				defer wg.Done()
				if c, ok := p.scanOne(ctx, host, ip); ok {
					p.scan.addOrUpdate(c)
				}
			}(ip)
		}
		wg.Wait()
		p.scan.prune(host)
		p.scan.markDone(host)
		p.saveScanState()
		// 补扫是「现场救急」写出的新结论，必须立刻落盘：
		// 否则紧接着的一次重启又会丢掉刚验活的边缘，重新回到全量扫描。
		log.Printf("[scan] 补扫完成：%s", host)
	}()
}
