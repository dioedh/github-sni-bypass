// 候选来源与使用：按域问设备自己的解析器，拿到的地址直接用于真实请求，不做预连探测。
//
// 这一版把「预热」和「探测」整条删掉，根因是 2027-01-01 本机实测：
//
//	12:42:54 枚举：github.com 解析答案 1 条里选出 20.205.243.166
//	12:43:57 反代：github.com 候选 1 条全部连不上：dial tcp 20.205.243.166:443: i/o timeout
//
// 同一个 IP，前一分钟 TCP+TLS 都过（直连 curl 200、tls 0.25s），真转发时 SYN 就被丢。
// 矩阵实测同样是「第一个组合成功、之后同 IP 连续三次 timeout」。
// 结论：这条链路对同一目标 IP 的重复建连有限速/丢弃，**每个 IP 的第一次连接就是可用配额**。
// 所以任何「先连一次探路、Close 后再连一次真用」的设计都会自毁——预热等于把全部受管域的配额提前烧光，
// 用户一打开就是全灭。FastGithub 的 ConnectCallback 正是「边试边用、连上即用」，
// 这里照它的语义：候选只在真实请求时按顺序建连，第一个成功的那条直接承载这次请求。
//
// 候选来源仍是解析优先：
//
//	· 设备解析器的答案一定服务这个域（不会出现「TLS 通但 HTTP 403」——2027-01-01 段表选出的
//	  143.55.70.1 就是这种假命中）；
//	· 解析拿不到（流量线路被污染/53 被丢）时，用官方网段展开兜住，逐条边试边用。
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// 建连并发闸：用户定死的硬上限 12，不得提高（32 路会被判成扫描）。
	probeConcurrency = 12

	// 以下四个值逐条对齐 FastGithub.DomainResolve：
	//
	//   upConnTimeout       本模块「转发时的建连预算」，FastGithub 用 5 秒；这里沿用原值 8 秒，
	//                       因为 2027-01-01 实测 github.githubassets.com 的 IPv6 建连要 8 秒才回 404。
	//   connectProbeTimeout IPAddressService.connectTimeout —— 测时延的 TCP 连接超时。
	//   maxIPLogCount       DomainResolver.MAX_IP_COUNT —— 只是日志里「前几条」的展示条数，
	//                       **不是候选上限**：FastGithub 的 GetAddressesAsync 返回全部可连地址，
	//                       MAX_IP_COUNT 只在 TestSpeedAsync 里比较前后 3 条变了没（DomainResolver.cs:93-98）。
	//                       原来这里当成截断用（每域只留 3 条），候选面被砍窄，实测 assets 解析 8 条
	//                       只 3 条可连、一条抖就整域重来。
	//   domainAddrTTL       IPAddressService.domainAddressExpiration —— 域名-IP 关系缓存 10 分钟。
	//   elapsedTTL          normalElapsedExpiration —— 时延缓存 5 分钟。
	//   elapsedFailTTL      problemElapsedExpiration —— 本机网络问题时时延缓存 1 分钟。
	upConnTimeout       = 8 * time.Second
	connectProbeTimeout = 5 * time.Second
	maxIPLogCount       = 3
	domainAddrTTL       = 10 * time.Minute
	elapsedTTL          = 5 * time.Minute
	elapsedFailTTL      = 1 * time.Minute
)

// addrState 是单个域的选路状态，字段与 FastGithub 的 IPAddressService 缓存一一对应。
type addrState struct {
	mu       sync.Mutex
	cand     []string           // 按延迟升序、只含连得上的地址（= GetAddressesAsync 的返回）
	stamp    time.Time          // 上次算完的时刻
	ttl      time.Duration      // 本次结果的有效期：有候选走 domainAddrTTL，没候选走 elapsedFailTTL
	inflight bool               // 同一域同一时刻只允许一次解析+测速
	done     chan struct{}      // 正在进行的那一轮，close 即表示算完（同域并发请求在此等结果）
	ely      map[string]elapsed // 地址 -> 时延缓存（成功 elapsedTTL、失败 elapsedFailTTL）
	lastLog  string             // 上次打日志时的前几条候选，没变就不再打（后台每秒一轮）
}

// elapsed 是一条地址的测速结果，对应 FastGithub 的 AddressElapsed。
type elapsed struct {
	d  time.Duration
	at time.Time
	ok bool
	// local 标记这次失败是不是本机网络不可用（网卡 down / 网络不可达）。
	// FastGithub 按它分层：本机网络问题 elapsedFailTTL 就重测，其余失败按 elapsedTTL。
	local bool
}

var (
	stateMu sync.Mutex
	states  = map[string]*addrState{}

	// 段表只做一件事：界定 iptables 接管范围（哪些目的地址的 443 进引擎）。
	// 它不参与候选选择——候选按 FastGithub 的口径 100% 来自 DNS。
	webSegs   []*net.IPNet
	webSegsMu sync.Mutex

	// verifySegs 是「官方地址白名单」，与 webSegs 分工不同，不能合成一个变量：
	//   webSegs    界定 iptables 接管哪些目的地址，只取 meta 的 web 键；
	//   verifySegs 判定 DNS 解析出来的地址是不是 GitHub 自己的，取全部服务键。
	// 合成一个变量会出事：api.github.com 的真地址 20.205.243.168 只在 api 键里，
	// web 键零命中，拿 web 池判定会把它当假地址剔掉（2027-01-02 按 meta.json 实测）。
	verifySegs   []*net.IPNet
	verifySegsMu sync.Mutex
)

// verifyPoolKeys 是核验池纳入的服务键，顺序照 meta 顶层顺序。
// actions（5790 段）不纳入：那是 Actions 跑任务的出口机器，不承载
// github.com / api / gist 这些反代域，纳进来只会把无关地址判成真。
var verifyPoolKeys = []string{
	"web", "api", "git", "pages", "hooks", "importer", "packages",
	"shared_ingress", "copilot", "codespaces", "github_enterprise_importer", "actions_macos",
}

// 内置段表：GitHub 官方 meta 的 web 段（2027-01-02 现拉，IPv4 115 段）。
// 只在读不到 state/meta.json 时用，作用仅是「接管哪些目的地址」。
// 官方改段后重拉一次 api.github.com/meta 的 web 键覆盖本列表即可（重拉命令记在 changelog 里）。
var builtinWeb = []string{
	"192.30.252.0/22",
	"185.199.108.0/22",
	"140.82.112.0/20",
	"143.55.64.0/20",
	"20.205.243.166/32",
	"20.205.243.161/32",
	"20.247.166.64/28",
	"20.6.7.16/28",
	"57.155.223.240/28",
	"20.87.245.0/32",
	"20.87.245.2/32",
	"4.237.22.38/32",
	"4.237.22.36/32",
	"4.196.32.112/28",
	"4.195.217.80/28",
	"4.228.31.150/32",
	"4.228.31.144/32",
	"20.207.73.82/32",
	"20.207.73.81/32",
	"4.187.247.160/28",
	"4.186.157.192/28",
	"135.235.149.144/28",
	"20.27.177.113/32",
	"20.27.177.119/32",
	"20.27.163.208/28",
	"20.200.245.247/32",
	"20.200.245.244/32",
	"20.175.192.147/32",
	"20.233.83.145/32",
	"20.233.83.148/32",
	"20.29.134.23/32",
	"20.29.134.22/32",
	"4.149.173.80/28",
	"172.194.155.208/28",
	"48.200.82.112/28",
	"48.202.10.80/28",
	"172.194.218.192/28",
	"172.139.64.112/28",
	"48.202.91.176/28",
	"57.166.80.144/28",
	"20.64.190.224/28",
	"20.199.39.232/32",
	"20.217.135.5/32",
	"20.217.135.1/32",
	"4.225.11.194/32",
	"4.225.11.199/32",
	"172.130.201.80/28",
	"4.225.187.240/28",
	"172.130.153.16/28",
	"172.130.45.112/28",
	"4.225.189.240/28",
	"172.130.18.192/28",
	"172.130.99.48/28",
	"20.250.119.67/32",
	"74.161.79.192/28",
	"4.163.8.144/28",
	"20.208.89.80/28",
	"20.208.91.0/28",
	"74.161.57.176/28",
	"134.112.58.160/28",
	"134.112.42.64/28",
	"20.215.35.144/28",
	"20.215.35.192/28",
	"20.215.35.208/28",
	"134.112.58.144/28",
	"20.215.35.176/28",
	"20.215.35.160/28",
	"134.112.58.176/28",
	"9.235.100.0/28",
	"4.232.238.192/28",
	"9.235.30.16/28",
	"9.235.83.0/28",
	"4.232.238.80/28",
	"9.235.30.32/28",
	"172.213.77.160/28",
	"9.235.28.112/28",
	"4.232.238.208/28",
	"4.208.26.197/32",
	"4.208.26.193/32",
	"4.207.215.240/28",
	"4.209.112.0/28",
	"4.209.111.112/28",
	"74.158.248.0/28",
	"20.26.156.215/32",
	"20.26.156.213/32",
	"20.26.58.32/28",
	"20.26.68.64/28",
	"4.159.108.160/28",
	"4.234.31.32/28",
	"4.159.197.192/28",
	"4.234.31.128/28",
	"4.158.254.48/28",
	"4.234.47.112/28",
	"20.254.76.112/28",
	"172.182.252.133/32",
	"172.182.252.130/32",
	"4.149.56.144/28",
	"4.236.95.112/28",
	"20.169.109.160/28",
	"20.172.24.160/28",
	"134.33.86.160/28",
	"4.249.131.164/32",
	"172.134.53.0/28",
	"172.131.120.80/28",
	"172.134.120.128/28",
	"172.170.96.144/28",
	"48.202.248.40/32",
	"40.121.125.208/28",
	"40.121.125.32/28",
	"40.121.125.192/28",
	"40.121.125.176/28",
	"40.121.125.144/28",
	"40.121.125.160/28",
	"40.121.125.128/28",
	"48.204.201.5/32",
}

// loadSegments 载入接管段表：先读 state/meta.json（上次刷新的结果），没有就用内置。
func loadSegments() {
	webSegsMu.Lock()
	defer webSegsMu.Unlock()
	webSegs = webSegs[:0]
	add := func(cidrs []string) {
		skip := 0
		for _, c := range cidrs {
			ip, n, err := net.ParseCIDR(c)
			if err != nil {
				logf("段表：%q 解析失败 %v，跳过", c, err)
				continue
			}
			// 只接管 IPv4：iptables（IPv4 版）装 v6 段会 exit 2，而且会把后面的段全带崩——
			// 2027-01-02 实测 117 段里 v4/v6 混排，装上第 3 条 v6 段就中止，链上只剩 5 条。
			if ip.To4() == nil {
				skip++
				continue
			}
			webSegs = append(webSegs, n)
		}
		if skip > 0 {
			logf("段表：跳过 %d 条 IPv6 段（本模块只接管 IPv4）", skip)
		}
	}
	if data, err := os.ReadFile(filepath.Join(stateDir, "meta.json")); err == nil {
		var m struct {
			Web []string `json:"web"`
		}
		if json.Unmarshal(data, &m) == nil && len(m.Web) > 0 {
			add(m.Web)
			logf("接管段表：读上次刷新的 meta.json，%d 段", len(webSegs))
		}
		// 同一份 meta.json 建核验池：接管只用 web 键，核验用全部服务键。
		loadVerifyPool(data)
	}
	if len(webSegs) == 0 {
		add(builtinWeb)
		logf("接管段表：用内置 %d 段", len(webSegs))
	}
}

// loadVerifyPool 用同一份 meta.json 建核验池：全部服务键、只取 IPv4、按 CIDR 去重。
// 读不到或解析失败时池保持为空，空池等于「核验未就绪」，inVerifyPool 一律放行：
// 首装那几分钟 meta.json 还没写到，此时按原样进候选、交给测速淘汰，
// 绝不拿内置接管段（14 条 web 快照）冒充全池——那份快照缺 api / git 的大头，
// 拿它判定会把 20.205.243.168 这类真地址当假地址剔掉。
func loadVerifyPool(data []byte) {
	verifySegsMu.Lock()
	defer verifySegsMu.Unlock()
	verifySegs = verifySegs[:0]
	if len(data) == 0 {
		return
	}
	var raw map[string]json.RawMessage
	if json.Unmarshal(data, &raw) != nil {
		return
	}
	seen := make(map[string]bool, 512)
	for _, k := range verifyPoolKeys {
		v, ok := raw[k]
		if !ok {
			continue
		}
		var cidrs []string
		if json.Unmarshal(v, &cidrs) != nil {
			continue
		}
		for _, c := range cidrs {
			if seen[c] {
				continue
			}
			ip, n, err := net.ParseCIDR(c)
			if err != nil || ip.To4() == nil {
				continue
			}
			seen[c] = true
			verifySegs = append(verifySegs, n)
		}
	}
	logf("核验池：%d 段（%d 个服务键合并去重，只判定解析答案真假，不参与接管）",
		len(verifySegs), len(verifyPoolKeys))
}

// verifyNotReady 只记一次「池还没建好」，避免每秒循环把日志刷满。
var verifyNotReady sync.Once

// inVerifyPool 判定一个地址在不在 GitHub 官方段池里。
// 池空（meta.json 还没到）一律放行：未就绪不等于地址假。
// IPv6 答案一律判否：本模块只接管 IPv4（iptables IPv4 版），v6 候选进了候选也连不上。
func inVerifyPool(addr string) bool {
	ip := net.ParseIP(addr)
	if ip == nil {
		return false
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	verifySegsMu.Lock()
	defer verifySegsMu.Unlock()
	if len(verifySegs) == 0 {
		verifyNotReady.Do(func() {
			logf("核验池：尚未建好（meta.json 未到），本轮解析答案原样进候选")
		})
		return true
	}
	for _, n := range verifySegs {
		if n.Contains(ip4) {
			return true
		}
	}
	return false
}

// 引擎自己发出的 DNS 查询怎么避免被 AdGuard 改道：
//
// nat OUTPUT 里 GHFAST 链之后的 ADGUARD 链会把 uid0/gid0 的所有 53 包改道到 AdGuardHome
// （`-p udp --dport 53 -j REDIRECT --to-ports 44328`），AdGuardHome 对受管域又转给
// 127.0.0.1:15353（本进程），于是本进程问 223.5.5.5:53 会绕一圈拿回 127.0.0.1。
// 2027-01-02 实测：ADGUARD 链 udp 53 已命中 803 包，而配置里 6 路上游只有 dnscrypt 1 路在答。
//
// 解法不是给 socket 打 fwmark——Android 的路由是按 fwmark 选表的，`ip rule` 里
// 最后一律是 `32000: from all unreachable`，随便打一个自定义 mark 不命中任何表，
// 包直接 `connect: network is unreachable`（2027-01-02 17:57:49 三条明文源全是这个报错）。
// 正确解法在 main.go redirectInstall：GHFAST 链里对自己的 uid0 的 53 包直接 ACCEPT，
// 在 nat 表终止整表遍历，包根本不落到 ADGUARD 链，按默认路由（mark=0）正常出网。

// refreshMeta 后台刷新官方 meta，只为接管段表服务，不参与选路。
func refreshMeta() {
	ips := dnsCandidates("api.github.com")
	if len(ips) == 0 {
		logf("meta 刷新跳过：api.github.com 解析无答案")
		return
	}
	d := &net.Dialer{Timeout: 8 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp", net.JoinHostPort(ips[0], "443"))
		},
		TLSClientConfig: &tls.Config{ServerName: "api.github.com", RootCAs: upRootPool()},
	}
	client := &http.Client{Timeout: 12 * time.Second, Transport: tr}
	resp, err := client.Get("https://api.github.com/meta")
	if err != nil {
		logf("meta 刷新跳过：%v", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		logf("meta 刷新跳过：HTTP %d", resp.StatusCode)
		return
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return
	}
	var m struct {
		Web []string `json:"web"`
	}
	if json.Unmarshal(body, &m) != nil || len(m.Web) == 0 {
		return
	}
	os.WriteFile(filepath.Join(stateDir, "meta.json"), body, 0o644)
	loadSegments()
	logf("meta 刷新完成：接管段 %d 条", len(webSegs))
}

// metaInterval 官方 meta 段表的刷新周期。段表只圈 443 接管范围，GitHub 改段很少见，
// 6 小时足够跟上，也不会把 api.github.com 当成巡检对象去打。
const metaInterval = 6 * time.Hour

// metaLoop 定时刷新官方 meta 段表：开机动一次，之后每 metaInterval 一次。
// 拉到新段表必须重装 443 段规则——只 loadSegments() 改内存的话，内核里还是旧段，
// 内存与规则各说各话，直连真 IP 的请求照旧进不了引擎。
func metaLoop() {
	t := time.NewTicker(metaInterval)
	defer t.Stop()
	for {
		before := segCount()
		refreshMeta()
		if after := segCount(); after != before && after > 0 {
			redirectInstall()
			logf("meta 段表已变（%d -> %d 段），443 段规则按新段重装", before, after)
		}
		<-t.C
	}
}

func segCount() int {
	webSegsMu.Lock()
	defer webSegsMu.Unlock()
	return len(webSegs)
}

func stateOf(domain string) *addrState {
	stateMu.Lock()
	defer stateMu.Unlock()
	s, ok := states[domain]
	if !ok {
		s = &addrState{ely: map[string]elapsed{}}
		states[domain] = s
	}
	return s
}

// upstreamSNI 是连上游时要发的 SNI，语义照 FastGithub 的 TlsSniPattern：
//
//	noSNI      -> 完全不发 SNI（github.com 主域必须走这条）
//	sni 为空   -> 发真实域名
//	sni 有值   -> @domain 换成真实域名、@random 换成随机值，其余原样
//	含 @ipaddress -> 返回模板，由拨号方在知道具体 IP 后替换
func upstreamSNI(r *domainRule, host string) string {
	if r.noSNI {
		return ""
	}
	if r.sni == "" {
		return host
	}
	v := strings.ReplaceAll(r.sni, "@domain", host)
	v = strings.ReplaceAll(v, "@random", strconv.FormatInt(time.Now().UnixNano()%1e9, 10))
	return v
}

// probeElapsed 对一条地址做一次 TCP 建连测时延，失败返回 ok=false。
// 对应 FastGithub 的 IPAddressService.GetAddressElapsedAsync：
// 连不上就记 TimeSpan.MaxValue，最后被 Where(Elapsed < MaxValue) 淘汰。
// 第三个返回值是「本机网络不可用」，失败缓存时长按它分层。
func probeElapsed(addr string) (time.Duration, bool, bool) {
	start := time.Now()
	d := &net.Dialer{Timeout: connectProbeTimeout}
	c, err := d.Dial("tcp", net.JoinHostPort(addr, "443"))
	if err != nil {
		return 0, false, isLocalNetworkProblem(err)
	}
	c.Close()
	return time.Since(start), true, false
}

// isLocalNetworkProblem 对应 FastGithub 的 IPAddressService.IsLocalNetworkProblem：
// 只有 NetworkDown / NetworkUnreachable 才算本机网络问题，其余失败（超时、拒绝、
// 路由黑洞）都按常规失败缓存——本机出口抖动不等于网络断了。
func isLocalNetworkProblem(err error) bool {
	if err == nil {
		return false
	}
	var oe *net.OpError
	if errors.As(err, &oe) {
		err = oe.Err
	}
	var se *os.SyscallError
	if errors.As(err, &se) {
		err = se.Err
	}
	return errors.Is(err, syscall.ENETDOWN) || errors.Is(err, syscall.ENETUNREACH)
}

// probeAndOrder 按 FastGithub 的时延缓存语义测一批地址。
// 对应 IPAddressService.GetAddressesAsync + GetAddressElapsedAsync：
// 缓存期内的直接用上次结果（成功/常规失败 elapsedTTL，本机网络问题 elapsedFailTTL），
// 只对过期或没测过的地址真连一次，然后淘汰连不上的、按延迟升序排。
// 有了这层缓存，后台每秒循环才不会把每个 IP 反复连一遍。
func probeAndOrder(list []string, cached map[string]elapsed, keep map[string]bool) ([]string, map[string]elapsed, int) {
	if len(list) == 0 {
		return nil, nil, 0
	}
	now := time.Now()
	results := make(map[string]elapsed, len(list))
	todo := make([]string, 0, len(list))
	for _, a := range list {
		if e, ok := cached[a]; ok {
			ttl := elapsedTTL
			if !e.ok && e.local {
				ttl = elapsedFailTTL
			}
			if now.Sub(e.at) < ttl {
				results[a] = e
				continue
			}
		}
		todo = append(todo, a)
	}

	if len(todo) > 0 {
		type item struct {
			addr  string
			d     time.Duration
			ok    bool
			local bool
		}
		ch := make(chan item, len(todo))
		sem := make(chan struct{}, probeConcurrency)
		var wg sync.WaitGroup
		for _, a := range todo {
			wg.Add(1)
			go func(addr string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				d, ok, local := probeElapsed(addr)
				ch <- item{addr: addr, d: d, ok: ok, local: local}
			}(a)
		}
		wg.Wait()
		close(ch)
		at := time.Now()
		for it := range ch {
			results[it.addr] = elapsed{d: it.d, at: at, ok: it.ok, local: it.local}
		}
	}

	out := make([]string, 0, len(list))
	for _, a := range list {
		e, ok := results[a]
		if !ok {
			continue
		}
		// 淘汰判据：测通的留下；没测通但核验命中的也留下，只排到末尾。
		// 段表命中证明这条 IP 是 GitHub 自己的，不证明这条链路当下通——
		// 2027-01-02 实测 20.87.245.15 / 4.237.22.43 / 20.205.243.165 都在官方段内且全部 timeout。
		// 所以「在表内」给的是准入；通不通交给排序反映（通的在前，不通的垫底），
		// 由 dialAll 逐条换人承接，不在候选入口就把整域判死。
		if e.ok || keep[a] {
			out = append(out, a)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		ei, ej := results[out[i]], results[out[j]]
		if ei.ok != ej.ok {
			return ei.ok
		}
		return ei.d < ej.d
	})
	return out, results, len(todo)
}

// ---- 设备解析器 ----

var (
	dnsSrvMu    sync.Mutex
	dnsSrvCache []string
	dnsSrvStamp time.Time
)

// systemDNS 取当前活跃网络的 DNS 服务器（60 秒缓存）。
func systemDNS() []string {
	dnsSrvMu.Lock()
	defer dnsSrvMu.Unlock()
	if len(dnsSrvCache) > 0 && time.Since(dnsSrvStamp) < time.Minute {
		return dnsSrvCache
	}
	var out []string
	if b, err := exec.Command("dumpsys", "connectivity").Output(); err == nil {
		re := regexp.MustCompile(`DnsAddresses:\s*\[([^\]]*)\]`)
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			var tmp []string
			for _, f := range strings.Split(m[1], ",") {
				f = strings.TrimSpace(f)
				f = strings.TrimPrefix(f, "/")
				ip := net.ParseIP(f)
				if ip == nil || ip.To4() == nil {
					continue
				}
				tmp = append(tmp, net.JoinHostPort(f, "53"))
			}
			if len(tmp) > 0 {
				out = tmp
				break
			}
		}
	}
	if len(out) == 0 {
		// 读不到就不给服务器：由调用方按「没有上游」明确失败并记日志。
		// 不拿公共 DNS 顶上去——那会让接管前读不到的解析看起来"能用"，把真实问题盖住。
		logf("系统 DNS：dumpsys connectivity 里读不到 DnsAddresses")
	}
	dnsSrvCache = out
	dnsSrvStamp = time.Now()
	return out
}

// 这里原来还有 dnsServers / dnat53Targets：「53 端口实际被谁接走就跟谁」的跟随实现
// （读 iptables 里 dport 53 的 REDIRECT 目标端口，把上游认成那个本机端口）。
// 模块改成自己接管解析之后整块删除：受管域不再问别人要地址，非受管域由 dnsd.go
// 直接转给系统 DNS（自己接管形态）或 dnscrypt（做 AdGuard 上游形态），
// 留着只会让人以为还有一条「跟随」的取址路径。

// queryOnceEx 向一个 DNS 服务器查一次记录（qtype 1=A / 28=AAAA），同时带回 CNAME 目标。
// 53 端口先走 TCP：FastGithub 的 DnsClient 对 53 端口就是 TcpRequestResolver，
// 因为 UDP 在丢包线路上会被整包丢弃，表现为「该域没有答案」而不是「查询失败」。
func queryOnceEx(server, name string, qtype uint16) ([]string, string, time.Duration) {
	msg := buildQueryType(name, qtype)
	if msg == nil {
		return nil, "", -1
	}
	if _, port, err := net.SplitHostPort(server); err == nil && port == "53" {
		if ips, cn, ttl := dnsTCP(server, msg, 3*time.Second); len(ips) > 0 || cn != "" {
			return ips, cn, ttl
		}
		return dnsUDP(server, msg, 2*time.Second)
	}
	if ips, cn, ttl := dnsUDP(server, msg, 2*time.Second); len(ips) > 0 || cn != "" {
		return ips, cn, ttl
	}
	return dnsTCP(server, msg, 3*time.Second)
}

// dnsTCP 用 TCP 发一次查询：报文前两字节是长度，回包同样带长度前缀。
func dnsTCP(server string, msg []byte, budget time.Duration) ([]string, string, time.Duration) {
	d := &net.Dialer{Timeout: budget}
	c, err := d.Dial("tcp", server)
	if err != nil {
		return nil, "", -1
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(budget))
	head := make([]byte, 2)
	head[0], head[1] = byte(len(msg)>>8), byte(len(msg))
	if _, err := c.Write(append(head, msg...)); err != nil {
		return nil, "", -1
	}
	if _, err := io.ReadFull(c, head); err != nil {
		return nil, "", -1
	}
	n := int(head[0])<<8 | int(head[1])
	if n <= 0 || n > 4096 {
		return nil, "", -1
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(c, body); err != nil {
		return nil, "", -1
	}
	return parseRecordsEx(body)
}

// dnsUDP 用 UDP 发一次查询（TCP 不通时的回退）。
func dnsUDP(server string, msg []byte, budget time.Duration) ([]string, string, time.Duration) {
	d := &net.Dialer{Timeout: budget}
	c, err := d.Dial("udp", server)
	if err != nil {
		return nil, "", -1
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(budget))
	if _, err := c.Write(msg); err != nil {
		return nil, "", -1
	}
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		return nil, "", -1
	}
	return parseRecordsEx(buf[:n])
}

// ---- 候选解析：dnscrypt-proxy（FastGithub 原样搬入）----
//
// 这里原来还有一条「以普通应用身份问本机 53」的取址路径（降权到 uid 2000 读 curl 的 Trying <ip>:443）。
// 模块自己接管解析之后不能再走：本机 53 对受管域答的就是伪造的 127.0.0.1，取回来是回环、全被过滤，
// 候选永远为空。整块删除，不留死代码。

// dnscryptAddr 是模块自带 dnscrypt-proxy 的监听地址。
// FastGithub 的 DnsClient 把查询交给 dnscrypt-proxy（加密上游），我们照搬这条链路，
// 但只让它听 127.0.0.1:5353：53 一律跟随实际监听者，不抢。
const dnscryptAddr = "127.0.0.1:5353"

// dnscryptListening 用一次短拨号判断它有没有起来；没起来就不必等它超时。
func dnscryptListening() bool {
	c, err := net.DialTimeout("tcp", dnscryptAddr, 200*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// dnscryptSem 串行化向 dnscrypt-proxy 的查询。
// FastGithub 的 DnsClient.LookupCoreAsync 对各 dnsServer 是串行 foreach，不并发；
// 并发复用同一条 DoH 连接会被上游直接 RST：2027-01-01 实测引擎并发时 40ms 全 NETWORK_ERROR，
// 同一时刻串行 -resolve 三次全 PASS（raw 拿到完整 4 条 A + 4 条 AAAA）。
var dnscryptSem = make(chan struct{}, 2)

// dnscryptResolve 向自带的 dnscrypt-proxy 查一次（qtype 1=A / 28=AAAA）。
// 它走加密上游，答案不经本机 53 上的任何一方，因此不会吃到 UDP 投毒。
func dnscryptResolve(name string, qtype uint16) ([]string, time.Duration) {
	return resolveFrom(dnscryptAddr, name, qtype)
}

// resolveFrom 向指定服务器查一次，并清掉回环、未指定与重复地址。
//
// 唯一按来源区别对待的地方是 dnscrypt：它被 2 个槽位的信号量保护，避免把上游打爆
// （2027-01-01 实测每秒循环把 dnscrypt 打成 NETWORK_ERROR）；明文上游各自独立，
// 不受这把锁约束。
func resolveFrom(server, name string, qtype uint16) ([]string, time.Duration) {
	if server == dnscryptAddr {
		dnscryptSem <- struct{}{}
		defer func() { <-dnscryptSem }()
	}
	ips, _, ttl := queryOnceEx(server, name, qtype)
	out := make([]string, 0, len(ips))
	seen := map[string]bool{}
	for _, s := range ips {
		ip := net.ParseIP(s)
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || seen[ip.String()] {
			continue
		}
		seen[ip.String()] = true
		out = append(out, ip.String())
	}
	return out, ttl
}

// dnsSrcProbeTimeout / dnsSrcStateTTL 对齐 FastGithub 的 DnsClient：
// tcpConnectTimeout 2 秒探活、stateExpiration 5 分钟缓存探活结果。
const (
	dnsSrcProbeTimeout = 2 * time.Second
	dnsSrcStateTTL     = 5 * time.Minute
)

// dnsSrcAvail 对应 FastGithub 的 DnsClient.dnsStateCache：明文上游的可用性缓存。
var dnsSrcAvail = struct {
	mu sync.Mutex
	m  map[string]dnsSrcState
}{m: map[string]dnsSrcState{}}

type dnsSrcState struct {
	ok  bool
	exp time.Time
}

// isDnsSrcAvailable 对应 FastGithub 的 DnsClient.IsDnsAvailableAsync：判断明文上游能不能用，
// 结果缓存 5 分钟。
//
// 不探活就直接问，一条连不上的源每轮会吃满 TCP 3 秒 + UDP 2 秒（queryOnceEx 对 53 端口的预算），
// 而 dnsCandidates 要等所有源，首访会被拖到秒级——加了源反而更慢。
// 探活与真实查询走同一条出网路径：GHFAST 链对自己的 uid0+53 包直接 ACCEPT（见 main.go redirectInstall），
// 不被 AdGuardHome 改道，探活结论才是真的。
func isDnsSrcAvailable(server string) bool {
	if _, port, err := net.SplitHostPort(server); err != nil || port != "53" {
		return true
	}
	dnsSrcAvail.mu.Lock()
	if st, ok := dnsSrcAvail.m[server]; ok && time.Now().Before(st.exp) {
		dnsSrcAvail.mu.Unlock()
		return st.ok
	}
	dnsSrcAvail.mu.Unlock()

	// 判据必须与真实查询一致：queryOnceEx 对 53 端口是「TCP 优先、UDP 回退」，
	// 只按 TCP 拨号判会把这条线路上「TCP 53 不通、UDP 53 通」的源全判死。
	// 2027-01-02 实测：3 条明文源全被判死，解析来源只剩 127.0.0.1:5353 一路。
	ok, why := dnsSrcProbe(server)

	dnsSrcAvail.mu.Lock()
	prev, had := dnsSrcAvail.m[server]
	dnsSrcAvail.m[server] = dnsSrcState{ok: ok, exp: time.Now().Add(dnsSrcStateTTL)}
	dnsSrcAvail.mu.Unlock()

	// 结论变化时打一行：探活失败原来是静默的，看不出是超时、被拒还是根本没应答（§37）。
	if !had || prev.ok != ok {
		if ok {
			logf("上游探活：%s 可用", server)
		} else {
			logf("上游探活：%s 不可用（%s），%v 内不再问", server, why, dnsSrcStateTTL)
		}
	}
	return ok
}

// dnsSrcProbe 先试 TCP 拨号，再试一次真实 UDP 查询；任一通即判可用，同时带回失败原因。
func dnsSrcProbe(server string) (bool, string) {
	if c, err := (&net.Dialer{Timeout: dnsSrcProbeTimeout}).Dial("tcp", server); err == nil {
		c.Close()
		return true, ""
	} else if msg := buildQueryType("api.github.com", 1); msg != nil {
		if ips, cn, _ := dnsUDP(server, msg, dnsSrcProbeTimeout); len(ips) > 0 || cn != "" {
			return true, ""
		}
		return false, "tcp 拨号失败: " + err.Error() + "；udp 查询无应答"
	}
	return false, "tcp 拨号失败，且查询报文构造失败"
}

// resolveSources 返回候选解析要问的服务器列表，顺序对齐 FastGithub 的
// DnsClient.GetDnsServersAsync：先加密上游 dnscrypt，再配置里探活通过的明文上游。
//
// 明文上游一律接，不再按「本机 53 有没有被 AdGuardHome 独占」分成两种形态。
// 以前只在模块自己接管 53 时才接三条明文，设备上 AdGuardHome 常驻 → 6 路配置实际只有
// dnscrypt 一路在答（2027-01-02 实测：ADGUARD 链 udp 53 已命中 803 包，解析日志只见 127.0.0.1:5353）。
// 现在 GHFAST 链对自己的 uid0+53 包直接 ACCEPT 放行出网，AdGuardHome 那条
// `-p udp --dport 53 REDIRECT` 拦不到它，接进来就能真用，不需要再按形态取舍。
func resolveSources() []string {
	out := make([]string, 0, 1+len(conff.dnsUpstream))
	seen := map[string]bool{}
	add := func(s string) {
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	if dnscryptListening() {
		add(dnscryptAddr)
	}
	// 明文源并发探活：串行 3 条最差要 3×2 秒，只在缓存过期（5 分钟）时才走到这里。
	avail := make([]bool, len(conff.dnsUpstream))
	var wg sync.WaitGroup
	for i, s := range conff.dnsUpstream {
		wg.Add(1)
		go func(i int, s string) {
			defer wg.Done()
			avail[i] = isDnsSrcAvailable(s)
		}(i, s)
	}
	wg.Wait()
	for i, s := range conff.dnsUpstream {
		if avail[i] {
			add(s)
		}
	}
	return out
}

// dnsCandidates 取一个域的候选地址：多来源查一遍，答案去重后全部累积。
//
// 对齐 FastGithub 的 DnsClient.ResolveAsync：它不是「第一个给出答案的服务器就定案」，
// 而是把每一路来源的答案都并进来（HashSet 去重后逐个 yield），最后交给测速环节
// 用「连不连得上」淘汰。少了这一层，某一家上游返回污染地址时就没有第二来源可以补位，
// 整个域会因为一条假答案而彻底没有候选（2027-01-01 实测 gist.github.com：alidns 返回
// 46.82.174.68 / 2001::1 两只毒地址，两条都连不上 → 无可用上游 → 502）。
//
// 为什么不再「跟随本机 53」：模块自己接管解析之后，本机 53 上的答案对受管域就是
// 伪造的 127.0.0.1（引擎自己要拿真实上游地址去连，拿到回环等于自锁）。
func dnsCandidates(name string) []string {
	if e, ok := dnsLookupCacheGet(name); ok {
		return e
	}

	servers := resolveSources()
	if len(servers) == 0 {
		return nil
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	bySrc := make(map[string][]string, len(servers))
	ttl := time.Duration(-1)
	for _, srv := range servers {
		for _, qt := range []uint16{1, 28} {
			wg.Add(1)
			go func(srv string, qt uint16) {
				defer wg.Done()
				list, t := resolveFrom(srv, name, qt)
				mu.Lock()
				bySrc[srv] = append(bySrc[srv], list...)
				if t > 0 && (ttl < 0 || t < ttl) {
					ttl = t
				}
				mu.Unlock()
			}(srv, qt)
		}
	}
	wg.Wait()

	// 每路来源回了什么，是这一层的核心证据：只看「解析到 N 条」分不清
	// 是没人给答案、还是某一家给了假答案（2027-01-01 gist 的 502 就是后者，
	// 当时日志里没有来源明细，只能靠 dnscrypt 自己的 query.log 反推）。
	parts := make([]string, 0, len(servers))
	var fast []string
	for _, srv := range servers {
		ips := bySrc[srv]
		parts = append(parts, srv+"=["+strings.Join(ips, " ")+"]")
		fast = append(fast, ips...)
	}
	detail := strings.Join(parts, " ")
	if dnsSrcLogChanged(name, detail) {
		logf("解析：%s 来源 %s", name, detail)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(fast))
	for _, a := range fast {
		if seen[a] {
			continue
		}
		seen[a] = true
		out = append(out, a)
	}
	// 核验：DNS 答案必须落在 GitHub 官方段池里才算真地址。放在写缓存之前，
	// 缓存里只留通过核验的地址——否则毒答案一进缓存，30 秒到 10 分钟内每次都拿到同一批假 IP。
	// 国内链路没有干净来源可换（2027-01-02 实测 WiFi 与移动流量下 8.8.8.8 / 1.1.1.1 /
	// 94.140.14.14 / 208.67.222.222 等海外 DoH 全部超时或被 RST），判真假只能靠手里的官方段表：
	// gist.github.com 的 46.82.174.68 / 59.24.3.173 / 159.106.121.75 / 243.185.187.39
	// 在 442 段合并池里零命中，github.com 的 20.247.166.64 / 20.6.7.17 / 20.205.243.166 全部命中。
	var dropped []string
	kept := out[:0]
	for _, a := range out {
		if inVerifyPool(a) {
			kept = append(kept, a)
		} else {
			dropped = append(dropped, a)
		}
	}
	out = kept
	if len(dropped) > 0 {
		logf("核验：%s 剔除 %d 条非官方段地址 %v，保留 %d 条", name, len(dropped), dropped, len(kept))
	}
	// 缓存时长对齐 FastGithub 的 DnsClient：记录 TTL 夹在 min~max 之间；
	// 空答案或取不到 TTL 一律按 min（30 秒）——一个域这一轮没答案，30 秒后自然会重查。
	cacheTTL := dnsCacheMinTTL
	if len(out) > 0 && ttl > 0 {
		cacheTTL = ttl
		if cacheTTL < dnsCacheMinTTL {
			cacheTTL = dnsCacheMinTTL
		}
		if cacheTTL > dnsCacheMaxTTL {
			cacheTTL = dnsCacheMaxTTL
		}
	}
	dnsLookupCachePut(name, out, cacheTTL)
	return out
}

// dnsCacheMinTTL / dnsCacheMaxTTL 对齐 FastGithub DnsClient 的
// minTimeToLive(30 秒) 与 maxTimeToLive(10 分钟)：记录 TTL 夹在这区间内使用。
const (
	dnsCacheMinTTL = 30 * time.Second
	dnsCacheMaxTTL = 10 * time.Minute
)

// dnsLookupCache 对应 FastGithub 的 dnsLookupCache：按域缓存解析结果与到期时间。
// 没有这层，后台每秒测速循环会把每个域每秒真查一遍，dnscrypt-proxy 直接 NETWORK_ERROR
// （2027-01-01 实测 raw 每秒 6 次、gist 每秒 20 次就是这么崩的）。
var dnsLookupCache = struct {
	mu sync.Mutex
	m  map[string]dnsLookup
}{m: map[string]dnsLookup{}}

type dnsLookup struct {
	ips []string
	exp time.Time
}

// dnsSrcLog 记录每个域上次打过的「来源=[答案]」明细，只在明细变化时输出。
// 没有这层，后台每秒循环会对同一份稳定答案反复打，一整轮日志被解析行淹没。
var dnsSrcLog = struct {
	mu sync.Mutex
	m  map[string]string
}{m: map[string]string{}}

func dnsSrcLogChanged(name, detail string) bool {
	dnsSrcLog.mu.Lock()
	defer dnsSrcLog.mu.Unlock()
	if dnsSrcLog.m[name] == detail {
		return false
	}
	dnsSrcLog.m[name] = detail
	return true
}

func dnsLookupCacheGet(name string) ([]string, bool) {
	dnsLookupCache.mu.Lock()
	defer dnsLookupCache.mu.Unlock()
	e, ok := dnsLookupCache.m[name]
	if !ok || time.Now().After(e.exp) {
		return nil, false
	}
	return e.ips, true
}

func dnsLookupCachePut(name string, ips []string, ttl time.Duration) {
	dnsLookupCache.mu.Lock()
	defer dnsLookupCache.mu.Unlock()
	dnsLookupCache.m[name] = dnsLookup{ips: ips, exp: time.Now().Add(ttl)}
}

// candidates 取该域可用于真实请求的候选序列。
// 对应 FastGithub 的 IPAddressService：缓存未过期就直接给，过期了才重解析 + 测速。
// host 是实际域名（通配清单下 r.name 是表达式，不能拿去做解析和状态键）。
func candidates(r *domainRule, host string) []string {
	return prepare(host, stateOf(host), false)
}

// prepare 让一个域走一轮「解析 + 测速」，同域并发只跑一轮、其余等结果。
// 对应 FastGithub 的 IPAddressService：过期了才重解析 + 测速，同域复用同一个 Task。
// force=false 时先看缓存（stamp + ttl，有候选 10 分钟、没候选 1 分钟）；
// force=true 是后台每秒循环用的强制刷新。
func prepare(host string, st *addrState, force bool) []string {
	st.mu.Lock()
	// 缓存语义对齐 FastGithub：有候选缓存 10 分钟，解析不到候选也缓存 1 分钟。
	// 不加这一层，同一个域会被每个进来的请求反复重解析，把上游 DNS 打成风暴
	// （2027-01-01 实测 raw 每秒 6 次、gist 每秒 20 次，dnscrypt 全部 NETWORK_ERROR）。
	if !force && !st.stamp.IsZero() && time.Since(st.stamp) < st.ttl {
		out := append([]string(nil), st.cand...)
		st.mu.Unlock()
		return out
	}
	if st.inflight {
		// 同一域正在算：等这一轮算完，拿它的结果。直接返回空候选会让并发首个请求
		// 直接吃 502（实测开机后首批 6 条并行请求里 repo 主页就是这样 502 掉一次），
		// 而 FastGithub 对同域的 GetAddressesAsync 是复用同一个 Task，不是立刻给空。
		ch := st.done
		st.mu.Unlock()
		<-ch
		st.mu.Lock()
		out := append([]string(nil), st.cand...)
		st.mu.Unlock()
		return out
	}
	st.inflight = true
	st.done = make(chan struct{})
	ch := st.done
	st.mu.Unlock()

	out := refresh(nil, host, st)

	st.mu.Lock()
	st.inflight = false
	st.done = nil
	st.mu.Unlock()
	close(ch)
	return out
}

// refresh 重新准备候选，逐条对齐 FastGithub 的 IPAddressService.GetAddressesAsync：
//
//  1. 候选 = 历史未过期地址（domainAddrTTL 内测通过的）∪ 新解析出的地址；
//  2. 每个地址做一次 TCP 建连测时延（connectProbeTimeout）；
//  3. 连不上的直接淘汰（对应 Where(item.Elapsed < TimeSpan.MaxValue)）；
//  4. 按延迟升序，全部保留（DomainResolver.MAX_IP_COUNT 只用于日志比较，不截断）；
//     时延缓存期内的地址不重测（FastGithub 的 addressElapsedCache）。
//
// 候选真假在 dnsCandidates 里就已定：答案必须落在官方段池内才进得来（不在表内的直接剔除）。
// 这一层只管连通性与先后：连不上的第 3 步淘汰，能连的按延迟升序排。
func refresh(r *domainRule, host string, st *addrState) []string {
	st.mu.Lock()
	old := append([]string(nil), st.cand...)
	st.mu.Unlock()

	// 1. 历史未过期 + 新解析
	ips := dnsCandidates(host)
	seen := map[string]bool{}
	var list []string
	for _, a := range old {
		if a != "" && !seen[a] {
			seen[a] = true
			list = append(list, a)
		}
	}
	for _, a := range ips {
		if a != "" && !seen[a] {
			seen[a] = true
			list = append(list, a)
		}
	}
	// 候选只允许官方段内地址：进候选的全是真 IP。这是真假判定，与测速无关；
	// 测速只决定先用谁——probeAndOrder 里的 keep 让命中项不被淘汰、只往后排。
	keep := make(map[string]bool, len(list))
	verified := make([]string, 0, len(list))
	for _, a := range list {
		if inVerifyPool(a) {
			keep[a] = true
			verified = append(verified, a)
		}
	}
	list = verified
	if len(list) == 0 {
		logf("解析：%s 本轮无任何候选（本域解析无答案，或答案全被核验剔除）", host)
		st.mu.Lock()
		st.cand = nil
		st.stamp = time.Now()
		st.ttl = elapsedFailTTL
		st.mu.Unlock()
		return nil
	}

	// 2+3+4. 测时延（时延缓存期内不重测）、淘汰连不上的、按延迟升序、候选全留
	st.mu.Lock()
	cached := make(map[string]elapsed, len(st.ely))
	for k, v := range st.ely {
		cached[k] = v
	}
	st.mu.Unlock()

	ordered, results, probed := probeAndOrder(list, cached, keep)
	now := time.Now()
	st.mu.Lock()
	if st.ely == nil {
		st.ely = map[string]elapsed{}
	}
	for a, e := range results {
		st.ely[a] = e
	}
	// 候选一条不砍：FastGithub 的 GetAddressesAsync 返回全部可连地址并按延迟排好，
	// MAX_IP_COUNT 只用于日志比较。砍成前 3 条会让候选面窄到「一条抖就整域重来」。
	st.cand = ordered
	st.stamp = now
	if len(ordered) > 0 {
		st.ttl = domainAddrTTL
	} else {
		st.ttl = elapsedFailTTL
	}
	// 日志只在「前几条候选变了」时打：后台每秒一轮，每轮都打会把日志刷成瀑布
	// （对齐 FastGithub 的 TestSpeedAsync，它也是比较前 MAX_IP_COUNT 条变了才打）。
	key := firstN(ordered)
	changed := key != st.lastLog
	st.lastLog = key
	st.mu.Unlock()

	if len(ordered) == 0 {
		if changed {
			// 全败要把地址打出来：只说「2 条全败」无法判断是哪个网段不通，
			// 也分不清是解析给了废地址还是本机到这些地址的链路断了。
			logf("选路：%s 解析到 %d 条 %v，全部测速失败（本轮新测 %d 条）", host, len(list), list, probed)
		}
		return nil
	}
	if changed {
		logf("选路：%s 解析 %d 条，可连 %d 条（本轮新测 %d 条，其余走时延缓存），按延迟排序取用%s",
			host, len(list), len(ordered), probed, key)
	}
	return append([]string(nil), ordered...)
}

// firstN 把候选前几条拼成日志片段，对齐 FastGithub 只比较/打印前 MAX_IP_COUNT 条
// —— 日志展示收窄，候选本身不砍。
func firstN(list []string) string {
	n := len(list)
	if n > maxIPLogCount {
		n = maxIPLogCount
	}
	return "[" + strings.Join(list[:n], ", ") + "]"
}

// noteGood 记一次转发建连成功：只更新该地址的时延缓存。
// 对应 FastGithub 的 addressElapsedCache（成功项缓存 elapsedTTL）。
func noteGood(host, addr string) {
	if addr == "" {
		return
	}
	st := stateOf(host)
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.ely == nil {
		st.ely = map[string]elapsed{}
	}
	st.ely[addr] = elapsed{d: 0, at: time.Now(), ok: true}
}

// noteFail 记一次转发建连失败：该地址标失败（缓存 elapsedFailTTL），
// 并把候选整体作废，让下一个请求重新解析 + 测速。
// 不做会话级永久拉黑：本机出口会抖，永久拉黑等于自毁。
func noteFail(host, addr string) {
	st := stateOf(host)
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.ely == nil {
		st.ely = map[string]elapsed{}
	}
	if addr == "" {
		// 没有具体地址可剔（整批并发都连不上，或压根没有候选）：这已经是「候选
		// 不可用」，下一个请求必须立刻重解析，不能再往后推时间窗。
		// 原来这里会续 1 分钟失败窗，而空候选状态又被每次失败不断续期——域就永久
		// 卡死在「无可用候选」里：实测 github.githubassets.com 连续 10 次全 502、
		// 每次 0.01 秒 0 字节，日志只剩这一句，一分钟过去也不重算。
		st.cand = nil
		st.stamp = time.Time{}
		return
	}
	st.ely[addr] = elapsed{at: time.Now(), ok: false}
	// 从候选里剔掉这条：下一个请求直接换下一条，不触发重解析。
	if len(st.cand) > 0 {
		kept := st.cand[:0]
		for _, a := range st.cand {
			if a != addr {
				kept = append(kept, a)
			}
		}
		st.cand = kept
	}
	if len(st.cand) == 0 {
		// 最后一条也剔掉了：同样不留失败窗，让下一个请求去重解析。
		// 「解析/测速结果为空的 1 分钟窗口」只由 refresh 自己在真算完之后设，
		// 不能由失败来续——否则就成了空状态自我续期。
		st.stamp = time.Time{}
	}
}

// ---- 后台测速循环 ----
//
// 对应 FastGithub.DomainResolve.DomainResolveHostedService：每 testPeriodTimeSpan(1 秒)
// 把所有登记过的域重新测一遍。FastGithub 全库没有网络变化监听（GlobalListener 只是
// 端口可用性探测），换网、出口抖动的收敛全靠这个每秒循环，所以这里也不加网变监听。
//
// 每秒跑一遍并不贵：DNS 有 dnsLookupCache（按记录 TTL）、时延有 elapsed 缓存
// （成功 elapsedTTL、常规失败 elapsedTTL、本机网络问题 elapsedFailTTL），
// 循环里绝大多数地址都不会真建连。

const (
	// speedPeriod 对应 testPeriodTimeSpan = 1 秒。
	speedPeriod = time.Second
	// dnsReadyWait 对应 dnscryptProxyInitDelay = 5 秒：dnscrypt-proxy 还没起来时
	// 解析必然空，先等它。
	dnsReadyWait = 5 * time.Second
)

// speedLoop 起后台测速循环；ctx 结束时退出（进程退出时一并收尾）。
func speedLoop(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(dnsReadyWait):
	}
	t := time.NewTicker(speedPeriod)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			speedRound()
		}
	}
}

// speedRound 走一轮全量测速。
// 对齐 DomainResolver.TestSpeedAsync：按候选条数升序遍历（候选最少的最可能是刚换网、
// 刚新增的域，先测它们），逐域强制刷新一次候选。
func speedRound() {
	type entry struct {
		host string
		st   *addrState
	}
	stateMu.Lock()
	list := make([]entry, 0, len(states))
	for h, st := range states {
		list = append(list, entry{host: h, st: st})
	}
	stateMu.Unlock()
	sort.SliceStable(list, func(i, j int) bool {
		return candCount(list[i].st) < candCount(list[j].st)
	})
	for _, e := range list {
		prepare(e.host, e.st, true)
	}
}

// candCount 取某域当前候选条数（加锁读，供排序用）。
func candCount(st *addrState) int {
	st.mu.Lock()
	defer st.mu.Unlock()
	return len(st.cand)
}

// warmUp 开机不预连任何地址。
// FastGithub 的测速是跟着「解析完成后」走的（OrderByConnectAny / GetAddressesAsync），
// 开机预连只会提前烧掉建连配额（本机每个 IP 只有第一次建连能过）。
func warmUp() {
	logf("就绪：无段表；候选=按域解析+TCP测速，淘汰连不上的，按延迟全留（对齐 FastGithub IPAddressService，日志只看前 %d 条）", maxIPLogCount)
}

// listenTCP 起接管入口。
// listenTCP 按地址族选网络：IPv4 用 tcp4、IPv6 用 tcp6。
// 不能一律 tcp4——DNS 接管后受管域的 AAAA 回的是 ::1，必须有一条真在 [::1] 上收的连接。
func listenTCP(addr string) (net.Listener, error) {
	network := "tcp4"
	if h, _, err := net.SplitHostPort(addr); err == nil {
		if ip := net.ParseIP(h); ip != nil && ip.To4() == nil {
			network = "tcp6"
		}
	}
	return net.Listen(network, addr)
}

// ---- 小工具 ----

func timeNowUTC() string { return time.Now().UTC().Format("2006-01-02 15:04:05") }

func sprintf(f string, a ...any) string { return fmt.Sprintf(f, a...) }

var _ = sort.Ints
