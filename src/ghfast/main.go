// GitHub SNI Bypass 反代引擎。
//
// 结构对齐 FastGithub（irscript/FastGithub）：
//   - 候选只取该域 DNS 解析答案，落在域级缓存里，缓存有就直接用，不再解析、不再测速；
//   - 候选按 TCP 建连耗时升序排，全部保留（MAX_IP_COUNT 只用于日志展示，不截断）；
//   - 转发时按排好的顺序逐条试连，谁先连上就用谁，全失败才报错；
//   - TTL 分层：域地址 10 分钟、正常延迟 5 分钟、出错 1 分钟。
//
// 判据比 FastGithub 多一层 TLS 握手：本机实测（2027-01-01，流量线路 100）
// github.com 解析到 140.82.114.3，ICMP 238ms 通、curl -4 十五秒 rc=124，
// 即 TCP 能建连但 TLS 被掐断。只看 TCP 会把这种地址当可用现役选出去，
// 用户侧表现为「模块在跑但页面打不开」。所以候选必须过 TLS 才算可用。
package main

import (
	"context"
	"flag"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// domainRule 是 domains.conf 的一行，字段语义对齐 FastGithub 的 DomainConfig：
//
//	TlsSni            -> noSNI（第二列写 '-'）
//	TlsSniPattern     -> sni（@domain/@ipaddress/@random 或字面值）
//	TlsIgnoreNameMismatch -> ignoreName
//	IPAddress         -> ips（第三列）
//	Timeout           -> timeout
//	Destination       -> dest
//	Response          -> resp
//
// name 支持 FastGithub 的表达式语义：'*' 表示除点之外的 0 到多个字符，
// 所以 `*.github.com` 覆盖整棵子域树，而 `*` 不会跨过点去匹配 a.b.github.com。
type domainRule struct {
	name       string         // 域名表达式，小写
	re         *regexp.Regexp // 含 '*' 时的匹配器；精确域名时为 nil
	segs       int            // 段数，用于「更具体的表达式优先」
	sni        string         // 指定 SNI 值；空 = 发真实域名
	noSNI      bool           // 明确不发 SNI
	ignoreName bool           // 忽略上游证书域名不匹配
	ips        []string       // 固定上游地址（来自配置，不是解析结果）
	timeout    time.Duration  // 0 = 用默认档
	dest       string         // 请求目的地（绝对或相对 Uri），空 = 原样转发
	resp       *respRule      // 非空 = 直接回自定义响应，其余配置不起作用
}

// respRule 对应 FastGithub 的 ResponseConfig：阻断请求并直接应答。
type respRule struct {
	status  int
	ctype   string
	content string
}

type config struct {
	enable        bool     // 证书库装配开关，证书链读的就是这个键
	mode          string   // http = 反代；relay 保留但不再使用
	mirrorStation string   // 下载域镜像站
	mirrorHard    []string // 固定先走镜像站的下载域
	dnsUpstream   []string // 候选解析用的上游 DNS（绕开本机 53）
}

var (
	modDir    string
	stateDir  string
	dnsListen string
	dnsOwns53 bool   // 没有 AdGuardHome：由本进程自己改道接管 53
	dnsPort   string // dnsListen 的端口，53 改道的 REDIRECT 目标
	logFile   *os.File
	logMu     sync.Mutex
	rules     []domainRule
	conff     config
)

// adGuardActive 判断「53 最终会不会被 AdGuardHome 这类接管者占掉」。
//
// 判据取「模块启用状态」而不是「进程此刻在不在跑」：开机时本引擎常常先于 AdGuard 起来，
// 按进程判会在那一刻判成「自己接管」，等它起来又把 53 抢走（nat OUTPUT 里 ADGUARD 排在 GHFAST 前面）。
// 更糟的是那时 dnsOwns53 已是 true，转发会回落系统 DNS，而系统 DNS 又被 AdGuard 转回本进程——自环。
// 有 disable / remove 标记就等于它下次开机不生效，那时 53 上才是系统 DNS，走自己接管才对。
func adGuardActive() bool {
	ents, err := os.ReadDir("/data/adb/modules")
	if err != nil {
		return false
	}
	for _, e := range ents {
		if !e.IsDir() || !strings.Contains(strings.ToLower(e.Name()), "adguard") {
			continue
		}
		base := filepath.Join("/data/adb/modules", e.Name())
		if _, err := os.Stat(filepath.Join(base, "disable")); err == nil {
			continue
		}
		if _, err := os.Stat(filepath.Join(base, "remove")); err == nil {
			continue
		}
		return true
	}
	return false
}

// logf 写一行带 UTC 时间戳的日志。不格式化时间成本高的格式，日志量大时也不拖慢转发。
func logf(format string, a ...any) {
	logMu.Lock()
	defer logMu.Unlock()
	if logFile == nil {
		return
	}
	ts := timeNowUTC()
	logFile.WriteString(ts + " " + sprintf(format, a...) + "\n")
}

// managed 判定一个 ServerName 是否由本模块接管。
//
// 口径与 FastGithub 的 DomainPattern 一致：表达式里的 '*' 匹配除点之外的 0 到多个字符。
// 命中顺序按「段数多的优先」，同段数时无 '*' 的字面段优先于含 '*' 的段，
// 于是 github.com 会先于 *.github.com 命中，vscode-auth.github.com 不会落到通配上。
func managed(host string) *domainRule {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		return nil
	}
	for i := range rules {
		r := &rules[i]
		if r.re == nil {
			if r.name == host {
				return r
			}
			continue
		}
		if r.re.MatchString(host) {
			return r
		}
	}
	return nil
}

// splitFieldsMax 按空白切分，最多切成 n 段，多余部分整段留在最后一段里。
// Response 的自定义内容带空格，用 strings.Fields 会把内容切碎。
func splitFieldsMax(s string, n int) []string {
	var out []string
	for len(out) < n-1 {
		s = strings.TrimLeft(s, " \t")
		if s == "" {
			return out
		}
		i := strings.IndexAny(s, " \t")
		if i < 0 {
			return append(out, s)
		}
		out = append(out, s[:i])
		s = s[i:]
	}
	if s = strings.TrimSpace(s); s != "" {
		out = append(out, s)
	}
	return out
}

// compilePattern 把域名表达式编译成正则，语义照 FastGithub 的 DomainPattern：
// '*' 匹配除点之外的 0 到多个字符。不含 '*' 时返回 nil，走字符串精确比较。
func compilePattern(p string) *regexp.Regexp {
	if !strings.Contains(p, "*") {
		return nil
	}
	var b strings.Builder
	b.WriteString("^")
	for i, part := range strings.Split(p, "*") {
		if i > 0 {
			b.WriteString("[^.]*")
		}
		b.WriteString(regexp.QuoteMeta(part))
	}
	b.WriteString("$")
	re, err := regexp.Compile("(?i)" + b.String())
	if err != nil {
		return nil
	}
	return re
}

// loadDomains 读 conf/domains.conf，唯一真源，别处不得再抄一份。
//
//	第1列 域名表达式（* 表示除点外任意字符）
//	第2列 SNI：'-' = 不发 SNI；留空 = 发真实域名；其它 = 该值（支持 @ipaddress/@random）
//	第3列 固定上游 IP（逗号分隔），'-' 或空 = 走解析
//	第4列 逗号分隔的选项：ignore-name / timeout=30s / dest=<uri> / respond=<code>:<ctype>:<body>
func loadDomains() {
	rules = rules[:0]
	data, err := os.ReadFile(filepath.Join(modDir, "conf", "domains.conf"))
	if err != nil {
		logf("清单读取失败 %v", err)
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := splitFieldsMax(line, 4)
		if len(f) == 0 {
			continue
		}
		r := domainRule{name: strings.ToLower(f[0])}
		if r.name == "" {
			continue
		}
		r.re = compilePattern(r.name)
		r.segs = strings.Count(r.name, ".") + 1
		if len(f) > 1 && f[1] != "" && f[1] != "@domain" {
			if f[1] == "-" {
				r.noSNI = true
			} else {
				r.sni = strings.ToLower(f[1])
			}
		}
		if len(f) > 2 && f[2] != "-" {
			for _, ip := range strings.Split(f[2], ",") {
				if ip = strings.TrimSpace(ip); ip != "" {
					r.ips = append(r.ips, ip)
				}
			}
		}
		if len(f) > 3 {
			for _, opt := range strings.Split(f[3], ",") {
				opt = strings.TrimSpace(opt)
				k, v, _ := strings.Cut(opt, "=")
				switch strings.ToLower(strings.TrimSpace(k)) {
				case "ignore-name":
					r.ignoreName = true
				case "timeout":
					if d, err := time.ParseDuration(strings.TrimSpace(v)); err == nil {
						r.timeout = d
					}
				case "dest":
					r.dest = strings.TrimSpace(v)
				case "respond":
					// code:ctype:body，body 可省略
					parts := strings.SplitN(v, ":", 3)
					if len(parts) >= 2 {
						rr := &respRule{ctype: strings.TrimSpace(parts[1])}
						if n, err := strconv.Atoi(strings.TrimSpace(parts[0])); err == nil {
							rr.status = n
						}
						if len(parts) == 3 {
							rr.content = parts[2]
						}
						r.resp = rr
					}
				}
			}
		}
		rules = append(rules, r)
	}
	// 更具体的表达式先命中：段数多的在前；同段数时字面段优先于含 '*' 的段。
	sort.SliceStable(rules, func(i, j int) bool {
		if rules[i].segs != rules[j].segs {
			return rules[i].segs > rules[j].segs
		}
		wi, wj := strings.Contains(rules[i].name, "*"), strings.Contains(rules[j].name, "*")
		if wi != wj {
			return !wi
		}
		return rules[i].name < rules[j].name
	})
	logf("清单载入 %d 条域（含通配）", len(rules))
}

// loadConfig 读 conf/config.conf。只认 key=value，值可带双引号。
func loadConfig() {
	conff.enable = true // 证书链默认开：模块装了就是为了用
	conff.mode = "http"
	data, err := os.ReadFile(filepath.Join(modDir, "conf", "config.conf"))
	if err != nil {
		logf("配置读取失败 %v（按默认值继续）", err)
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch k {
		case "GHRP_ENABLE":
			conff.enable = v == "1"
		case "GHRP_MODE":
			conff.mode = v
		case "GHRP_MIRROR_STATION":
			conff.mirrorStation = v
		case "GHRP_MIRROR_HARD":
			conff.mirrorHard = strings.Fields(v)
		case "GHRP_DNS_UPSTREAM":
			conff.dnsUpstream = strings.Fields(strings.ReplaceAll(v, ",", " "))
		}
	}
	if len(conff.dnsUpstream) == 0 {
		// FastGithub 的 FallbackDns 同义：必须支持 TCP 查询，且是线路可达的公共解析器。
		conff.dnsUpstream = []string{"223.5.5.5:53", "119.29.29.29:53", "114.114.114.114:53"}
	}
	logf("配置载入 enable=%v mode=%s 镜像站=%q 下载域=%d 个 上游DNS=%d 个", conff.enable, conff.mode, conff.mirrorStation, len(conff.mirrorHard), len(conff.dnsUpstream))
}

// ---- 接管装配 ----
//
// 口径（2027-01-01 重建）：接管不再按「段表 IP 清单」逐条下发，改成与网络无关的固定规则——
// 所有出站 443 进引擎，引擎按 ClientHello 里的 ServerName 分流：受管域走反代，其余原样透传。
// 这样切网、换运营商、换解析答案都不需要重建规则，旧那套“网络事件驱动重建链”整条删掉。
//
// 头部两条 RETURN 缺一不可：
//   - 目的 127/8 直接放行，否则引擎自己连上游时又被重定向回自己，形成死循环；
//   - uid 0 放行，否则 root 侧的安装、自检、模块自身出站全被卷进来。

const redirChain = "GHFAST"

func iptables(args ...string) (string, error) {
	out, err := exec.Command("iptables", append([]string{"-t", "nat"}, args...)...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func redirectInstall() {
	// 幂等：链已存在时 -N 会报错，忽略即可，随后 -F 清空按新口径重装。
	iptables("-N", redirChain)
	if _, err := iptables("-F", redirChain); err != nil {
		logf("接管：清空旧链失败 %v", err)
		return
	}
	steps := [][]string{
		{"-A", redirChain, "-d", "127.0.0.0/8", "-j", "RETURN"},
		// 引擎自己发出的 DNS 查询直接放行，必须排在 `--uid-owner 0 -j RETURN` 之前：
		// 那条 RETURN 只是退出本链，包会继续落到 nat OUTPUT 的下一条 ADGUARD——
		// 它的 `-p udp --dport 53 -j REDIRECT --to-ports 44328` 把模块发往 223.5.5.5:53 的查询
		// 改道回本机 AdGuard，AdGuard 再把受管域转给 127.0.0.1:15353（本进程），绕一圈拿回环。
		// nat 表里 ACCEPT 是终止整表遍历，包按原目的地走默认路由出网，AdGuard 看不到它。
		//
		// 这里不能用 SO_MARK 放行：Android 的路由按 fwmark 选表，`ip rule` 末尾是
		// `32000: from all unreachable`，自定义 mark 不命中任何路由表，包直接 network is unreachable
		// （2027-01-02 17:57:49 实测，三条明文源全是这个报错）。按 uid0+53 放行不受路由表影响。
		{"-A", redirChain, "-m", "owner", "--uid-owner", "0", "-p", "udp", "--dport", "53", "-j", "ACCEPT"},
		{"-A", redirChain, "-m", "owner", "--uid-owner", "0", "-p", "tcp", "--dport", "53", "-j", "ACCEPT"},
		{"-A", redirChain, "-m", "owner", "--uid-owner", "0", "-j", "RETURN"},
	}
	// 不碰 53：跟随「53 端口实际被谁接走」的那一方（AdGuard / 系统解析）。
	// 2027-01-01 实测：nat OUTPUT 第 1 条是 ADGUARD，它把 dport 53 一律改道到自己的端口，
	// 且只放行 uid0+gid9000；模块在这里再挂一条改道永远轮不到（包计数 0/0），
	// 就算轮到了也是从别人手里抢，与跟随口径相反。解析一律交给原来那一方，模块只做 443。
	// 只圈 GitHub 段：2027-01-01 实测，全量 443 会把整机所有 HTTPS 卷进引擎，
	// 非受管域只能靠 SO_ORIGINAL_DST 透传，日志里成片 connection refused（106.38.225.x / 111.206.29.x），
	// 页面加载被拖到乱序。这里按段一条一条装，段外流量一律不碰。
	// 53 改道（自己接管形态）：与段表无关，段表空也要装——否则 DNS 接管等于没接。
	// 链首已有的 `-d 127.0.0.0/8 RETURN` 与 `--uid-owner 0 RETURN` 同时是防环闸：
	// 本进程自己转发出去的上游查询不会被再截一次（不然系统 DNS 也会被改道回来，环死）。
	if dnsOwns53 && dnsPort != "" {
		steps = append(steps,
			[]string{"-A", redirChain, "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", dnsPort},
			[]string{"-A", redirChain, "-p", "tcp", "--dport", "53", "-j", "REDIRECT", "--to-ports", dnsPort},
		)
	}

	webSegsMu.Lock()
	segs := append([]*net.IPNet(nil), webSegs...)
	webSegsMu.Unlock()
	if len(segs) == 0 {
		logf("接管：段表为空，本次只装 DNS 接管（443 段规则缺失，段表载入后需重启引擎）")
	} else {
		for _, n := range segs {
			steps = append(steps, []string{"-A", redirChain, "-d", n.String(), "-p", "tcp", "--dport", "443", "-j", "REDIRECT", "--to-ports", "443"})
		}
	}
	for i, s := range steps {
		if out, err := iptables(s...); err != nil {
			logf("接管：第 %d/%d 步 %v 失败 %v %s；接管不完整，链上只剩前 %d 条", i+1, len(steps), s, err, out, i)
			return
		}
	}
	// OUTPUT 只挂一次：反复 -I 会堆出多条同名跳转，流量被重复重定向。
	// 用 -C 先问，没有才 -I。
	if _, err := iptables("-C", "OUTPUT", "-j", redirChain); err != nil {
		if out, err := iptables("-I", "OUTPUT", "-j", redirChain); err != nil {
			logf("接管：挂 OUTPUT 失败 %v %s", err, out)
			return
		}
	}
	logf("接管在位：nat OUTPUT -> %s，按段表 REDIRECT 443 进引擎，按 ServerName 分流", redirChain)
}

func redirectClear() {
	for i := 0; i < 8; i++ {
		if _, err := iptables("-D", "OUTPUT", "-j", redirChain); err != nil {
			break
		}
	}
	iptables("-F", redirChain)
	iptables("-X", redirChain)
}

// 不再做「受管域解析补链」。
//
// 这段本来存在的理由：跟随口径下解析交给 53 的实际监听者，它给出的地址不保证落在 GitHub 自有段内
// （2027-01-01 实测 github.com -> 20.6.7.17，17 条段全圈不到），所以要把解析结果补成 /32 才能进引擎。
// 现在模块自己拿解析：受管域一律答 127.0.0.1 / ::1，客户端连的就是本机 443，不存在「段外地址漏出去」。
// 留着反而是错的——补进来的是真地址 /32，会把本该进环回的流量又按真地址圈一遍，还多一次解析。

// lockFile 持有单实例锁的文件描述符，必须留在包级。
//
// 用局部变量时函数返回后 *os.File 无人引用，GC 触发 finalizer 关掉 fd，flock 随 fd 关闭而释放：
// 第一个进程还活着，锁却已经没了，第二个实例照样能过锁、装一遍链、最后在 bind 端口时失败退出。
// 2027-01-02 实机实测：17:54:49 正常启动，17:55:06 又来一个实例打满启动日志并报
// `listen udp 127.0.0.1:15353: bind: address already in use`、`listen tcp4 127.0.0.1:443: bind: address already in use`。
var lockFile *os.File

// lockInstance 单实例：引擎被重复拉起时，第二个进程立刻退出。
// 用 flock 而不是 pid 文件——进程被 kill -9 时 pid 文件会留脏值，flock 随进程释放。
func lockInstance(path string) bool {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return false
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return false
	}
	lockFile = f
	return true
}

func main() {
	state := flag.String("state", "/data/adb/github-sni-bypass", "运行数据目录")
	conf := flag.String("conf", "/data/adb/modules/github-sni-bypass", "模块目录")
	listen := flag.String("listen", "127.0.0.1:443", "接管入口监听地址")
	dnsAddr := flag.String("dns", "127.0.0.1:15353", "DNS 接管监听地址（AdGuardHome 的上游）")
	initCA := flag.Bool("init", false, "只准备 CA 并打印 CA_HASH_NAME 后退出（证书装配脚本调用）")
	caPath := flag.String("ca", "", "CA 目录（配合 -init，缺省 <state>/ca）")
	flag.Parse()

	modDir = *conf
	stateDir = *state

	// 形态必须在起监听之前定下来：它决定监听地址本身。
	//   有 AdGuardHome（模块启用）→ 做它的上游，监听 -dns 给的 127.0.0.1:15353，绝不碰 53；
	//   没有（未装 / 已禁用）→ 自己独占 53：直接 bind 127.0.0.1:53，受管域自己答、其余转发系统 DNS。
	// 判据取「模块启用状态」而不是「开机瞬间谁先跑」：按进程判会在 AdGuard 起得晚时把它锁出 53。
	//
	// 绑 127.0.0.1:53 而不是 0.0.0.0:53 是必须的：REDIRECT 只把目的改成 127.0.0.1:53，源仍是客户端真实地址。
	// 绑 0.0.0.0 时内核给回包选的源是目的侧地址（如 192.168.1.60:53），与 conntrack 记的回程元组
	// （127.0.0.1:53 → 客户端）对不上，反向还原不生效，包被客户端 socket 当陌生源丢掉（实测 NoPorts +1、客户端 0 字节）。
	// 绑 127.0.0.1:53 后回包源固定 127.0.0.1:53，conntrack 认得，自动还原成客户端原本要问的那个 DNS 地址。
	agActive := adGuardActive()
	if agActive {
		dnsListen = *dnsAddr
	} else {
		dnsListen = "127.0.0.1:53"
	}
	if _, p, err := net.SplitHostPort(dnsListen); err == nil {
		dnsPort = p
	}

	// -init 是 lib/cacert.sh 与二进制之间的唯一契约入口：脚本只解析 CA_HASH_NAME 一行，
	// 幂等——证书已存在时只读取并打印指纹，不重签（重签会让已装进系统库的那张失效）。
	if *initCA {
		runInit(*caPath)
		return
	}

	os.MkdirAll(stateDir, 0o755)

	if !lockInstance(filepath.Join(stateDir, "ghfast.lock.file")) {
		return
	}
	var err error
	logFile, err = os.OpenFile(filepath.Join(stateDir, "ghfast.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	defer logFile.Close()

	loadConfig()
	loadDomains()
	// 接管规则是按段装的（只圈 GitHub 段），段表必须先就位，否则装出来是空链。
	loadSegments()

	// DNS 接管先起：它是 443 的上游入口——受管域解析到 127.0.0.1 之后，客户端连的就是本机 443。
	// 起不来就只跑 443 段表这条兜底腿（App 缓存了真 IP 时仍能进引擎），不影响原有路径。
	// 只在本进程确实在听 dnsListen 时才允许改道：startDNS 失败还装 53 重定向，
	// 等于把 53 指向没人应答的端口，整机 DNS 全断——所以 dnsOwns53 只在成功分支置真。
	if err := startDNS(dnsListen); err != nil {
		logf("DNS 接管未起：%v（只跑 443 段表腿）", err)
	} else if agActive {
		logf("DNS 接管形态：AdGuardHome 模块启用，做它的上游（不抢 53，转发只走 dnscrypt 防环）")
	} else {
		dnsOwns53 = true
		logf("DNS 接管形态：没有启用的 AdGuardHome，自己独占 53（受管域自己答，其余转发系统 DNS）")
	}

	redirectInstall()

	ln, err := listenTCP(*listen)
	if err != nil {
		logf("监听 %s 失败 %v", *listen, err)
		os.Exit(1)
	}
	logf("引擎启动：监听 %s，清单 %d 域", *listen, len(rules))

	// 同端口再起一条 IPv6 环回：DNS 接管让受管域的 AAAA 回 ::1，只监听 127.0.0.1 时
	// IPv6 客户端连 [::1]:443 会直接被拒（2027-01-01 首轮装机前的判据缺口），
	// 浏览器要等一次失败才回落 v4。这里让两条栈各有一条真监听，地址选择仍由客户端自己定。
	if la, err := net.ResolveTCPAddr("tcp", *listen); err == nil && la.IP != nil && la.IP.To4() != nil && !la.IP.IsUnspecified() {
		if ln6, err := listenTCP(net.JoinHostPort("::1", strconv.Itoa(la.Port))); err == nil {
			go serve(ln6)
			logf("引擎启动：同端口再监听 [::1]:%d（AAAA 回 ::1 需要它）", la.Port)
		} else {
			logf("IPv6 环回监听失败 %v（AAAA 仍回 ::1，v6 客户端会连不上）", err)
		}
	}

	// 解析器预热：开机后先把清单里每个域问一遍，页面第一枪就不用等 DNS。
	go warmUp()

	// 官方 meta 段表：开机动一次，之后每 6 小时一次，拉到新段就重装 443 段规则。
	go metaLoop()

	// 后台测速循环：对齐 FastGithub.DomainResolve.DomainResolveHostedService，
	// 每 1 秒把所有登记过的域重测一遍。FastGithub 没有网变监听，换网收敛就靠它。
	go speedLoop(context.Background())

	sigc := make(chan os.Signal, 1)
	signal.Notify(sigc, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigc
		logf("收到退出信号，撤接管")
		redirectClear()
		os.Exit(0)
	}()

	serve(ln)
}
