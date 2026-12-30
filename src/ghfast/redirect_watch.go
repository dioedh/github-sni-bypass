package main

// 重定向规则的安装只归引擎自己（单一执行点，脚本侧不再有任何一处装规则）。
//
// 为什么不能「开机装一次」就算完：开机那一刻网络可能还没起（WiFi 还没连、53 还没应答），
// 受管域一个地址都解析不出来，链里只剩 owner RETURN —— 等于这一整次开机都不接管
// （2026-12-30 实机实测：真重启后规则 0 条，GitHub 全程直连）。
// 本模块的判活口径本来就是「现场实测、测通就用」，规则也必须跟着实测走：
//  1. 引擎启动先试一次；不行就短退避再试几轮（53 常常比网络晚几秒才应答）；
//  2. 之后订阅内核网络事件（NETLINK_ROUTE 的链路 / IPv4 地址 / IPv4 路由变化），
//     一有变化立刻重新实测、重建规则 —— 有网就接管，切 WiFi / 切流量也会重建；
//  3. 规则为空时每 30 秒补一次，装上就停。不做周期全量重扫，不拉任何外部表。

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// redirectUID 是模块自身的 uid（引擎以 root 运行），链首放行它自己的出站连接，
// 否则它的上游连接会被拐回自己形成死循环。
const redirectUID = 0

// redirectMu 是建链唯一锁：整链重建与「请求期测出新地址立刻并入」两条路径不能同时改链，
// 两路并发 -F/-A 会把同一批地址各加一遍（实测过 35 条变 70 条）。
var redirectMu sync.Mutex

// redirectN 是最近一次重建铺上去的地址条数，0 表示当前没接管。
var redirectN int32

// iptables 路径只解析一次：引擎由 service.sh 拉起，PATH 里未必带着它。
var (
	iptOnce sync.Once
	iptBin  string
)

// lastSet 是上一次真正装进链里的地址集合（排序后拼接），用来判断「内容没变就别动链」：
// 整链重建要先清后建，清完到建完之间规则是空的，能不动就不动。
var lastSet string

func iptablesPath() string {
	iptOnce.Do(func() {
		for _, p := range []string{"iptables", "/system/bin/iptables", "/system/xbin/iptables"} {
			if _, err := exec.LookPath(p); err == nil {
				iptBin = p
				return
			}
		}
		iptBin = "iptables"
	})
	return iptBin
}

func iptRun(args ...string) error {
	out, err := exec.Command(iptablesPath(), args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func redirectCount() int { return int(atomic.LoadInt32(&redirectN)) }

// redirectRebuild 整链重建：取权威段主干 + 段外的解析地址，逐条铺 REDIRECT。
// 返回「铺上去的条数」与「当下一个地址都解析不出的受管域数」。
// 整链先清后建，所以重复调用不会叠出重复规则。
func (e *engine) redirectRebuild() (int, int) {
	// 先把这一轮要装的地址集合算出来（解析慢，放在锁外，不挡别的建链动作）。
	rows, missing := e.collectAddrs()
	// 请求期已经实测通过、此刻仍在用的地址也并进来：那些地址是当场验证过的，
	// 正好补上「53 给的答案被污染、规则里没有真地址」这个缺口。
	// 必须只并 IPv4：实测选路层允许用 v6 当上游（v6 常常更快），但这条链是 iptables，
	// 写 v6 进去必然 host/network not found——2026-12-30 真机实测就是这么报的
	// （2606:50c0:8003::215 两次追加失败），白刷错误日志还让重建结果对不上。
	// 段内的地址跳过：已由权威段规则覆盖，重复铺只会让条数随解析抖动膨胀。
	spans := e.authoritySpans()
	e.liveMu.Lock()
	for h, u := range e.liveUp {
		if u.addr == "" {
			continue
		}
		p := net.ParseIP(u.addr)
		if p == nil || p.To4() == nil {
			continue
		}
		if inSpans(spans, p) {
			continue
		}
		rows = append(rows, addrRow{ip: u.addr, host: h})
	}
	e.liveMu.Unlock()

	var ips []string
	seen := map[string]bool{}
	for _, r := range rows {
		if seen[r.ip] {
			continue
		}
		seen[r.ip] = true
		ips = append(ips, r.ip)
	}
	sort.Strings(ips)
	key := strings.Join(ips, ",")

	redirectMu.Lock()
	defer redirectMu.Unlock()

	// 集合与上一次完全相同、链里条数也对得上：不动链。
	// 整链重建是先清后建，清完到建完之间规则是空的，那一瞬进来的流量会直连出去。
	// 开机期网络事件很密，不判这一下就会反复清链重建（实测 32 秒内重建 8 次）。
	if key == lastSet && redirectCount() == len(ips) {
		return len(ips), missing
	}

	// 先摘 OUTPUT 上的跳转再清链，顺序反了会留下指向已删链的悬空跳转。
	for i := 0; i < 8; i++ {
		if err := iptRun("-t", "nat", "-D", "OUTPUT", "-j", redirectChain4); err != nil {
			break
		}
	}
	_ = iptRun("-t", "nat", "-F", redirectChain4)
	_ = iptRun("-t", "nat", "-X", redirectChain4)
	if err := iptRun("-t", "nat", "-N", redirectChain4); err != nil {
		e.logf("重建重定向失败：建链 %s 出错：%v", redirectChain4, err)
		atomic.StoreInt32(&redirectN, 0)
		lastSet = ""
		return 0, missing
	}
	if err := iptRun("-t", "nat", "-A", redirectChain4, "-m", "owner",
		"--uid-owner", strconv.Itoa(redirectUID), "-j", "RETURN"); err != nil {
		e.logf("重建重定向失败：写 owner RETURN 出错：%v", err)
		atomic.StoreInt32(&redirectN, 0)
		lastSet = ""
		return 0, missing
	}
	if err := iptRun("-t", "nat", "-C", "OUTPUT", "-j", redirectChain4); err != nil {
		if err := iptRun("-t", "nat", "-I", "OUTPUT", "1", "-j", redirectChain4); err != nil {
			e.logf("重建重定向失败：挂 OUTPUT 出错：%v", err)
			atomic.StoreInt32(&redirectN, 0)
			lastSet = ""
			return 0, missing
		}
	}

	n := 0
	spanN := 0
	for _, ip := range ips {
		if err := iptRun("-t", "nat", "-A", redirectChain4, "-p", "tcp",
			"-d", ip, "--dport", "443", "-j", "REDIRECT", "--to-ports", "443"); err != nil {
			e.logf("重定向规则追加失败 %s：%v", ip, err)
			continue
		}
		n++
		if strings.Contains(ip, "/") {
			spanN++
		}
	}
	lastSet = key
	atomic.StoreInt32(&redirectN, int32(n))
	e.logf("重定向已重建：%s 共 %d 条（权威段 %d + 段外地址 %d，还没解析出地址的受管域 %d 个）",
		redirectChain4, n, spanN, n-spanN, missing)
	return n, missing
}

// startRedirectWatch 在引擎启动时拉起：先把规则建起来，然后交给内核网络事件驱动。
func (e *engine) startRedirectWatch() {
	// 先把权威段表预热一次：劫持范围的主干来自它（meta.json 的 web/pages/api），
	// 拿不到就退化成「只用解析地址」，也就是今天的行为，不会比现状更差。
	_ = e.ensureMeta()
	// 先把「有没有网」从内核读出来：开机早期没有网络事件，不知道状态就没法判
	// 「这次连不通是上游死还是本地没网」。
	online, netKey := netState()
	e.setNetState(online, netKey)
	prevN, prevMiss := e.redirectRebuild()
	// 联网和 53 就绪往往比引擎晚十几秒，而且受管域是一批批开始能解析的：
	// 只要还在改善（条数涨了，或解析不出的域少了），就按 8 秒一档继续补，
	// 最多 8 档（约 1 分钟）。没有改善就收手——剩下的交给网络事件和「规则为空才补」的循环，
	// 不做周期全量重扫，也不无限空转。
	for i := 0; i < 8; i++ {
		if prevN > 0 && prevMiss == 0 {
			break
		}
		time.Sleep(8 * time.Second)
		n, miss := e.redirectRebuild()
		improved := n > prevN || miss < prevMiss
		prevN, prevMiss = n, miss
		if !improved {
			break
		}
	}
	go e.redirectFillLoop()
	go e.redirectOnNetlink()
}

// redirectFillLoop 只在「当前完全没接管」时补建：正常有规则时什么都不做，
// 不做周期全量重扫、不拉表。开机没网就是靠这里在联网后补上。
func (e *engine) redirectFillLoop() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for range t.C {
		// 手动复核入口：往状态目录放一个 refresh.now，这一趟就把权威段表置为过期并立刻重取，
		// 取到新表后 markStale 会把各域地址标成待复核（旧地址继续用，访问时后台重测、测通才覆盖）。
		// 为什么走文件：引擎是常驻进程，外部诊断命令是另一个进程，碰不到它的内存；
		// 文件是这里既有的做法（mirror.mode 同款），读到即删，不留长期状态。
		if e.takeRefreshFlag() {
			go e.forceMetaRefresh()
		}
		// 顺带刷新在线状态：netlink 事件偶尔会被丢弃，这里用同一个 ticker 纠一次，
		// 不新增定时器。状态没变就是一次 /proc 读取，零流量零连接。
		online, netKey := netState()
		e.setNetState(online, netKey)
		if !online {
			continue
		}
		if redirectCount() > 0 {
			continue
		}
		e.redirectRebuild()
	}
}

// takeRefreshFlag 检查并消费手动复核标记；读到就删，返回是否读到。
func (e *engine) takeRefreshFlag() bool {
	p := filepath.Join(e.state, "refresh.now")
	if _, err := os.Stat(p); err != nil {
		return false
	}
	if err := os.Remove(p); err != nil {
		return false
	}
	return true
}

// forceMetaRefresh 把内存里的权威段表置为过期，立刻重取一次。
//
// 重取成功后 ensureMeta 会发现「内存里本来就有旧表」，于是走 markStale：
// 各域地址被标成待复核，旧地址继续供请求使用，等下一次访问时后台重测、测通才覆盖。
// 全程不清空缓存、不先删地址，所以没有「无地址可用」的窗口。
func (e *engine) forceMetaRefresh() {
	e.metaMu.Lock()
	e.metaAt = time.Time{}
	e.metaMu.Unlock()
	e.logf("手动复核：权威段表置为过期，立即重取并标记各域地址待复核")
	if e.ensureMeta() == nil {
		e.logf("手动复核：权威段表这次没取到，保持现状（旧表与旧地址继续用）")
	}
}

// redirectOnNetlink 订阅内核网络事件：链路 / IPv4 地址 / IPv4 路由任何变化都重建。
// 切 WiFi、切移动数据、开关飞行模式、重连热点都会走到这里。
func (e *engine) redirectOnNetlink() {
	const (
		rtmgrpLink       = 0x1
		rtmgrpIPv4Route  = 0x8
		rtmgrpIPv4IfAddr = 0x10
	)
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW, syscall.NETLINK_ROUTE)
	if err != nil {
		e.logf("网络事件监听起不来：%v（改由 30 秒补建兜）", err)
		// 监听起不来就没有事件能刷新在线状态：此时必须按「有网」放行，
		// 否则一旦开机早期判成没网，就会永久拒绝所有上游实测（全站 502）。
		e.setNetState(true, "netlink-unavailable")
		return
	}
	defer syscall.Close(fd)
	sa := &syscall.SockaddrNetlink{
		Family: syscall.AF_NETLINK,
		Groups: rtmgrpLink | rtmgrpIPv4Route | rtmgrpIPv4IfAddr,
	}
	if err := syscall.Bind(fd, sa); err != nil {
		e.logf("网络事件监听绑定失败：%v（改由 30 秒补建兜）", err)
		e.setNetState(true, "netlink-unavailable")
		return
	}
	buf := make([]byte, 16384)
	var last time.Time
	for {
		if _, _, err := syscall.Recvfrom(fd, buf, 0); err != nil {
			time.Sleep(time.Second)
			continue
		}
		// 一次联网会连发几十条事件：静默 1.5 秒把这一批合并成一次重建，
		// 并且两次重建之间至少隔 10 秒——开机后到网络稳定这段事件最密，
		// 隔得太近会反复清链重建，反而给流量留出直连的空窗。
		time.Sleep(1500 * time.Millisecond)
		// 先把在线状态按内核真实情况刷新：飞行模式 / 断网时就别拿"连不通"去判上游死。
		// 有网/没网切换或出口链路换了，缓存旧地址一并作废（旧网能用的地址新网不一定能用）。
		online, netKey := netState()
		e.setNetState(online, netKey)
		if !online {
			// 没网时不重建：解析必然失败，链会被清空，白等一次。
			// 网络回来的那条事件会再走到这里。
			continue
		}
		if !last.IsZero() && time.Since(last) < 10*time.Second {
			continue
		}
		last = time.Now()
		e.redirectRebuild()
	}
}

// netState 从内核视角判「现在到底有没有网」，并给一个网络标识（出口接口）。
//
// 两个坑都是 2026-12-30 在 PKR110 上实测撞出来的，别再照搬 Linux 桌面写法：
//  1. **Android 不在 /proc/net/route 里导出默认路由**（多表架构，默认路由不在 main 表）。
//     实测该文件只有 `wlan0 0001A8C0 ... 0001`（192.168.1.0/24 直连路由，Flags=UP），
//     找 Destination=00000000 永远找不到 —— 于是整个 v4 分支都不命中。
//     正确判据是「非 lo 接口存在任意 v4 路由条目（带 RTF_UP）+ 该接口不是 down」。
//  2. **::/0 会落在 dummy0 这类虚拟接口上**（实测 dummy0 metric 00000400 排在最前）。
//     只看「有 ::/0」就会把虚拟接口当成出网口，并把 key 从 v4 换成 v6:dummy0，
//     触发一次无意义的缓存清空。判据补成「该接口确有 global IPv6 地址」。
func netState() (bool, string) {
	// 1) IPv4：非 lo 接口任一 v4 路由条目、Flags 含 RTF_UP(0x1)、接口不是 down。
	if b, err := os.ReadFile("/proc/net/route"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 8 || f[0] == "lo" {
				continue
			}
			fl, err := strconv.ParseInt(f[3], 16, 32)
			if err != nil || fl&0x1 == 0 {
				continue
			}
			if !linkDownName(f[0]) {
				return true, "v4:" + f[0]
			}
		}
	}
	// 2) IPv6：::/0（32 个 0 + 长度 00），出口必须是有 global 地址的真实接口。
	if b, err := os.ReadFile("/proc/net/ipv6_route"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 10 {
				continue
			}
			if f[0] != "00000000000000000000000000000000" || f[1] != "00" {
				continue
			}
			name := f[len(f)-1]
			if name == "" || strings.HasPrefix(name, "lo") || strings.HasPrefix(name, "dummy") {
				continue
			}
			if hasGlobalV6(name) && !linkDownName(name) {
				return true, "v6:" + name
			}
		}
	}
	return false, ""
}

// hasGlobalV6 判该接口有没有 global（scope=00）IPv6 地址。
// 只带 link-local 的虚拟接口（dummy0 就是这种）不算能出网。
func hasGlobalV6(name string) bool {
	b, err := os.ReadFile("/proc/net/if_inet6")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		// 行格式：<32位hex地址> <ifindex> <prefixlen> <scope> <flags> <ifname>
		f := strings.Fields(line)
		if len(f) < 6 {
			continue
		}
		if f[5] == name && f[3] == "00" {
			return true
		}
	}
	return false
}

// linkDownName 只认 operstate 明确的 "down"；up/unknown 都算在线
// （Android 的 rmnet_data* 常态就是 unknown，按 unknown 判死会把移动数据判成没网）。
func linkDownName(name string) bool {
	b, err := os.ReadFile("/sys/class/net/" + name + "/operstate")
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(b)) == "down"
}
