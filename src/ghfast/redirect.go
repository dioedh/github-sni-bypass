package main

// 接管方式：iptables nat OUTPUT 精确重定向（纯独立，不写 /etc/hosts）。
//
// 口径（用户 2026-12-30 拍定）：
//   - 模块不再往 /etc/hosts 写任何受管域，别人模块（AdGuard）读 hosts 拿到的是干净内容；
//   - 只把「GitHub 的地址范围」的 443 重定向到本机引擎，别的流量一律不碰；
//   - 地址范围 = 权威段表（meta.json 的 web/pages）里非 /32 的 IPv4 段（主干，
//     浏览器连段内哪一条都在链内、不看 DNS 脸色）+ 段外的解析地址与请求期实测地址
//     （覆盖 api、assets 这类落在段外的域）；不写 /etc/hosts、不落额外的表；
//   - 规则由引擎自己装（redirect_watch.go）：启动建一次、网络事件驱动重建、空了就补，
//     不做「开机装一次就再也不管」；
//   - 模块自己去连上游的那一路流量由链首 `-m owner --uid-owner 0 -j RETURN` 放走
//     （模块以 root 运行）。不能用 SO_MARK：Android 用 fwmark 选路由表，
//     打任意 mark 会让 socket 查表失败，直接 network is unreachable（本轮实测）。

import (
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"sync/atomic"
)

// redirectChain4 是模块自建的 nat 链（本机内核对 IPv6 nat 支持不全，只做 IPv4）。
const redirectChain4 = "GHFAST"

// authorityHost 是「这条规则来自权威段主干」的标记，只用于日志与计数，不是真实域名。
const authorityHost = "authority"

// addrRow 是一条「地址 + 它属于哪个受管域」的对应关系。
type addrRow struct{ ip, host string }

// authorityCIDRs 从权威段表（meta.json 的 web/pages）取「非 /32 的 IPv4 段」，
// 当作劫持范围的主干。口径（用户 2026-12-31 拍定）：浏览器连到段内哪一条都在链内，
// 不看 DNS 当下回哪一条。2026-12-31 实测：流量下运营商 DNS 回 140.82.112.3/114.3 轮转，
// 而模块跟随 53 拿到的答案固定是 20.247.166.64（AdGuard 缓存），两边一分叉就整段绕过
// 模块直连，主域卡死；WiFi 恰好撞上同一批地址才秒上。
// 只取 web + pages：2026-12-31 实测这份表 web 里 81 条 IPv4 大段就是 GitHub 的全部边缘段
// （4 条自有 /20、/22 加 77 个 Azure /28，20.247.166.64/28 正在其中），pages 全 /32 不必铺，
// api 的 4 条已被 web 覆盖。表里那几百条 Azure 碎段在 hooks 等字段，不属于本模块范围，不取。
func (e *engine) authorityCIDRs() []string {
	e.metaMu.Lock()
	m := e.metaDoc
	e.metaMu.Unlock()
	if m == nil {
		return nil
	}
	all := make([]string, 0, len(m.Web)+len(m.Pages))
	all = append(all, m.Web...)
	all = append(all, m.Pages...)
	var out []string
	seen := map[string]bool{}
	for _, c := range all {
		_, n, err := net.ParseCIDR(strings.TrimSpace(c))
		if err != nil || n.IP.To4() == nil {
			continue
		}
		if ones, _ := n.Mask.Size(); ones == 32 {
			continue
		}
		s := n.String()
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// authoritySpans 把 authorityCIDRs 解析成网段，供「这条地址是否已被段覆盖」判重用。
func (e *engine) authoritySpans() []*net.IPNet {
	var spans []*net.IPNet
	for _, c := range e.authorityCIDRs() {
		if _, n, err := net.ParseCIDR(c); err == nil {
			spans = append(spans, n)
		}
	}
	return spans
}

// inSpans 判断地址是否已落在某个权威段内（段内不必再单独铺一条规则）。
func inSpans(spans []*net.IPNet, p net.IP) bool {
	for _, n := range spans {
		if n.Contains(p) {
			return true
		}
	}
	return false
}

// collectAddrs 取劫持范围的完整集合：权威段主干在前，段外的解析地址在后。
// IPv6 一律不取：本机内核没有 ip6tables nat 表，规则写了也不生效。
// 第二个返回值是「当下一个地址都解析不出来的受管域数」，调用方用它判断是否还没覆盖全。
func (e *engine) collectAddrs() ([]addrRow, int) {
	var hosts []string
	for h := range e.domains {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	var rows []addrRow
	spans := e.authoritySpans()
	for _, c := range e.authorityCIDRs() {
		rows = append(rows, addrRow{ip: c, host: authorityHost})
	}
	seen := map[string]bool{}
	missing := 0
	for _, h := range hosts {
		got := false
		for _, ip := range e.lookupHost(h) {
			p := net.ParseIP(ip)
			if p == nil || p.To4() == nil {
				continue
			}
			got = true
			if inSpans(spans, p) {
				continue
			}
			if seen[ip] {
				continue
			}
			seen[ip] = true
			rows = append(rows, addrRow{ip: ip, host: h})
		}
		if !got {
			missing++
		}
	}
	return rows, missing
}

// addrsDump 实现 -addrs：把每个受管域当下的解析地址逐行打印成「4 <ip> <域>」。
// 这是诊断/脚本读地址的出口，不写盘、不缓存，随时可以重跑。
func (e *engine) addrsDump() {
	rows, _ := e.collectAddrs()
	for _, r := range rows {
		fmt.Fprintf(os.Stdout, "4 %s %s\n", r.ip, r.host)
	}
}

// registerRule 把一条实测出的地址并入重定向链。
func (e *engine) registerRule(ip string) {
	if p := net.ParseIP(ip); p == nil || p.To4() == nil {
		return
	}
	e.ruleAdd(ip)
}

// ruleAdd 把一条地址追加进重定向链（幂等）。实测出新地址时由引擎自己调，
// 这样开机后新出现的地址不用等下一次全量重建就已经被接管。
func (e *engine) ruleAdd(ip string) {
	// 只写 IPv4 规则：这条链是 iptables（v4），本机内核没编 ip6tables nat 表
	// （2026-12-30 实测 ip6tables -t nat 报 Table does not exist），v6 地址写进来
	// 必然 host/network not found。注意这只是「拦截层」的边界：v6 地址照样可以
	// 作为反代上游被 dial，两件事互不影响，所以选路层不对 v6 做任何预设。
	p := net.ParseIP(ip)
	if p == nil || p.To4() == nil {
		return
	}
	// 段内地址已由权威段规则覆盖，不再单独铺一条：整链条数才不会随解析抖动膨胀。
	if inSpans(e.authoritySpans(), p) {
		return
	}
	// 与整链重建共用同一把锁：两边同时 -F/-A 会把同一批地址各加一遍。
	redirectMu.Lock()
	defer redirectMu.Unlock()
	if err := iptRun("-t", "nat", "-C", redirectChain4, "-p", "tcp", "-d", ip,
		"--dport", "443", "-j", "REDIRECT", "--to-ports", "443"); err == nil {
		return
	}
	if err := iptRun("-t", "nat", "-A", redirectChain4, "-p", "tcp", "-d", ip,
		"--dport", "443", "-j", "REDIRECT", "--to-ports", "443"); err != nil {
		e.logf("重定向规则追加失败 %s：%v", ip, err)
		return
	}
	atomic.AddInt32(&redirectN, 1)
	e.logf("重定向规则已追加 %s:443（实测通过即并入）", ip)
}
