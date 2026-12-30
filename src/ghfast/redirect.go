package main

// 接管方式：iptables nat OUTPUT 精确重定向（纯独立，不写 /etc/hosts）。
//
// 口径（用户 2026-12-30 拍定）：
//   - 模块不再往 /etc/hosts 写任何受管域，别人模块（AdGuard）读 hosts 拿到的是干净内容；
//   - 只把「GitHub 地址集合」的 443 重定向到本机引擎，范围精确到 GitHub，别的流量一律不碰；
//   - 地址集合来自各受管域当下的解析结果 + 请求期实测已通过的地址，不展开官方网段、不落表；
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
	"sync/atomic"
)

// redirectChain4 是模块自建的 nat 链（本机内核对 IPv6 nat 支持不全，只做 IPv4）。
const redirectChain4 = "GHFAST"

// addrRow 是一条「地址 + 它属于哪个受管域」的对应关系。
type addrRow struct{ ip, host string }

// collectAddrs 取各受管域当下的 IPv4 地址：按域名排序（输出稳定）、IP 全局去重。
// IPv6 一律不取：本机内核没有 ip6tables nat 表，规则写了也不生效。
// 第二个返回值是「当下一个地址都解析不出来的受管域数」，调用方用它判断是否还没覆盖全。
func (e *engine) collectAddrs() ([]addrRow, int) {
	var hosts []string
	for h := range e.domains {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	var rows []addrRow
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
	if p := net.ParseIP(ip); p == nil || p.To4() == nil {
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
