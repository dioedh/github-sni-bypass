package main

// 上游地址的取法 —— 实用实测，没有表。
//
// 口径（用户 2026-12-30 拍定，覆盖此前所有表/池机制）：
//   - 不落任何表文件（accelerate.map 及写它的代码全部删除）；
//   - 不预扫、不做候选池、不设周期性全量重扫；
//   - 某个域第一次被访问时，现场实测两圈：第一圈用它自己在设备 53 上的解析结果
//     （通常几条真实地址）；第一圈全部没通过（含被污染）才退到 GitHub 官方
//     meta.json 的 web/api 段再实测一次。并发连打，第一条真正通过的就用它；
//   - 测出来的这条就在进程内复用；只有它连不通的那一刻才当场重新实测。
//     不等待、不重试同一条、不写盘，进程重启即清空。

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

const ghUserAgent = "Mozilla/5.0 (Windows Phone 10.0; Android 4.2.1; Microsoft; Lumia 950) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/46.0.2486.0 Mobile Safari/537.36 Edge/14.14263"

// metaRefresh 是官方网段表（meta.json）在内存里的重取间隔。它不是候选池：
// 里面只有 GitHub 自己公布的网段，实测仍然每次对网段里的地址实连。
const metaRefresh = 2 * time.Hour

// liveUp 是某个域上一次实测通过的地址（只在进程内，不落盘）。
type liveUp struct {
	addr string
	sni  string
}

// liveUpstream 返回该域当前可用的上游地址与 SNI；空串表示这次没测出来。
//
// 复用只看「还连得上」：每次取用前先真连一次 443，连不上立刻丢
// 丢掉并现场重测，所以死地址不会留到下一个请求。
func (e *engine) liveUpstream(host string) (string, string) {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	e.liveMu.Lock()
	cur, ok := e.liveUp[h]
	e.liveMu.Unlock()
	if ok && cur.addr != "" {
		d := net.Dialer{Timeout: 1200 * time.Millisecond}
		if c, err := d.Dial("tcp", net.JoinHostPort(cur.addr, "443")); err == nil {
			c.Close()
			return cur.addr, cur.sni
		}
		e.logf("实测：%s 的 %s 已连不通，当场重新实测", h, cur.addr)
	}
	addr, sni := e.probeLive(h, "/")
	if addr == "" {
		return "", ""
	}
	e.liveMu.Lock()
	e.liveUp[h] = liveUp{addr: addr, sni: sni}
	e.liveMu.Unlock()
	// 新测出来的地址当场并入重定向规则集，下一次别的进程连它就已经被接管。
	// 异步做：追加规则要 exec iptables，不能挡在请求路径上。
	go e.registerRule(addr)
	return addr, sni
}

// rematerialize 把某域当前上游作废，并用这次的真实请求路径现场重测一条，返回新地址。
//
// 为什么要有它：liveUpstream 复用前的验证只是「TCP 443 还连得上」，便宜但粗。
// 2026-12-30 实机撞到缝里了：185.199.109.215 的 TCP 一秒内连上，/assets/*.js
// 却 http2 拿不到响应头，于是一直被判"还活着"、永不换人，整整 6 次请求全 502。
// 所以真取不回内容时不能只记一条日志，必须把这条作废、用这条真实路径重测换人。
func (e *engine) rematerialize(host, path string) (string, string) {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	e.liveMu.Lock()
	old := e.liveUp[h].addr
	delete(e.liveUp, h)
	e.liveMu.Unlock()
	if old != "" {
		e.logf("实测：%s 的上游 %s 真取不回内容，作废，用真实路径 %s 现场重测", h, old, path)
	}
	addr, sni := e.probeLive(h, path)
	if addr == "" {
		return "", ""
	}
	e.liveMu.Lock()
	e.liveUp[h] = liveUp{addr: addr, sni: sni}
	e.liveMu.Unlock()
	go e.registerRule(addr)
	return addr, sni
}

// probeLive 现场实测一条可用地址：两圈，首通即用。
//
//	第一圈：设备 53（谁监听就跟谁）给的当下真实地址，通常几条，秒级测完；
//	第二圈：第一圈全部没通过（含 53 被污染、给出整批死地址）才退到 GitHub 官方网段再实测一次。
//
// path 是实测要走的真实请求路径：平时传 "/"；反代某条上游真取不回内容时，
// 传当前那条 URL 的 Path，让"测的"和"用的"是同一条东西。
// 不预扫、不建池、不落表：两圈都只在这一个请求上跑，测出来的地址进内存复用。
func (e *engine) probeLive(host, path string) (string, string) {
	sni := e.liveSNI(host)
	if cand := candidates(host); len(cand) > 0 {
		if h := e.probeFirst(host, cand, enumConcurrency, sni, path); h != nil {
			e.logf("实测：%s → %s（%dms，试了 %d 条，SNI=%q）", host, h.ip, h.elapsed.Milliseconds(), h.tried, sni)
			return h.ip, sni
		}
		e.logf("实测：%s 的 %d 条 53 地址在预算内没测出可用的，退到官方网段", host, len(cand))
	}
	if m := e.ensureMeta(); m != nil {
		ranges := m.Web
		switch {
		case host == "api.github.com":
			ranges = m.Api
		case host == "github.io" || strings.HasSuffix(host, ".github.io"):
			// GitHub Pages 走的是 pages 那批段（185.199.108.0/22 等），不在 web 段里。
			// 2026-12-30 实测：github.io 只按 web 段测会全失败，直接连 185.199.108.133
			// 却是 301、114ms 通。所以按域取对应段，不是一律 web。
			if len(m.Pages) > 0 {
				ranges = m.Pages
			}
		}
		if h := e.probeFirst(host, enumerateRanges(ranges), enumConcurrency, sni, path); h != nil {
			e.logf("实测：%s → %s（%dms，试了 %d 条，官方网段，SNI=%q）", host, h.ip, h.elapsed.Milliseconds(), h.tried, sni)
			return h.ip, sni
		}
		// 第三圈：发 SNI 全轮没用时（该 SNI 被针对性阻断，实测 gist.github.com 就是这种情况：
		// 带 SNI 连任何 GitHub 边缘都被重置，空 SNI 立刻通），改发空 SNI 再试官方网段。
		// GitHub 边缘按 Host 头路由、证书是含 *.github.com 的通配，空 SNI 一样能服务该域。
		// 只对 GitHub 自家站点做：CDN 域（githubassets 等）空 SNI 只会拿到占位页。
		if sni != "" && isGithubSite(host) {
			if h := e.probeFirst(host, enumerateRanges(ranges), enumConcurrency, "", path); h != nil {
				e.logf("实测：%s → %s（%dms，试了 %d 条，官方网段+空 SNI）", host, h.ip, h.elapsed.Milliseconds(), h.tried)
				return h.ip, ""
			}
		}
	}
	e.logf("实测：%s 在预算内没测出可用的（53 与官方网段都没通过）", host)
	return "", ""
}

// isGithubSite 判断是不是 GitHub 自家站点（走同一套边缘、证书含通配 *.github.com）。
func isGithubSite(host string) bool {
	return host == "github.com" || host == "github.io" ||
		strings.HasSuffix(host, ".github.com") || strings.HasSuffix(host, ".github.io")
}

// liveSNI 决定连上游时发什么 SNI：
//   - domains.conf 第二列显式填了替代名就用它（'-' 或空表示不发 SNI）；
//     这是 上游实现 ServerName 字段的同一口径，用来绕开被针对性阻断的 SNI
//     （实测：gist.github.com 的 SNI 被阻断，换成 github.com + 原 Host 头即可正常服务）；
//   - 没填时：主站/API 不发 SNI，CDN 域发自己的域名（Fastly 不发 SNI 只回占位页）。
func (e *engine) liveSNI(host string) string {
	if v, ok := e.sniRepl[host]; ok {
		if v == "-" || v == "" {
			return ""
		}
		return v
	}
	switch host {
	case "github.com", "www.github.com", "api.github.com":
		return ""
	}
	return host
}

// ensureMeta 取官方网段表：内存里 2 小时内的直接复用，过期或没有才重新拿一次。
func (e *engine) ensureMeta() *metaDoc {
	e.metaMu.Lock()
	defer e.metaMu.Unlock()
	if e.metaDoc != nil && time.Since(e.metaAt) < metaRefresh {
		return e.metaDoc
	}
	if m := e.loadMeta(e.state); m != nil {
		e.metaDoc = m
		e.metaAt = time.Now()
	}
	return e.metaDoc
}

// dialModule 给模块自己的请求（拉 meta.json）用：域名一律走模块的解析主路径
// （跟随设备上接管 53 的那个解析器），不走 Go 自带的 resolv.conf，也不走系统 hosts。
func (e *engine) dialModule(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: upConnTimeout}
	if net.ParseIP(host) != nil {
		return d.DialContext(ctx, network, addr)
	}
	ips := e.lookupHost(host)
	var lastErr error
	for _, ip := range ips {
		c, err := d.DialContext(ctx, network, net.JoinHostPort(ip, port))
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("解析不到 %s", host)
	}
	return nil, lastErr
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

