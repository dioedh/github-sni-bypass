package main

// 上游地址的取法 —— 实用实测，没有表。
//
// 口径（用户 2026-12-30 拍定，覆盖此前所有表/池机制）：
//   - 不落任何表文件（accelerate.map 及写它的代码全部删除）；
//   - 不预扫、不做候选池、不设周期性全量重扫；
//   - 某个域第一次被访问时，现场实测两圈：第一圈用它自己在设备 53 上的解析结果
//     （通常几条真实地址）；第一圈全部没通过（含被污染）才退到 GitHub 官方
//     meta.json 的 web/api 段再实测一次。并发连打，第一条真正通过的就用它；
//   - 测出来的这条就在进程内复用；只有真实请求从它那里真取不回内容时，才当场重新实测换人。
//     TCP 连通性只在后台复核一次、仅留痕不作废；不写盘，进程重启即清空。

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
	// probed 表示这条地址已经做过一次后台连通性复核（见 recheckBehind）。
	// 每条地址只复核一次，TCP 探测不再压在请求路径上。
	probed bool
	// stale 表示权威段表刚刷新过，这条地址是用旧表测出来的、值得重测一条。
	// 它不影响可用性：旧地址照旧供请求使用，下一次该域被访问时后台重测，
	// 测通了才覆盖（见 refreshBehind）。先测后换，不出现"先删后测"的空窗。
	stale bool
}

// liveUpstream 返回该域当前可用的上游地址与 SNI；空串表示这次没测出来。
//
// 复用只看「缓存里有没有」：有就直接用，请求路径上不多等一个字节。
// 死地址由真实请求当场暴露（取不回内容即作废换人，见 rematerialize）；
// 前置的 TCP 连通性复核挪到后台、每条地址只做一次，仅留痕不作废。
//
// 为什么不再同步探测（2026-12-30 实机取证的结论）：1.2 秒的探测卡在请求路径上，
// 每条新连接都要先等它；而 IPv6 在移动网络下时通时不通，探测超时并不等于那条边缘真死，
// 一超时就作废 + 现场枚举 + 重建 iptables，把好地址换成了慢地址，
// 结果每个页面固定卡 1~2 秒（日志里 1.2s 探测 + 553~798ms 枚举）。
// path 是这次真实请求的路径，首访现场实测时用它当探针路径。
//
// 2026-12-30 实机根因：首访一律拿 "/" 去探针，而 github.githubassets.com 的 "/" 返回 404，
// 探针判据又是「4xx 一律判死」，于是四条本来能用的 IPv6（实测 604~1239ms、200）全部被判死，
// 页面 CSS/JS 整批 502。静态资源域没有 "/" 这个页面，探针必须打真实资源路径。
func (e *engine) liveUpstream(host, path string) (string, string) {
	// 本地没网时不实测、不判死：飞行模式 / 断网下任何连接都必然失败，
	// 拿这个失败去作废缓存、去枚举，等于把好地址误杀一遍再白耗电。
	if !e.online() {
		return "", ""
	}
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	e.liveMu.Lock()
	cur, ok := e.liveUp[h]
	needProbe := false
	needRefresh := false
	oldAddr := ""
	if ok && cur.addr != "" {
		if !cur.probed {
			cur.probed = true
			needProbe = true
		}
		// 权威段表刷新后标过 stale：这一枪仍用旧地址，同时排一次后台重测。
		// 先把 stale 压回 false，避免同一域每次请求都各排一轮。
		if cur.stale {
			cur.stale = false
			needRefresh = true
			oldAddr = cur.addr
		}
		if needProbe || needRefresh {
			e.liveUp[h] = cur
		}
	}
	e.liveMu.Unlock()
	if ok && cur.addr != "" {
		if needProbe {
			go e.recheckBehind(h, cur.addr)
		}
		if needRefresh {
			go e.refreshBehind(h, path, oldAddr)
		}
		return cur.addr, cur.sni
	}
	// 没有缓存：该域第一次被访问，或缓存刚被网络事件清掉。
	// 这种时候必须有地址才能发请求，只能现场测；同一域的并发首访全部挂到同一轮上
	// 等结果（probeOnce），既不各打一轮枚举，也不能把同批请求直接判失败
	// （2026-12-30 实机：加了 5 秒防抖判断后，开机首屏 6 个并发首访里 5 个当场 502）。
	addr, sni := e.probeOnce(h, path)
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

// cachedUpstream 只读当下缓存，不做任何实测。
//
// 给「刚被 5 秒防抖挡下」的路径用：那种时刻说明同一域刚有人测过（或正在测），
// 再起一轮枚举只会把连接打成一片，缓存里有什么就用什么，没有就快速失败。
func (e *engine) cachedUpstream(host string) (string, string) {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	e.liveMu.Lock()
	defer e.liveMu.Unlock()
	if cur := e.liveUp[h]; cur.addr != "" {
		return cur.addr, cur.sni
	}
	return "", ""
}

// recheckBehind 在后台复核一条缓存地址还连不连得上，只留痕、不作废。
//
// 为什么不作废：1.2 秒内连不上更可能是本地到那条地址的路由抖动（IPv6 尤其），
// 不是这条边缘真死。判死必须等真实请求取不回内容（rematerialize），
// 否则会把好地址换掉、还要重建一遍 iptables，页面反而卡得更久。
func (e *engine) recheckBehind(h, addr string) {
	d := net.Dialer{Timeout: probeDialTimeout}
	c, err := d.Dial("tcp", net.JoinHostPort(addr, "443"))
	if err == nil {
		c.Close()
		return
	}
	e.logf("复核：%s 的缓存地址 %s 后台 %s 内没连上（只记一笔，等真实请求裁决）",
		h, addr, probeDialTimeout)
}

// clearLiveUp 把所有域缓存的上游地址清掉，返回清掉的条数。
//
// 只给「换网」用：换网后旧网络的地址基本全死，留着它们只会让首枪先撞一遍死地址。
// 与 markStale 的分工：markStale 是段表刷新（同一张网络，旧地址多半还能用，只打标记）；
// 这里是网络本身换了（旧地址必死），所以直接作废，让下一次访问走现场枚举。
func (e *engine) clearLiveUp() int {
	e.liveMu.Lock()
	n := len(e.liveUp)
	e.liveUp = map[string]liveUp{}
	e.liveMu.Unlock()
	return n
}

// dropIdleConns 关掉各端点连接池里的空闲连接。
//
// 换网后旧网络的 keep-alive 连接已经不可用，留着只会让新请求复用它们、
// 写到一半挂住（2026-12-31 实测换网首枪挂满 15 秒）。只关空闲连接，不碰在途请求。
func (e *engine) dropIdleConns() {
	e.proxyMu.Lock()
	defer e.proxyMu.Unlock()
	for _, t := range e.transports {
		t.CloseIdleConnections()
	}
}

// markStale 在权威段表刷新成功后调用：把现有各域地址标成「待复核」。
//
// 这里不删任何东西。删了就会出现「旧地址已作废、新地址还没测出来」的空窗，
// 那段时间的请求只能现场阻塞实测（githubassets 一轮 1.2 秒起），页面反而卡。
// 所以只打标记：地址照旧供请求使用，下一次该域被访问时后台重测一条，
// 测通了再覆盖（refreshBehind）。换人的时机是「新的已经能用」，不是「旧的先下掉」。
func (e *engine) markStale(reason string) {
	e.liveMu.Lock()
	n := 0
	for k, v := range e.liveUp {
		if v.addr == "" || v.stale {
			continue
		}
		v.stale = true
		e.liveUp[k] = v
		n++
	}
	e.liveMu.Unlock()
	if n > 0 {
		e.logf("%s：%d 个域的地址标记待复核，旧地址继续用，访问时后台重测后覆盖", reason, n)
	}
}

// refreshBehind 用新测出来的一条覆盖该域旧地址：先测，测通了才覆盖。
//
// 与 rematerialize 的分工要说清，两者语义不同：
//   - rematerialize 是「这条地址真取不回内容，判死」——必须先作废，留着只会继续 502；
//   - refreshBehind 是「权威段表换了，想换一条更合新表的」——旧的还能用，
//     所以全程不断供，测不出来就保留旧地址，等下次访问再试。
func (e *engine) refreshBehind(h, path, oldAddr string) {
	addr, sni := e.probeOnce(h, path)
	e.liveMu.Lock()
	cur, ok := e.liveUp[h]
	switched := addr != ""
	if switched {
		// 覆盖写：直接拿新条目顶掉旧条目，中间没有「空 map」时刻。
		e.liveUp[h] = liveUp{addr: addr, sni: sni}
	} else if ok && cur.addr == oldAddr {
		// 重测没出结果：旧地址继续用，把标记还回去让下次访问再试。
		cur.stale = true
		e.liveUp[h] = cur
	}
	e.liveMu.Unlock()
	if switched {
		if addr == oldAddr {
			e.logf("段表刷新后复核：%s 仍选中 %s", h, addr)
		} else {
			e.logf("段表刷新后换人：%s 由 %s 换成 %s（先测后换，旧地址用到新地址就绪）", h, oldAddr, addr)
		}
		go e.registerRule(addr)
		return
	}
	e.logf("段表刷新后复核：%s 这一轮没测出可用地址，旧地址 %s 继续用，下次访问再试", h, oldAddr)
}

// probeCall 是同一域正在进行的那一轮实测。
type probeCall struct {
	done      chan struct{}
	addr, sni string
}

// probeOnce 把同一域的并发实测合并成一轮。
//
// 首屏几十个请求同时首访一个域时，不加这道闸就是几十轮枚举一起打出去
// （每轮还并发连 8 条 TCP），白耗流量与电；合并之后只有一个真正在测，
// 其余等它的结果，拿到同一条地址。
func (e *engine) probeOnce(host, path string) (string, string) {
	e.probeMu.Lock()
	if c, ok := e.probing[host]; ok {
		e.probeMu.Unlock()
		<-c.done
		return c.addr, c.sni
	}
	c := &probeCall{done: make(chan struct{})}
	e.probing[host] = c
	e.probeMu.Unlock()

	c.addr, c.sni = e.probeLive(host, path)

	e.probeMu.Lock()
	delete(e.probing, host)
	e.probeMu.Unlock()
	close(c.done)
	return c.addr, c.sni
}

// 现场实测的总预算：一次首枪从开始测到给出结论，不超过这么多。
//
// 原来没有总预算：每圈各占一个 8 秒整圈窗口（53 地址 → 官方网段 → 空 SNI），
// 三圈串行，外面还套 800ms / 2500ms 两轮退避重测，换网后那一枪最坏七十多秒。
// 2026-12-31 实测：换网首枪客户端 20 秒就断（WiFi 与流量一样），
// 用户口径是"探测超时当场就判定，为什么要等"。所以：
//   - 一次现场实测共用这一个预算，各圈只拿剩余时间，到点即判失败；
//   - 退避重测整段删掉：测不出来就当场返回，交给下一次访问重新现场实测，
//     而不是让这个请求在内存里干等。
const (
	liveLookupBudget      = 3 * time.Second  // 普通域一次现场实测的总时长上限（圈1 ≤1.2s，剩下给官方网段）
	liveDNSCandBudget     = 1200 * time.Millisecond // 普通域第一圈（53 给的那几条）上限：几条地址 1.2 秒足够判死
	liveAssetLookupBudget = 12 * time.Second // 静态资源域总上限：该域单条实测就要 2.5~4 秒、还要二次确认，按普通域压会把它全判死 → CSS/JS 502 → 页面乱序
)

// joinProbe 只等该域正在进行的那一轮实测，不新起一轮、不落盘。
//
// 给「5 秒防抖挡住、但同域已有别的请求在测」这条路径用：那种时刻直接返回失败
// 会让一批并发资源请求同时 502（2026-12-31 实测换网瞬间 22 个 css 一起挂），
// 挂到正在跑的那轮上等结果，网络一就绪整批一起恢复。
func (e *engine) joinProbe(host string, d time.Duration) string {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	e.probeMu.Lock()
	c, ok := e.probing[h]
	e.probeMu.Unlock()
	if !ok {
		return ""
	}
	select {
	case <-c.done:
		return c.addr
	case <-time.After(d):
		return ""
	}
}

// rematerialize 把某域当前上游作废，并用这次的真实请求路径现场重测一条，返回新地址。
//
// 为什么要有它：liveUpstream 复用前的验证只是「TCP 443 还连得上」，便宜但粗。
// 2026-12-30 实机撞到缝里了：185.199.109.215 的 TCP 一秒内连上，/assets/*.js
// 却 http2 拿不到响应头，于是一直被判"还活着"、永不换人，整整 6 次请求全 502。
// 所以真取不回内容时不能只记一条日志，必须把这条作废、用这条真实路径重测换人。
func (e *engine) rematerialize(host, path string) (string, string) {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	// 没网：这次失败不能算上游死，缓存保持原样，等网络回来再判。
	if !e.online() {
		e.logf("实测：本地没网，%s 的失败不记为上游死，保持原缓存", h)
		return "", ""
	}
	// 防抖：同一域 5 秒内只重测一次。一页几十个资源同时失败时，
	// 不加这道闸就是几十次并发枚举一起打出去，白耗流量与电。
	if !e.allowRetry(h) {
		e.logf("实测：%s 刚重测过（5 秒防抖），本次不重复枚举", h)
		return "", ""
	}
	e.liveMu.Lock()
	old := e.liveUp[h].addr
	delete(e.liveUp, h)
	e.liveMu.Unlock()
	if old != "" {
		e.logf("实测：%s 的上游 %s 真取不回内容，作废，用真实路径 %s 现场重测", h, old, path)
	}
	addr, sni := e.probeOnce(h, path)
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
	download := e.isDownloadHost(host)
	// 整次现场实测共用一个截止时间：各圈只拿剩余时间，到点当场判失败，
	// 不再让请求在这里干等（见 liveLookupBudget 处的实测记录）。
	total := liveLookupBudget
	dnsCandCap := liveDNSCandBudget
	if isStaticAssetHost(host) {
		total = liveAssetLookupBudget
		dnsCandCap = assetEnumBudget
	}
	deadline := time.Now().Add(total)
	left := func() time.Duration {
		if d := time.Until(deadline); d > 0 {
			return d
		}
		return 0
	}
	// 下载域第一圈：公共 DNS over TCP 拿「该域自己」的边缘地址。
	// 不能拿设备 53 的答案当首选——它可能被接管/污染，也不是这两个域的权威答案；
	// 更不能退到 GitHub 主站 web 段（20.x）：那段不托管这两个 Host，用它必得 404。
	if download {
		// 一分钟内刚整圈测过且没有可用边缘：不再重测，直接交镜像站。
		// 边缘整段不可达时，这条记忆省掉的是每次点下载都要多等的那个实测窗口。
		if e.downloadRecentlyFailed(host) {
			e.logf("实测：%s 一分钟内刚测过没有可用边缘，直接交镜像站代取", host)
			return "", ""
		}
		if dl := e.downloadResolve(host); len(dl) > 0 {
			if h := e.probeFirstWithin(host, dl, enumConcurrency, sni, path, left()); h != nil {
				e.clearDownloadFailed(host)
				e.logf("实测：%s → %s（%dms，试了 %d 条，公共 DNS 边缘，SNI=%q）", host, h.ip, h.elapsed.Milliseconds(), h.tried, sni)
				go e.pickBestBehind(host, path, h.ip, h.elapsed, dl)
				return h.ip, sni
			}
			e.logf("实测：%s 的 %d 条公共 DNS 边缘在预算内没测出可用的", host, len(dl))
			// 逐条留证：只在下载域、只在整圈失败后跑一次，用来区分「连不上/超时」
			// 与「连上了但这台边缘不认这个 Host（4xx）」两种完全不同的失败，
			// 别的域不看这个日志。
			for _, ip := range dl {
				// 逐条留证也要花时间，超出总预算就不再往下跑，避免又变成"一枪等二十秒"。
				if left() <= 0 {
					e.logf("下载域诊断：%s 总预算已用尽，剩余条目不再逐条留证", host)
					break
				}
				d, pass := e.probeOne(host, ip, sni, path)
				e.logf("下载域诊断：%s %s 通过=%v 耗时=%.0fms", host, ip, pass, float64(d.Microseconds())/1000)
			}
		} else {
			e.logf("实测：%s 公共 DNS（TCP 53）没给出地址", host)
		}
	}
	if cand := candidates(host); len(cand) > 0 {
		// 53 给的通常就几条，给 1.2 秒封顶；剩下的预算留给官方网段那一圈。
		bud := left()
		if bud > dnsCandCap {
			bud = dnsCandCap
		}
		if bud > 0 {
			if h := e.probeFirstWithin(host, cand, enumConcurrency, sni, path, bud); h != nil {
				e.logf("实测：%s → %s（%dms，试了 %d 条，SNI=%q）", host, h.ip, h.elapsed.Milliseconds(), h.tried, sni)
				go e.pickBestBehind(host, path, h.ip, h.elapsed, cand)
				return h.ip, sni
			}
		}
		if !download {
			e.logf("实测：%s 的 %d 条 53 地址在预算内没测出可用的，退到官方网段", host, len(cand))
		}
	}
	// 下载域到此为止：官方 web 段（20.x）不托管这两个 Host，用它只会在浏览器里得到 404
	// （2026-12-30 实机：release-assets 被配到 20.27.177.113，直接被回 404）。
	// 公共 DNS 与设备 53 都没测出真实边缘，就交镜像站代取，不再拿 web 段硬试。
	if download {
		e.markDownloadFailed(host)
		e.logf("实测：%s 没有可用的下载边缘；不走官方 web 段，交镜像站代取", host)
		return "", ""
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
		if bud := left(); bud > 0 {
			nets := enumerateRanges(ranges)
			if h := e.probeFirstWithin(host, nets, enumConcurrency, sni, path, bud); h != nil {
				e.logf("实测：%s → %s（%dms，试了 %d 条，官方网段，SNI=%q）", host, h.ip, h.elapsed.Milliseconds(), h.tried, sni)
				go e.pickBestBehind(host, path, h.ip, h.elapsed, nets)
				return h.ip, sni
			}
		} else {
			e.logf("实测：%s 总预算 %.1fs 已用尽，当场判定本轮失败，不再等", host, total.Seconds())
		}
		// 第三圈：发 SNI 全轮没用时（该 SNI 被针对性阻断，实测 gist.github.com 就是这种情况：
		// 带 SNI 连任何 GitHub 边缘都被重置，空 SNI 立刻通），改发空 SNI 再试官方网段。
		// GitHub 边缘按 Host 头路由、证书是含 *.github.com 的通配，空 SNI 一样能服务该域。
		// 只对 GitHub 自家站点做：CDN 域（githubassets 等）空 SNI 只会拿到占位页。
		if sni != "" && isGithubSite(host) {
			if bud := left(); bud > 0 {
				if h := e.probeFirstWithin(host, enumerateRanges(ranges), enumConcurrency, "", path, bud); h != nil {
					e.logf("实测：%s → %s（%dms，试了 %d 条，官方网段+空 SNI）", host, h.ip, h.elapsed.Milliseconds(), h.tried)
					return h.ip, ""
				}
			}
		}
	}
	e.logf("实测：%s 在预算内没测出可用的（53 与官方网段都没通过）", host)
	return "", ""
}

const (
	evalAlternates = 2                // 评优时最多再测几条候选（每条 8KB 筛选 + 64KB 完整校验）
	evalDebounce   = 60 * time.Second // 同一域两次评优的最小间隔
)

// allowEvaluate 给评优做每域防抖：60 秒内同一个域只评一轮。
func (e *engine) allowEvaluate(h string) bool {
	e.evalMu.Lock()
	defer e.evalMu.Unlock()
	if t, ok := e.evalAt[h]; ok && time.Since(t) < evalDebounce {
		return false
	}
	e.evalAt[h] = time.Now()
	return true
}

// pickBestBehind 在首枪选定之后，用后台把同域另外几条候选也测一遍，
// 评出「更稳更快」的一条覆盖过去，此后该域一直用它。
//
// 为什么要有它：首枪是 16 路并发「首通即用」，选出来的是最早跑完判定的那条，
// 不等于最稳最快。改成整圈评优（等窗口跑满再排序）会把每次冷启动固定拖到 2 秒，
// 不合算；所以首枪照旧先上，评优放后台，测通了才覆盖（先测后换，全程不断供）。
// 流量账：每条候选 8KB（筛选首块）+ 64KB（选中后完整校验），最多 2 条，
// 一个域每次冷启动只跑一轮，换网后各域各一次，不随请求数增长。
func (e *engine) pickBestBehind(host, path, chosen string, chosenDur time.Duration, ips []string) {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if !e.allowEvaluate(h) {
		return
	}
	if !e.online() {
		return
	}
	// 只比同域另外几条，排除正在用的那条，最多 2 条。
	var others []string
	for _, ip := range normIPs(ips) {
		if ip == chosen {
			continue
		}
		others = append(others, ip)
		if len(others) >= evalAlternates {
			break
		}
	}
	if len(others) == 0 {
		return
	}
	sni := e.liveSNI(h)
	var winIP string
	var winDur time.Duration
	for _, ip := range others {
		d, pass := e.probeOneBody(h, ip, sni, path, sieveProbeMinBody)
		if !pass {
			continue
		}
		// 与首枪同样的二次确认：两遍都过才算这条候选可信，避免"测一次通过、随即挂"。
		d2, pass2 := e.probeOne(h, ip, sni, path)
		if !pass2 {
			continue
		}
		if d2 > d {
			d = d2
		}
		if winIP == "" || d < winDur {
			winIP, winDur = ip, d
		}
	}
	if winIP == "" {
		e.logf("评优：%s 另外 %d 条候选都没通过，继续用首枪 %s（%dms）", h, len(others), chosen, chosenDur.Milliseconds())
		return
	}
	if winDur >= chosenDur {
		e.logf("评优：%s 首枪 %s（%dms）已是最快，候选 %s（%dms）不换", h, chosen, chosenDur.Milliseconds(), winIP, winDur.Milliseconds())
		return
	}
	// 先测后换：新地址已经实测两遍都过，才覆盖缓存；覆盖之后旧地址才不再被使用。
	e.liveMu.Lock()
	e.liveUp[h] = liveUp{addr: winIP, sni: sni}
	e.liveMu.Unlock()
	go e.registerRule(winIP)
	e.logf("评优：%s 由首枪 %s（%dms）换成 %s（%dms），此后该域都用这条", h, chosen, chosenDur.Milliseconds(), winIP, winDur.Milliseconds())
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
		had := e.metaDoc != nil
		e.metaDoc = m
		e.metaAt = time.Now()
		if had {
			// 内存里本来就有旧表、这次真取到了新表：跟权威段表同步复核一遍地址。
			// 只打标记不删缓存（见 markStale），换人是「先测后覆盖」。
			go e.markStale("权威段表已更新")
		}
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

// ------------------------------------------------- 网络状态 / 防抖 / 对冲支撑 ----
//
// 这一段的取舍（用户 2026-12-30 拍定）：
//   - 监听式，不轮询：状态全部由内核网络事件驱动（见 redirect_watch.go），不新增任何定时器；
//   - 「本地没网」和「上游死」必须分开判，否则飞行模式会把好缓存全判死、还白枚举；
//   - 失败一旦发生，立刻在后台重测换人，不等下一次请求；
//   - 同一域 5 秒防抖，避免失败风暴把探测连接打成一片；
//   - 首字节 1 秒没回来就向第二条候选并行发同一请求（对冲），只用 GET/HEAD、每域最多 2 条。

const (
	// retryDebounce 是同一域两次重测之间的最短间隔。
	retryDebounce = 5 * time.Second
	// hedgeDelay 是首字节对冲阈值：请求发出这么久还没拿到响应头，就并行打第二条候选。
	hedgeDelay = 1 * time.Second
	// hedgeMaxPerHost 是同一域允许并行的对冲请求数上限。
	hedgeMaxPerHost = 2
	// altDialBudget 是挑备选地址时单条 TCP 探测的上限。
	altDialBudget = 400 * time.Millisecond
	// probeDialTimeout 是后台复核一条缓存地址时的 TCP 上限，保持 1.2 秒不动：
	// TCP 的 SYN 重传定时器最小 1 秒，低于这个值就完全扛不住一次握手包丢失。
	probeDialTimeout = 1200 * time.Millisecond
)

// online 返回本地当前是否有网（默认路由且链路 up）。状态由内核事件刷新。
func (e *engine) online() bool {
	e.netMu.Lock()
	defer e.netMu.Unlock()
	return e.netOnline
}

// setNetState 由网络事件线程调用：刷新在线状态与网络标识（默认路由 + 出口链路）。
// 有网/没网切换或出口链路变了，缓存旧地址一并作废（旧网能用的地址新网不一定能用）。
func (e *engine) setNetState(online bool, key string) {
	e.netMu.Lock()
	wasOnline, wasKey := e.netOnline, e.netKey
	e.netOnline, e.netKey = online, key
	e.netMu.Unlock()
	if online != wasOnline {
		if online {
			e.logf("网络可用：恢复实测与换人")
		} else {
			e.logf("网络不可用（飞行模式/断网）：暂停实测，不作废上游缓存")
		}
	}
	if key != wasKey {
		// 出口变了就按换网处理（WiFi↔流量、换运营商、飞行模式重拨换了数据面接口）：
		// 2026-12-31 实测换网瞬间首枪先撞旧地址，建连 1.5 秒失败后重测又在旧 53 答案里
		// 一条条试（每条 1.5 秒），累计 15 秒白屏、两次连打都超时。所以换网就作废旧地址、
		// 断开旧连接，下一次上 GitHub 按新网络重新枚举（走 probeOnce 现场实测，
		// 用真实请求路径当探针）。
		e.dropIdleConns()
		n := e.clearLiveUp()
		e.logf("换网 %s：断开旧连接、清空 %d 个域的缓存地址，下次访问按新网络重新枚举", key, n)
	}
}

// allowRetry 是同一域的重测防抖闸：5 秒内只放行一次。
func (e *engine) allowRetry(h string) bool {
	e.retryMu.Lock()
	defer e.retryMu.Unlock()
	if t, ok := e.retryAt[h]; ok && time.Since(t) < retryDebounce {
		return false
	}
	e.retryAt[h] = time.Now()
	return true
}

// rematerializeAsync 在后台立刻重测一条并写回缓存，不挡请求路径。
// 触发点是「某条上游已被判定取不回内容」——那一刻就把人换掉，
// 让下一次请求直接命中新地址，而不是再等它自己撞一次。
func (e *engine) rematerializeAsync(host, path string) {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if !e.online() {
		return
	}
	if !e.allowRetry(h) {
		return
	}
	go func() {
		addr, sni := e.probeOnce(h, path)
		if addr == "" {
			return
		}
		e.liveMu.Lock()
		e.liveUp[h] = liveUp{addr: addr, sni: sni}
		e.liveMu.Unlock()
		go e.registerRule(addr)
		e.logf("实测：%s 后台重测完成 → %s，下次请求直接命中", h, addr)
	}()
}

// pickAlternate 给对冲挑一条「不是当前这条」的备选地址。
// 只从该域在设备 53 上的解析结果里挑（通常几条），并发 TCP 快速验证，取最快的一条；
// 不做完整请求验证——那一步由真正发出去的请求自己承担，所以这里只花几百毫秒。
func (e *engine) pickAlternate(host, curIP string) (string, string) {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	sni := e.liveSNI(h)
	var alt []string
	for _, ip := range candidates(h) {
		if ip != curIP {
			alt = append(alt, ip)
		}
	}
	if len(alt) == 0 {
		return "", ""
	}
	if len(alt) > 8 {
		alt = alt[:8]
	}
	type hit struct {
		ip string
		d  time.Duration
	}
	ch := make(chan hit, len(alt))
	for _, ip := range alt {
		go func(ip string) {
			start := time.Now()
			d := net.Dialer{Timeout: altDialBudget}
			c, err := d.Dial("tcp", net.JoinHostPort(ip, "443"))
			if err != nil {
				ch <- hit{ip: ip, d: -1}
				return
			}
			c.Close()
			ch <- hit{ip: ip, d: time.Since(start)}
		}(ip)
	}
	best := hit{d: -1}
	for i := 0; i < len(alt); i++ {
		x := <-ch
		if x.d < 0 {
			continue
		}
		if best.d < 0 || x.d < best.d {
			best = x
		}
	}
	if best.d < 0 {
		return "", ""
	}
	return best.ip, sni
}

// hedgeAcquire / hedgeRelease 是每域对冲并发闸。
func (e *engine) hedgeAcquire(h string) bool {
	e.hedgeMu.Lock()
	defer e.hedgeMu.Unlock()
	if e.hedgeN[h] >= hedgeMaxPerHost {
		return false
	}
	e.hedgeN[h]++
	return true
}

func (e *engine) hedgeRelease(h string) {
	e.hedgeMu.Lock()
	defer e.hedgeMu.Unlock()
	if e.hedgeN[h] > 0 {
		e.hedgeN[h]--
	}
}
