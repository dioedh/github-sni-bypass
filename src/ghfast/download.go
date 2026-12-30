package main

// ---------------------------------------------------------------- 下载域取 IP ----
//
// 只服务两个下载域：objects.githubusercontent.com、release-assets.githubusercontent.com。
// 其余受管域的解析路径（跟随设备上监听 53 的解析器）一行不动。
//
// 为什么这两个域要单走一条解析链（2026-12-30 实机取证）：
//   - 它们由 Fastly / AWS 的边缘托管（objects 走 github.map.fastly.net，
//     release-assets 走 AWS 前端），**GitHub 主站 web 段（20.27.177.x 这类）
//     不托管这两个 Host**，用主站段去顶这个 Host，标准应答就是 404；
//   - 设备 53 给的答案质量不由自己掌握（日志里反复出现「跟随 53 没解析出 xxx」，
//     还有被接管/污染的可能），拿不到真实边缘就只能落到上面那条错路。
//
// 所以照 FastGithub 的同构做法（它把 *.githubusercontent.com 和其它域一样，
// 只用「该域自己」的 DNS 答案，从不跨域借用 IP）：
//   公共 DNS 直查，走 **TCP 53**（UDP 53 在大陆链路上极易被注入假答案；
//   FastGithub 的 FallbackDns 注释也明确要求「必须支持 tcp」），
//   多个源并发问、答案合并去重，再由 probeFirst 做真实请求实测。
//
// 只问 A 记录：这两个域的边缘在手机链路上可用的是 v4，AAAA 多半连不通，
// 问进来只会多占实测并发。缓存 5 分钟，与 FastGithub 的域-IP 缓存同一量级。

import (
	"crypto/rand"
	"io"
	"net"
	"time"
)

// downloadDNS 是下载域专用的公共解析源，全部走 TCP 53。代码里不写死镜像站，
// 这些是公开解析服务地址，可在此一处调整。
var downloadDNS = []string{
	"223.5.5.5:53",
	"119.29.29.29:53",
	"8.8.8.8:53",
}

const (
	downloadDNSTimeout = 3 * time.Second
	downloadDNSTTL     = 5 * time.Minute
	// downloadFailTTL 是「这个域刚刚整圈实测没有可用边缘」的记忆时长。
	// 照 FastGithub 的做法（problemElapsed 缓存 1 分钟）：边缘整段不可达时，
	// 每条请求都重花一遍实测预算，用户每点一次下载就要多等一个预算窗口。
	// 只记 1 分钟，过了照常重测，不形成长期判断。
	downloadFailTTL = time.Minute
)

// dlEntry 是「域 → 该域边缘地址 + 过期时间」的内存条目。
type dlEntry struct {
	ips []string
	exp time.Time
}

// downloadResolve 取下载域的边缘候选地址（公共 DNS over TCP，A 记录）。
// 命中缓存直接返回；三个源并发问、全部收齐再合并，因为不同源可能给出
// 不同的地缘边缘，全测一遍比只信任第一个应答更稳。
func (e *engine) downloadResolve(host string) []string {
	e.dlMu.Lock()
	if en, ok := e.dlIP[host]; ok && time.Now().Before(en.exp) {
		ips := en.ips
		e.dlMu.Unlock()
		return ips
	}
	e.dlMu.Unlock()

	ch := make(chan []string, len(downloadDNS))
	for _, srv := range downloadDNS {
		go func(srv string) {
			ch <- dnsLookupTCP(srv, host, 1)
		}(srv)
	}
	var all []string
	seen := map[string]bool{}
	for i := 0; i < len(downloadDNS); i++ {
		for _, ip := range <-ch {
			if ip == "" || seen[ip] || !usableEdgeIP(ip) {
				continue
			}
			seen[ip] = true
			all = append(all, ip)
		}
	}

	e.dlMu.Lock()
	if e.dlIP == nil {
		e.dlIP = map[string]dlEntry{}
	}
	e.dlIP[host] = dlEntry{ips: all, exp: time.Now().Add(downloadDNSTTL)}
	e.dlMu.Unlock()
	e.logf("下载域解析：%s → %v（公共 DNS over TCP，%d 条）", host, all, len(all))
	return all
}

// downloadRecentlyFailed 判断该域是否刚整圈实测失败（1 分钟内）。
// 只对下载域用；命中就跳过整圈实测、直接交镜像站，避免每次点下载都干等一个预算窗口。
func (e *engine) downloadRecentlyFailed(host string) bool {
	e.dlMu.Lock()
	defer e.dlMu.Unlock()
	at, ok := e.dlFail[host]
	return ok && time.Since(at) < downloadFailTTL
}

// markDownloadFailed 记录该域整圈实测失败的时刻。
func (e *engine) markDownloadFailed(host string) {
	e.dlMu.Lock()
	if e.dlFail == nil {
		e.dlFail = map[string]time.Time{}
	}
	e.dlFail[host] = time.Now()
	e.dlMu.Unlock()
}

// clearDownloadFailed 实测通过后清掉失败记忆，下一次照常走实测。
func (e *engine) clearDownloadFailed(host string) {
	e.dlMu.Lock()
	delete(e.dlFail, host)
	e.dlMu.Unlock()
}

// usableEdgeIP 过滤掉不可能是公网边缘的答案（回环 / 未指定 / 私网 / 链路本地）。
// 这些地址进实测只会白烧并发，甚至把请求连回本机自己。
func usableEdgeIP(s string) bool {
	ip := net.ParseIP(s)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsPrivate() {
		return false
	}
	return true
}

// dnsLookupTCP 发一次 DNS 查询（TCP 53，带 2 字节长度前缀），返回该 QTYPE 的地址。
// qtype：1=A，28=AAAA。任何异常都返回空，让上层落到下一个源或下一条腿。
func dnsLookupTCP(server, host string, qtype uint16) []string {
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil
	}
	q := buildDNSQuery(host, qtype, id)
	if q == nil {
		return nil
	}
	conn, err := net.DialTimeout("tcp", server, downloadDNSTimeout)
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(downloadDNSTimeout))

	out := make([]byte, 0, len(q)+2)
	out = append(out, byte(len(q)>>8), byte(len(q)))
	out = append(out, q...)
	if _, err := conn.Write(out); err != nil {
		return nil
	}
	var l [2]byte
	if _, err := io.ReadFull(conn, l[:]); err != nil {
		return nil
	}
	n := int(l[0])<<8 | int(l[1])
	if n < 12 || n > 65535 {
		return nil
	}
	resp := make([]byte, n)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil
	}
	if resp[0] != id[0] || resp[1] != id[1] {
		return nil
	}
	return parseDNSAnswer(resp, qtype)
}

// buildDNSQuery 构造标准查询报文：报头 12 字节 + QNAME + QTYPE + QCLASS。
func buildDNSQuery(host string, qtype uint16, id [2]byte) []byte {
	q := make([]byte, 0, 64)
	q = append(q, id[0], id[1], 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	for _, label := range splitLabels(host) {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0x00, byte(qtype>>8), byte(qtype), 0x00, 0x01)
	return q
}

// splitLabels 按点切域名，非法标签（空 / 超 63 字节）直接判整条查询无效。
func splitLabels(host string) []string {
	host = trimDot(host)
	if host == "" {
		return nil
	}
	var out []string
	start := 0
	for i := 0; i <= len(host); i++ {
		if i == len(host) || host[i] == '.' {
			label := host[start:i]
			if len(label) == 0 || len(label) > 63 {
				return nil
			}
			out = append(out, label)
			start = i + 1
		}
	}
	return out
}

// parseDNSAnswer 解析应答的 answer 段，只收与 QTYPE 相符的地址记录。
// CNAME 链上的 A 记录同样在 answer 段里，跳过非目标类型的记录即可。
func parseDNSAnswer(resp []byte, qtype uint16) []string {
	n := len(resp)
	qdcount := int(resp[4])<<8 | int(resp[5])
	ancount := int(resp[6])<<8 | int(resp[7])
	off := 12
	for i := 0; i < qdcount; i++ {
		off = skipName(resp, off)
		if off < 0 {
			return nil
		}
		off += 4
	}
	var ips []string
	seen := map[string]bool{}
	add := func(ip string) {
		if ip != "" && !seen[ip] {
			seen[ip] = true
			ips = append(ips, ip)
		}
	}
	for i := 0; i < ancount && off >= 0 && off < n; i++ {
		off = skipName(resp, off)
		if off < 0 || off+10 > n {
			break
		}
		typ := int(resp[off])<<8 | int(resp[off+1])
		rdlen := int(resp[off+8])<<8 | int(resp[off+9])
		off += 10
		if off+rdlen > n {
			break
		}
		if typ == int(qtype) {
			switch {
			case typ == 1 && rdlen == 4:
				add(net.IPv4(resp[off], resp[off+1], resp[off+2], resp[off+3]).String())
			case typ == 28 && rdlen == 16:
				add(net.IP(resp[off : off+16]).String())
			}
		}
		off += rdlen
	}
	return ips
}

// skipName 跳过一个（可能带压缩指针的）域名，返回下一字段的偏移；越界返回 -1。
func skipName(b []byte, off int) int {
	for off >= 0 && off < len(b) {
		c := b[off]
		if c == 0 {
			return off + 1
		}
		if c&0xC0 == 0xC0 {
			return off + 2
		}
		off += int(c) + 1
	}
	return -1
}

func trimDot(s string) string {
	for len(s) > 0 && s[len(s)-1] == '.' {
		s = s[:len(s)-1]
	}
	return s
}
