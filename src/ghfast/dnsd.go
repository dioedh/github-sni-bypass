// DNS 接管：把受管域的解析结果钉死在本机环回，其余域原样转发上游。
//
// 这一段照 FastGithub 的 DnsInterceptor 语义搬过来（不是自造）：
//   - FastGithub 用 WinDivert 拦「所有 Udp.DstPort == 53」，逐个包看域名，
//     命中 DomainPattern 的域把应答改成 127.0.0.1 / ::1（TTL 5 分钟），
//     不命中的直接在 ModifyDnsPacket 里 return，原包放行——只改自己管的域，别的域不动；
//   - 我们用 iptables 把 53 改道到本进程，命中受管域就自己造应答，不命中的转发给上游，
//     语义等价：受管域被钉住，其他域串行走原路。
//
// 为什么必须这么做：不接管解析时，客户端连的目标 IP 由系统 DNS 决定，
// 一旦它给出段表外的地址（2027-01-01 实测 github.com → 20.6.7.17，不在 17 条段内），
// 443 重定向匹配不上，连接直接漏出去，而该地址 443 本身不通 → 表现为整页 15 秒死等。
// 把域名答成 127.0.0.1 之后，客户端必然连到本机 443 的引擎，没有漏出的可能。
package main

import (
	"encoding/binary"
	"io"
	"net"
	"time"
)

// dnsSem 限制同时处理的查询数。自己接管 53 之后全机解析都从这里过，
// 不设闸门，一个域被反复轮询就能把 goroutine 堆到上千、把设备拖死。
// 取 64：手机正常并发远低于这个数；超出的排队而不是丢包（丢包会让客户端白等一轮重试）。
var dnsSem = make(chan struct{}, 64)

const (
	// dnsForgedTTL 与 FastGithub 的 DnsInterceptor 一致：TimeSpan.FromMinutes(5)。
	// 不能太长：引擎换上游后，客户端还拿着旧的 127.0.0.1 也没关系（本机永远在），
	// 但不能太短，否则每条请求都要重查一次 DNS。
	dnsForgedTTL = 300
	dnsUDPLimit  = 2 * time.Second
	dnsTCPLimit  = 5 * time.Second
)

// startDNS 同步完成 bind 再返回：调用方只有在拿到 nil 时才允许挂 53 重定向，
// 否则 53 被改道到没有监听的端口，整机 DNS 全断。
func startDNS(addr string) error {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return err
	}
	uc, err := net.ListenUDP("udp", ua)
	if err != nil {
		return err
	}
	ln, err := listenTCP(addr)
	if err != nil {
		uc.Close()
		return err
	}
	logf("DNS 接管：监听 %s（受管域答 127.0.0.1 / ::1，其余转发上游）", addr)

	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := uc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			// 必须拷一份：buf 下一轮就被覆盖，应答是异步算的。
			q := append([]byte(nil), buf[:n]...)
			go func() {
				dnsSem <- struct{}{}
				defer func() { <-dnsSem }()
				if r := dnsHandle(q, false); len(r) > 0 {
					uc.WriteToUDP(r, from)
				}
			}()
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go dnsServeTCP(c)
		}
	}()
	return nil
}

// dnsServeTCP 处理 TCP 查询：DNS over TCP 的报文前有 2 字节长度前缀。
// 客户端在应答被截断时会自动改走 TCP，不起这条会出现「小域能用、大应答拿不到」。
func dnsServeTCP(c net.Conn) {
	defer c.Close()
	dnsSem <- struct{}{}
	defer func() { <-dnsSem }()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	for {
		var lb [2]byte
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(lb[:]))
		if n <= 0 {
			return
		}
		q := make([]byte, n)
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		r := dnsHandle(q, true)
		if len(r) == 0 {
			return
		}
		out := make([]byte, 2+len(r))
		binary.BigEndian.PutUint16(out[:2], uint16(len(r)))
		copy(out[2:], r)
		if _, err := c.Write(out); err != nil {
			return
		}
	}
}

// dnsHandle 决定一条查询是自己答还是转发。
// 判据与 FastGithub 的 ModifyDnsPacket 一一对应：只处理 A/AAAA，只处理 IsMatch 的域，
// 其余一律原样交给上游（它在代码里就是 return，不动包）。
func dnsHandle(q []byte, tcp bool) []byte {
	name, qtype, ok := parseQuestion(q)
	if !ok {
		return dnsForward(q, tcp)
	}
	if (qtype == dnsTypeA || qtype == dnsTypeAAAA) && managed(name) != nil {
		ip := net.IPv4(127, 0, 0, 1)
		if qtype == dnsTypeAAAA {
			ip = net.IPv6loopback
		}
		logf("DNS 接管：%s -> %s", name, ip.String())
		return forgeAnswer(q, qtype, ip)
	}
	return dnsForward(q, tcp)
}

const (
	dnsTypeA    = 1
	dnsTypeAAAA = 28
)

// parseQuestion 取第一个问题的域名与类型。
func parseQuestion(msg []byte) (string, uint16, bool) {
	if len(msg) < 12 {
		return "", 0, false
	}
	if binary.BigEndian.Uint16(msg[4:6]) == 0 {
		return "", 0, false
	}
	name, p := readName(msg, 12)
	if name == "" || p+4 > len(msg) {
		return "", 0, false
	}
	return name, binary.BigEndian.Uint16(msg[p : p+2]), true
}

// forgeAnswer 造一条单答案应答：保留原查询的 ID、RD 位与问题段，答案指向给定地址。
func forgeAnswer(q []byte, qtype uint16, ip net.IP) []byte {
	_, p := readName(q, 12)
	p += 4 // 跳过 QTYPE + QCLASS
	if p > len(q) {
		return nil
	}
	out := make([]byte, p, p+32)
	copy(out, q[:p])

	flags := binary.BigEndian.Uint16(q[2:4])
	flags |= 0x8000 // QR：这是应答
	flags |= 0x0080 // RA：可递归
	flags &^= 0x000F
	binary.BigEndian.PutUint16(out[2:4], flags)
	binary.BigEndian.PutUint16(out[4:6], 1) // QDCOUNT
	binary.BigEndian.PutUint16(out[6:8], 1) // ANCOUNT
	binary.BigEndian.PutUint16(out[8:10], 0)
	binary.BigEndian.PutUint16(out[10:12], 0)

	out = append(out, 0xc0, 0x0c) // 名字用压缩指针指回问题段
	out = append(out, byte(qtype>>8), byte(qtype))
	out = append(out, 0x00, 0x01) // CLASS IN
	ttl := uint32(dnsForgedTTL)
	out = append(out, byte(ttl>>24), byte(ttl>>16), byte(ttl>>8), byte(ttl))
	if qtype == dnsTypeAAAA {
		v6 := ip.To16()
		if v6 == nil {
			return nil
		}
		out = append(out, 0x00, 0x10)
		out = append(out, v6...)
	} else {
		v4 := ip.To4()
		if v4 == nil {
			return nil
		}
		out = append(out, 0x00, 0x04)
		out = append(out, v4...)
	}
	return out
}

// dnsForward 把不受管的查询交给上游，拿回原始应答。
//
// 上游顺序照 FastGithub 的 DnsClient.GetDnsServersAsync：先 dnscrypt（加密上游），
// 再系统 DNS。这样非 GitHub 域的解析结果与模块接管之前一致，甚至更可靠（不经明文 53 投毒）。
func dnsForward(q []byte, tcp bool) []byte {
	for _, up := range dnsUpstreams() {
		if r := queryUpstream(up, q, tcp); len(r) > 0 {
			return r
		}
	}
	logf("DNS 转发：上游全部无应答")
	return nil
}

// dnsUpstreams 按接管形态给上游。两种形态的防环判据不一样，不能共用一套顺序。
//
//	dnsOwns53（没有 AdGuardHome，模块自己改道 53）：转发的包从本进程发出，
//	  GHFAST 链首的 --uid-owner 0 RETURN 把它放过去，落到系统原来的解析路径，不回环。
//	  所以先走系统 DNS（UDP，就是接管前那条路，速度不变），dnscrypt 只当兜底。
//	否则（做 AdGuardHome 的上游）：它的链只放行 uid0+gid9000，本进程是 uid0+gid0，
//	  发往 53 的包会被它改道回本进程 → 自己问自己，环死。这时只能走 dnscrypt（DoH、不经 53）。
func dnsUpstreams() []string {
	if dnsOwns53 {
		// 自己接管 53：非受管域走系统原来那条解析路径，单一来源，不叠加第二个顶上。
		return systemDNS()
	}
	// 做 AdGuardHome 的上游：系统 DNS 会经 AdGuard 转回本进程（环），只能走 dnscrypt。
	if dnscryptListening() {
		return []string{dnscryptAddr}
	}
	return nil
}

// systemDNS 用 resolve.go 里那份（dumpsys connectivity 的 DnsAddresses，60 秒缓存），
// 这里不再另写一套：同一个设备状态读两次、两份缓存，只会互相打架。

// queryUpstream 先 UDP，UDP 拿不到完整应答再走 TCP（DNS 标准回退）。
func queryUpstream(server string, q []byte, tcp bool) []byte {
	if tcp {
		return queryUpstreamTCP(server, q)
	}
	if r := queryUpstreamUDP(server, q); len(r) > 0 {
		return r
	}
	return queryUpstreamTCP(server, q)
}

func queryUpstreamUDP(server string, q []byte) []byte {
	c, err := net.DialTimeout("udp", server, dnsUDPLimit)
	if err != nil {
		return nil
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(dnsUDPLimit))
	if _, err := c.Write(q); err != nil {
		return nil
	}
	buf := make([]byte, 65535)
	n, err := c.Read(buf)
	if err != nil || n < 12 {
		return nil
	}
	// ID 必须对得上：并发查询共用端口时，串了包就等于答错域。
	if buf[0] != q[0] || buf[1] != q[1] {
		return nil
	}
	return append([]byte(nil), buf[:n]...)
}

func queryUpstreamTCP(server string, q []byte) []byte {
	c, err := net.DialTimeout("tcp", server, dnsTCPLimit)
	if err != nil {
		return nil
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(dnsTCPLimit))
	msg := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(msg[:2], uint16(len(q)))
	copy(msg[2:], q)
	if _, err := c.Write(msg); err != nil {
		return nil
	}
	var lb [2]byte
	if _, err := io.ReadFull(c, lb[:]); err != nil {
		return nil
	}
	n := int(binary.BigEndian.Uint16(lb[:]))
	if n < 12 {
		return nil
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(c, buf); err != nil {
		return nil
	}
	if buf[0] != q[0] || buf[1] != q[1] {
		return nil
	}
	return buf
}
