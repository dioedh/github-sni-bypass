// sysdns —— 直接向系统 DNS 服务器发原始 DNS 查询，绕开 /system/etc/hosts。
//
// 为什么要自己发报文：本模块把 36 个受管域写进了 hosts 指向 127.0.0.1，
// 任何走 getaddrinfo / hosts 的解析器（含 busybox nslookup）都只会拿回环地址，
// 拿不到真实边缘。这里只做一件事：把域名按 RFC1035 编码，UDP 53 问指定的
// 系统 DNS 服务器，解析应答里的 A / AAAA 记录。
//
// 用法：sysdns -t A|AAAA <域名> <DNS服务器...>
// 输出：一行一个地址；全部失败则退出码 1、不输出。
package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

const (
	qTimeout = 1500 * time.Millisecond
)

func buildQuery(domain string, qtype uint16) ([]byte, uint16) {
	id := uint16(time.Now().UnixNano() & 0xffff)
	buf := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(buf[0:], id)
	binary.BigEndian.PutUint16(buf[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(buf[4:], 1)      // QDCOUNT
	for _, label := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, 0
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:], qtype)
	binary.BigEndian.PutUint16(tail[2:], 1) // IN
	buf = append(buf, tail[:]...)
	return buf, id
}

// skipName 跳过（可能带压缩指针的）域名，返回其后的偏移
func skipName(msg []byte, off int) int {
	for off < len(msg) {
		l := int(msg[off])
		if l == 0 {
			return off + 1
		}
		if l&0xc0 == 0xc0 { // 压缩指针，占两个字节
			return off + 2
		}
		off += 1 + l
	}
	return off
}

func parseResp(msg []byte, id uint16, qtype uint16) (ips []string, tc bool) {
	if len(msg) < 12 {
		return nil, false
	}
	if binary.BigEndian.Uint16(msg[0:]) != id {
		return nil, false
	}
	flags := binary.BigEndian.Uint16(msg[2:])
	if flags&0x0200 != 0 { // TC
		return nil, true
	}
	if flags&0x000f != 0 { // RCODE != 0
		return nil, false
	}
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	an := int(binary.BigEndian.Uint16(msg[6:]))
	off := 12
	for i := 0; i < qd; i++ {
		off = skipName(msg, off)
		off += 4
	}
	for i := 0; i < an && off+10 <= len(msg); i++ {
		off = skipName(msg, off)
		if off+10 > len(msg) {
			break
		}
		typ := binary.BigEndian.Uint16(msg[off:])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8:]))
		off += 10
		if off+rdlen > len(msg) {
			break
		}
		if typ == qtype {
			switch typ {
			case 1:
				if rdlen == 4 {
					ips = append(ips, net.IP(msg[off:off+rdlen]).String())
				}
			case 28:
				if rdlen == 16 {
					ips = append(ips, net.IP(msg[off:off+rdlen]).String())
				}
			}
		}
		off += rdlen
	}
	return ips, false
}

func udpQuery(server string, q []byte, id uint16, qtype uint16) ([]string, bool) {
	c, err := net.DialTimeout("udp", net.JoinHostPort(server, "53"), qTimeout)
	if err != nil {
		return nil, false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(qTimeout))
	if _, err = c.Write(q); err != nil {
		return nil, false
	}
	resp := make([]byte, 1500)
	n, err := c.Read(resp)
	if err != nil || n < 12 {
		return nil, false
	}
	return parseResp(resp[:n], id, qtype)
}

func tcpQuery(server string, q []byte, id uint16, qtype uint16) []string {
	c, err := net.DialTimeout("tcp", net.JoinHostPort(server, "53"), qTimeout)
	if err != nil {
		return nil
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(qTimeout))
	framed := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(framed[0:], uint16(len(q)))
	copy(framed[2:], q)
	if _, err = c.Write(framed); err != nil {
		return nil
	}
	hdr := make([]byte, 2)
	if _, err = io.ReadFull(c, hdr); err != nil {
		return nil
	}
	ln := int(binary.BigEndian.Uint16(hdr))
	body := make([]byte, ln)
	if _, err = io.ReadFull(c, body); err != nil {
		return nil
	}
	ips, _ := parseResp(body, id, qtype)
	return ips
}

func main() {
	args := os.Args[1:]
	qtype := uint16(1)
	var rest []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-t", "--type":
			if i+1 >= len(args) {
				os.Exit(2)
			}
			switch strings.ToUpper(args[i+1]) {
			case "A":
				qtype = 1
			case "AAAA":
				qtype = 28
			default:
				os.Exit(2)
			}
			i++
		default:
			rest = append(rest, args[i])
		}
	}
	if len(rest) < 2 {
		fmt.Fprintln(os.Stderr, "usage: sysdns -t A|AAAA <domain> <dns-server...>")
		os.Exit(2)
	}
	domain := rest[0]
	servers := rest[1:]
	q, id := buildQuery(domain, qtype)
	if q == nil {
		os.Exit(2)
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range servers {
		ips, tc := udpQuery(s, q, id, qtype)
		if tc {
			ips = tcpQuery(s, q, id, qtype)
		}
		for _, ip := range ips {
			if ip == "0.0.0.0" || ip == "::" || seen[ip] {
				continue
			}
			seen[ip] = true
			out = append(out, ip)
		}
		if len(out) >= 8 {
			break
		}
	}
	if len(out) == 0 {
		os.Exit(1)
	}
	fmt.Println(strings.Join(out, "\n"))
}
