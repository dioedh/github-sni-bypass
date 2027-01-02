// 接管入口：443 上来的连接按 ClientHello 里的 ServerName 分流。
//
//   - ServerName 在清单内（含下级子域）→ 本地终止 TLS，用本地 CA 现签该域证书，
//     然后按候选顺序逐条试连上游，谁先连上就把请求发给谁（边试边用）；
//   - 不在清单内 → 用 SO_ORIGINAL_DST 取回原始目的地址，按字节原样透传。
//     非受管流量必须原样走，否则模块一装整机 HTTPS 全废。
package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const soOriginalDst = 80
const solIP = 0

// bufConn 把已经预读过字节的连接重新包成 net.Conn，交给 tls.Server 继续读。
// 不这么做，ClientHello 那几十个字节就丢了，握手必然失败。
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func serve(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			logf("accept 失败 %v", err)
			return
		}
		go handleConn(c)
	}
}

func handleConn(c net.Conn) {
	defer c.Close()
	// 读 ClientHello 有时间窗：对方连上来不发数据就占着 goroutine，限制 10 秒。
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReaderSize(c, 4096)
	sni, err := peekSNI(br)
	c.SetReadDeadline(time.Time{})
	if err != nil {
		// 不是 TLS 的连接（明文 HTTP、探测包）直接丢弃，不转发。
		return
	}
	r := managed(sni)
	if r == nil {
		passThrough(c, br)
		return
	}
	serveTLS(c, br, r, sni)
}

// peekSNI 从 ClientHello 里取 ServerName。只 Peek 不消费，随后由 bufConn 交回。
func peekSNI(br *bufio.Reader) (string, error) {
	hdr, err := br.Peek(5)
	if err != nil {
		return "", err
	}
	if hdr[0] != 22 { // 0x16 handshake
		return "", errNotTLS
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen <= 0 || recLen > 16384 {
		return "", errNotTLS
	}
	full, err := br.Peek(5 + recLen)
	if err != nil {
		return "", err
	}
	b := full[5:]
	if len(b) < 4 || b[0] != 1 { // client_hello
		return "", errNotTLS
	}
	p := 4 // handshake type + 3 字节长度
	if len(b) < p+2+32 {
		return "", errNotTLS
	}
	p += 2 + 32
	if len(b) < p+1 {
		return "", errNotTLS
	}
	p += 1 + int(b[p]) // session id
	if len(b) < p+2 {
		return "", errNotTLS
	}
	p += 2 + int(binary.BigEndian.Uint16(b[p:p+2])) // cipher suites
	if len(b) < p+1 {
		return "", errNotTLS
	}
	p += 1 + int(b[p]) // compression methods
	if len(b) < p+2 {
		return "", errNotTLS
	}
	end := p + 2 + int(binary.BigEndian.Uint16(b[p:p+2]))
	p += 2
	if end > len(b) {
		end = len(b)
	}
	for p+4 <= end {
		etype := binary.BigEndian.Uint16(b[p : p+2])
		elen := int(binary.BigEndian.Uint16(b[p+2 : p+4]))
		p += 4
		if p+elen > end {
			break
		}
		if etype == 0 && elen > 5 {
			q := p + 2 // 跳过 server_name list 长度
			if q+3 <= p+elen {
				nl := int(binary.BigEndian.Uint16(b[q+1 : q+3]))
				q += 3
				if q+nl <= p+elen {
					return string(b[q : q+nl]), nil
				}
			}
		}
		p += elen
	}
	return "", errNotTLS
}

// serveTLS 受管域：本地终止 TLS，按 HTTP/1.1 逐条转发。
//
// 同一客户端连接上的多条请求复用同一条上游 TLS 连接（页面的 CSS/JS/图片
// 走一条连接），上游说 close 才重建——这是 FastGithub 连接池的最小等价形式。
func serveTLS(raw net.Conn, br *bufio.Reader, r *domainRule, sni string) {
	tlsConn := tls.Server(&bufConn{Conn: raw, r: br}, &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := hello.ServerName
			if name == "" {
				name = sni
			}
			return certFor(name)
		},
		NextProtos: []string{"http/1.1"},
	})
	tlsConn.SetDeadline(time.Now().Add(15 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		logf("反代：%s 本地 TLS 握手失败 %v", sni, err)
		return
	}
	tlsConn.SetDeadline(time.Time{})

	cr := bufio.NewReaderSize(tlsConn, 16384)
	var up *tls.Conn
	var upR *bufio.Reader
	defer func() {
		if up != nil {
			up.Close()
		}
	}()

	for {
		req, err := http.ReadRequest(cr)
		if err != nil {
			return
		}
		req.URL.Scheme = "https"
		req.URL.Host = sni
		req.Host = sni
		req.Header.Del("Proxy-Connection")

		// 配了 Response 的域直接回自定义响应，不连上游（FastGithub 的阻断语义）。
		if r.resp != nil {
			writeResp(tlsConn, r.resp)
			return
		}

		// 硬镜像域（三个下载域 + raw）固定先走镜像站：大文件一旦选错上游，用户看到的是进度条卡死。
		// 镜像腿失败就落回下面的直连，直连再没有可用上游时整条请求才会失败。
		if mirrorHard(sni) && (req.Method == "GET" || req.Method == "HEAD") {
			if err := serveMirror(tlsConn, r, sni, req); err == nil {
				if req.Close {
					return
				}
				continue
			} else {
				logf("镜像：%s%s 落直连（%v）", sni, req.URL.RequestURI(), err)
			}
		}

		if up == nil {
			up, err = dialUpstream(r, sni)
			if err != nil {
				// 失败必须落日志：不记的话客户端只看得到 502，无从判断是候选空还是全连不上。
				logf("反代：%s 无可用上游（%v）", sni, err)
				writeStatus(tlsConn, 502)
				return
			}
			upR = bufio.NewReaderSize(up, 16384)
		}
		if err := req.Write(up); err != nil {
			up.Close()
			up = nil
			writeStatus(tlsConn, 502)
			return
		}
		resp, err := http.ReadResponse(upR, req)
		if err != nil {
			// 上游这条连接废了：作废现役，本请求回 502，让浏览器重试并触发重新枚举。
			up.Close()
			up = nil
			noteFail(sni, "")
			writeStatus(tlsConn, 502)
			return
		}
		if err := writeUpstreamResp(tlsConn, resp, noBodyResp(req, resp)); err != nil {
			resp.Body.Close()
			return
		}
		resp.Body.Close()
		if resp.Close || req.Close {
			return
		}
	}
}

// hopByHopHeaders 是逐跳头：只对单条连接有意义，不能照抄给客户端。
// Content-Length / Transfer-Encoding 由 writeUpstreamResp 按本端协议重算，一并跳过。
var hopByHopHeaders = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Te":                  true,
	"Trailer":             true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
	"Content-Length":      true,
}

// writeUpstreamResp 按本端协议（HTTP/1.1）重新编码上游响应，代替 resp.Write。
//
// resp.Write 会把上游的 Proto 原样抄出来：镜像站（Cloudflare / Fastly）回的是 HTTP/2，
// 状态行就成了 `HTTP/2.0 200 OK`；而 h2 用帧自带边界，从不需要 Content-Length 或
// Transfer-Encoding。1.1 客户端收到这样一份响应，既没有长度也没有 chunk 终止块，
// 只能等连接关闭来判结束——本进程的转发连接是 keep-alive，于是响应永远「收得完、
// 结不了束」（实测 raw 的 README 收到完整 2145 字节后又等满 25 秒超时）。
// 协议版本、长度、分块这三件事必须由本地按 1.1 重新决定，不能依赖上游。
func writeUpstreamResp(w io.Writer, resp *http.Response, noBody bool) error {
	var h strings.Builder
	fmt.Fprintf(&h, "HTTP/1.1 %d %s\r\n", resp.StatusCode, http.StatusText(resp.StatusCode))
	for k, vs := range resp.Header {
		if hopByHopHeaders[k] {
			continue
		}
		for _, v := range vs {
			h.WriteString(k)
			h.WriteString(": ")
			h.WriteString(v)
			h.WriteString("\r\n")
		}
	}
	if noBody {
		h.WriteString("\r\n")
		_, err := io.WriteString(w, h.String())
		return err
	}
	if resp.ContentLength >= 0 {
		fmt.Fprintf(&h, "Content-Length: %d\r\n\r\n", resp.ContentLength)
		if _, err := io.WriteString(w, h.String()); err != nil {
			return err
		}
		n, err := io.Copy(w, resp.Body)
		if err != nil {
			return err
		}
		if n != resp.ContentLength {
			return fmt.Errorf("响应体短了 %d 字节（声明 %d）", resp.ContentLength-n, resp.ContentLength)
		}
		return nil
	}
	h.WriteString("Transfer-Encoding: chunked\r\n\r\n")
	if _, err := io.WriteString(w, h.String()); err != nil {
		return err
	}
	buf := make([]byte, 32*1024)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := fmt.Fprintf(w, "%x\r\n", n); werr != nil {
				return werr
			}
			if _, werr := w.Write(buf[:n]); werr != nil {
				return werr
			}
			if _, werr := io.WriteString(w, "\r\n"); werr != nil {
				return werr
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			// 上游读断了就不补终止块：让客户端自己判为截断，不把半截当完整。
			return rerr
		}
	}
	_, err := io.WriteString(w, "0\r\n\r\n")
	return err
}

// noBodyResp 判该响应是否没有响应体：HEAD、204、304 都不带 body。
func noBodyResp(req *http.Request, resp *http.Response) bool {
	return req.Method == http.MethodHead || resp.StatusCode == 204 || resp.StatusCode == 304
}

// dialUpstream 按候选顺序逐条试连，谁先连上就返回谁（FastGithub 的「边试边用」）。
var (
	rootPoolOnce sync.Once
	rootPool     *x509.CertPool
)

// upRootPool 载入设备系统证书库，作为校验上游证书的根。
// 上游发的是该域的真实证书，证书与域名对不上就说明这条地址不是该域的服务端：
// 污染的 57.155.223.240，以及「TLS 通但 HTTP 403」的假命中，都在这里被剔掉。
// 读不到证书库时返回 nil，调用方退回不校验，避免整条链路因缺根证书全灭。
func upRootPool() *x509.CertPool {
	rootPoolOnce.Do(func() {
		pool := x509.NewCertPool()
		n := 0
		for _, dir := range []string{"/system/etc/security/cacerts", "/apex/com.android.conscrypt/cacerts"} {
			ents, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, e := range ents {
				b, err := os.ReadFile(filepath.Join(dir, e.Name()))
				if err != nil {
					continue
				}
				if pool.AppendCertsFromPEM(b) {
					n++
				}
			}
		}
		if n > 0 {
			rootPool = pool
			logf("上游证书校验：载入 %d 张系统根证书", n)
		} else {
			logf("上游证书校验：设备证书库读不到，本次不校验")
		}
	})
	return rootPool
}

func dialUpstream(r *domainRule, host string) (*tls.Conn, error) {
	cands := candidates(r, host)
	if len(cands) == 0 {
		return nil, errNoCandidate
	}
	// 候选已经是 FastGithub 的口径：解析 → TCP 测速 → 淘汰连不上的 → 按延迟升序、全留。
	// 这里不再按来源分段（原 st.pri 分段是段表时代的东西，已随段表从选路中退场）。
	return dialAll(r, cands, host)
}

// dialAll 按候选顺序逐条建连，第一条成功的直接承载这次请求。
// 对应 FastGithub.HttpServer 的 TcpReverseProxyHandler.CreateConnectionAsync：
// await foreach + 逐条 ConnectAsync，失败 Dispose 换下一条，全败抛 AggregateException。
// **不是并行竞速**：竞速会把整批地址的建连配额同时烧掉，而本机链路对同一目标 IP
// 只有第一次建连能过（见文件头注释）,竞速等于自毁。
func dialAll(r *domainRule, list []string, host string) (*tls.Conn, error) {
	if len(list) == 0 {
		return nil, errNoCandidate
	}
	sni := upstreamSNI(r, host)
	var errs []error
	for _, addr := range list {
		conn, err := dialOne(r, sni, addr)
		if err != nil {
			// 单条失败要留痕：只有「谁失败、什么错」写清楚，才能分清是 TCP 不通还是
			// TLS 握手被掐。只在失败时打，不随每次请求刷屏。
			logf("反代：%s 候选 %s 连不上：%v", host, addr, err)
			noteFail(host, addr)
			errs = append(errs, fmt.Errorf("%s: %w", addr, err))
			continue
		}
		noteGood(host, addr)
		return conn, nil
	}
	e := errors.Join(errs...)
	logf("反代：%s 候选 %d 条全部连不上：%v", host, len(list), e)
	return nil, e
}

// dialOne 连一条地址：TCP 建连 + TLS 握手，各给一份 upConnTimeout 预算。
func dialOne(r *domainRule, sni, addr string) (*tls.Conn, error) {
	cfg := upTLSConfig(r, sni, addr)
	d := &net.Dialer{Timeout: upConnTimeout}
	raw, err := d.Dial("tcp", net.JoinHostPort(addr, "443"))
	if err != nil {
		return nil, err
	}
	raw.SetDeadline(time.Now().Add(upConnTimeout))
	conn := tls.Client(raw, cfg)
	if err := conn.Handshake(); err != nil {
		raw.Close()
		return nil, err
	}
	raw.SetDeadline(time.Time{})
	return conn, nil
}

// upTLSConfig 按 domains.conf 的 sni 档位生成上游 TLS 配置。
// 证书校验分三档，与 DomainConfig 的 TlsSni / TlsIgnoreNameMismatch 对齐：
//  1. 不发 SNI 或明确 ignore-name：不校验域名，但仍校验证书链（防假命中）；
//  2. 有系统根池：按真名全量校验；
//  3. 读不到根池：退回不校验（否则整条链路因缺根证书全灭）。
func upTLSConfig(r *domainRule, sni, addr string) *tls.Config {
	cfg := &tls.Config{ServerName: sni, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12}
	// @ipaddress 变量要换成这条地址本身（FastGithub 的 TlsSniPattern.WithIPAddress）。
	if strings.Contains(sni, "@ipaddress") {
		cfg.ServerName = strings.ReplaceAll(sni, "@ipaddress", addr)
	}
	if sni == "" || r.ignoreName {
		cfg.InsecureSkipVerify = true
		if pool := upRootPool(); pool != nil {
			cfg.VerifyConnection = func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return errStr("上游没有证书")
				}
				opts := x509.VerifyOptions{
					Roots:         pool,
					Intermediates: x509.NewCertPool(),
					KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				}
				for _, c := range cs.PeerCertificates[1:] {
					opts.Intermediates.AddCert(c)
				}
				_, err := cs.PeerCertificates[0].Verify(opts)
				return err
			}
		}
	} else if pool := upRootPool(); pool != nil {
		cfg.RootCAs = pool
	} else {
		cfg.InsecureSkipVerify = true
	}
	return cfg
}

// writeStatus 给客户端一个最简 HTTP 响应，用于上游不可用的收尾。
func writeStatus(w io.Writer, code int) {
	text := "Bad Gateway"
	if code == 502 {
		text = "Bad Gateway"
	}
	w.Write([]byte("HTTP/1.1 " + strconv.Itoa(code) + " " + text + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
}

// writeResp 按 domains.conf 的 respond 选项直接应答，请求不进上游。
// 对应 FastGithub 的 ResponseConfig：配了 Response，其余配置都不起作用。
func writeResp(w io.Writer, rc *respRule) {
	body := rc.content
	ctype := rc.ctype
	if ctype == "" {
		ctype = "text/plain;charset=utf-8"
	}
	status := rc.status
	if status == 0 {
		status = 404
	}
	fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), ctype, len(body), body)
}

// passThrough 非受管域：取原始目的地址后按字节双向透传，不解密、不改内容。
func passThrough(c net.Conn, br *bufio.Reader) {
	dst, err := originalDst(c)
	if err != nil {
		logf("透传：取原始目的失败 %v", err)
		return
	}
	up, err := net.DialTimeout("tcp", dst, 10*time.Second)
	if err != nil {
		logf("透传：连 %s 失败 %v", dst, err)
		return
	}
	defer up.Close()
	done := make(chan struct{}, 1)
	go func() {
		io.Copy(up, br) // br 里还压着已经读过的 ClientHello 字节
		if tc, ok := up.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	io.Copy(c, up)
	<-done
}

// originalDst 从内核拿这条连接被 REDIRECT 之前的目的地址。
func originalDst(c net.Conn) (string, error) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return "", errNotTCP
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return "", err
	}
	var sa syscall.RawSockaddrInet4
	var errno syscall.Errno
	if err := raw.Control(func(fd uintptr) {
		l := uint32(unsafe.Sizeof(sa))
		_, _, errno = syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd,
			uintptr(solIP), uintptr(soOriginalDst),
			uintptr(unsafe.Pointer(&sa)), uintptr(unsafe.Pointer(&l)), 0)
	}); err != nil {
		return "", err
	}
	if errno != 0 {
		return "", errno
	}
	ip := net.IPv4(sa.Addr[0], sa.Addr[1], sa.Addr[2], sa.Addr[3])
	port := int(sa.Port>>8) | int(sa.Port&0xff)<<8
	return net.JoinHostPort(ip.String(), strconv.Itoa(port)), nil
}

// ---- 错误值 ----

var errNoCandidate = errStr("没有可用候选")
var errNotTLS = errStr("不是 TLS 握手包")
var errNotTCP = errStr("不是 TCP 连接")

type errStr string

func (e errStr) Error() string { return string(e) }
