package main

// -stages 是一次性只读诊断：把某个域的每条候选地址拆成
// TCP / TLS / 首字节 / 正文 四段分别计时，用来看它到底卡在哪一段。
//
// 它不进请求路径、不改任何判据、不写盘，只在命令行里跑一次。
// 与 probeOne 的差别只有两处，都是为了"量出真实耗时"：
//   - 总超时放宽到 stagesTimeout，否则 2 秒的 probeBudget 会把慢的那段直接砍掉，
//     量出来的永远是"2 秒"这个上限值，看不到事实；
//   - 逐条打印全部候选，不在第一条成功时收手（probeOne 由 probeFirst 并发聚合）。
// 4xx 判死与 probeOne 一致；这里读满 fetchProbeMinBody 字节只为量出 body 段耗时，
// 运行期筛选只搬 sieveProbeMinBody、选中后才用 fetchProbeMinBody 完整校验（见 probeOneBody）。

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"time"
)

const stagesTimeout = 12 * time.Second

func stagesCheck(target string) {
	host, path := target, "/"
	if u, err := url.Parse(target); err == nil && u.Host != "" {
		host, path = u.Host, u.Path
		if path == "" {
			path = "/"
		}
		if u.RawQuery != "" {
			path += "?" + u.RawQuery
		}
	}
	ips := candidates(host)
	fmt.Printf("STAGES_HOST=%s PATH=%s CANDIDATES=%d\n", host, path, len(ips))
	if len(ips) == 0 {
		return
	}
	var wg sync.WaitGroup
	for _, ip := range ips {
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			stagesOne(host, path, ip)
		}(ip)
	}
	wg.Wait()
}

func stagesOne(host, path, ip string) {
	fam := "v4"
	if p := net.ParseIP(ip); p != nil && p.To4() == nil {
		fam = "v6"
	}
	var (
		tcpDur, tlsDur, firstByte time.Duration
		connStart, tlsStart       time.Time
		reqStart                  time.Time
		tcpErr, tlsErr            error
	)
	trace := &httptrace.ClientTrace{
		ConnectStart: func(_, _ string) { connStart = time.Now() },
		ConnectDone: func(_, _ string, err error) {
			tcpErr = err
			if err == nil {
				tcpDur = time.Since(connStart)
			}
		},
		TLSHandshakeStart: func() { tlsStart = time.Now() },
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			tlsErr = err
			if err == nil {
				tlsDur = time.Since(tlsStart)
			}
		},
		GotFirstResponseByte: func() { firstByte = time.Since(reqStart) },
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := net.Dialer{Timeout: stagesTimeout}
			return d.DialContext(ctx, "tcp", net.JoinHostPort(ip, "443"))
		},
		TLSClientConfig: &tls.Config{
			ServerName:         host,
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true,
			NextProtos:         upstreamALPN(),
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return fmt.Errorf("上游没给证书")
				}
				return cs.PeerCertificates[0].VerifyHostname(host)
			},
		},
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   stagesTimeout,
		ResponseHeaderTimeout: stagesTimeout,
		DisableKeepAlives:     true,
	}
	defer tr.CloseIdleConnections()
	c := &http.Client{
		Transport: tr,
		Timeout:   stagesTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequest("GET", "https://"+host+path, nil)
	if err != nil {
		fmt.Printf("STAGES %s %s %s BUILD_FAIL %v\n", host, ip, fam, err)
		return
	}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	req.Host = host
	req.Header.Set("User-Agent", ghUserAgent)
	req.Header.Set("Accept", "*/*")
	reqStart = time.Now()
	resp, err := c.Do(req)
	if err != nil {
		fmt.Printf("STAGES %s ip=%s %s tcp=%dms tls=%dms total=%dms FAIL stage=%s err=%s\n",
			host, ip, fam, tcpDur.Milliseconds(), tlsDur.Milliseconds(),
			time.Since(reqStart).Milliseconds(), stagesStage(tcpErr, tlsErr, firstByte), shortErr(err))
		return
	}
	defer resp.Body.Close()
	bodyStart := time.Now()
	n, berr := io.CopyN(io.Discard, resp.Body, int64(fetchProbeMinBody))
	bodyDur := time.Since(bodyStart)
	ok := resp.StatusCode >= 200 && resp.StatusCode < 300 && (berr == nil || berr == io.EOF)
	fmt.Printf("STAGES %s ip=%s %s tcp=%dms tls=%dms firstbyte=%dms body=%dms bytes=%d total=%dms code=%d ok=%v%s\n",
		host, ip, fam, tcpDur.Milliseconds(), tlsDur.Milliseconds(), firstByte.Milliseconds(),
		bodyDur.Milliseconds(), n, time.Since(reqStart).Milliseconds(), resp.StatusCode, ok,
		stagesBodyNote(berr))
}

func stagesStage(tcpErr, tlsErr error, firstByte time.Duration) string {
	switch {
	case tcpErr != nil:
		return "tcp"
	case tlsErr != nil:
		return "tls"
	case firstByte == 0:
		return "header"
	default:
		return "body"
	}
}

func stagesBodyNote(err error) string {
	if err == nil || err == io.EOF {
		return ""
	}
	return " body_err=" + shortErr(err)
}

func shortErr(err error) string {
	s := err.Error()
	if i := strings.IndexByte(s, '\n'); i > 0 {
		s = s[:i]
	}
	return s
}
