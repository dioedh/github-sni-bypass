package main

// 自检取回：验的是"用户这条请求走模块能不能把页面拿回来"。
//
// 为什么连 127.0.0.1:443 而不是直连上游：直连只证明外网通，证明不了接管链有没有
// 把域名接住、反代有没有把内容回吐。接管链的唯一入口就是本机 443，走它才是走用户的路径。
//
// 为什么不用 curl：自检由 root 跑，root 在 GHFAST 链首被 RETURN 放行（模块自身不进重定向），
// 用 curl 打 github.com 走的是直连，测出来是外网而不是模块。引擎自己连 127.0.0.1:443
// 不受那条规则影响，测的才是反代链路。

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"time"
)

const (
	fetchTTFBLimit  = 3 * time.Second // 首字节上限：超过就算这条链路不可用
	fetchPageMin    = 100 * 1024      // 首页正文下限：低于这个不是完整页面
	fetchAssetCount = 3               // 抽样资源条数
	fetchMaxBody    = 4 << 20         // 单条响应最多读 4MB，防异常大响应把自检拖住
)

// 页面里真实引用的静态资源地址（CSS/JS），只认 githubassets 官方资源域
var fetchAssetRe = regexp.MustCompile(`https://github\.githubassets\.com/assets/[A-Za-z0-9._-]+\.(?:js|css)`)

type fetchResult struct {
	code  int
	ttfb  time.Duration
	bytes int64
	body  []byte
}

// fetchViaLocal 经本机 443 反代取一个 URL。
// InsecureSkipVerify 是刻意的：这里验的是通道能不能走通，不是 PKI 信任链是否可信；
// 证书信任由 lib/probe.sh 的握手项单独负责，两件事不混。
func fetchViaLocal(raw string, timeout time.Duration) (fetchResult, error) {
	var r fetchResult
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return r, fmt.Errorf("URL 不合法: %s", raw)
	}

	var first time.Time
	start := time.Now()

	req, err := http.NewRequest("GET", raw, nil)
	if err != nil {
		return r, err
	}
	req.Header.Set("User-Agent", "ghfast-selfcheck")
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		GotFirstResponseByte: func() { first = time.Now() },
	}))

	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", "127.0.0.1:443")
		},
		TLSClientConfig: &tls.Config{
			ServerName:         u.Hostname(),
			InsecureSkipVerify: true,
			NextProtos:         []string{"http/1.1"},
		},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()

	cli := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	resp, err := cli.Do(req)
	if err != nil {
		return r, err
	}
	defer resp.Body.Close()

	r.code = resp.StatusCode
	if first.IsZero() {
		r.ttfb = time.Since(start)
	} else {
		r.ttfb = first.Sub(start)
	}
	if resp.StatusCode/100 != 2 {
		return r, fmt.Errorf("状态码 %d", resp.StatusCode)
	}

	buf := &bytes.Buffer{}
	n, err := io.Copy(buf, io.LimitReader(resp.Body, fetchMaxBody))
	if err != nil {
		return r, err
	}
	r.bytes = n
	r.body = buf.Bytes()
	// 必须完整取回：上游给了长度就必须读满。
	// 2026-12-30 实机：githubassets 经 v6 上游只给 10101 字节就结束，io.Copy 不报错，
	// 于是"资源取回成功"——但浏览器拿到的是截断 JS，页面样式照样坏。判据必须是
	// "整份拿回来"，不是"拿到了一些字节"。
	if resp.ContentLength > 0 && n != resp.ContentLength {
		return r, fmt.Errorf("正文不完整：拿到 %d / 应为 %d", n, resp.ContentLength)
	}
	return r, nil
}

func msOf(d time.Duration) int64 { return d.Milliseconds() }

// fetchOneCheck：-fetch <url>，验单条 URL 能取回、状态 2xx、首字节在限内。
func fetchOneCheck(raw string) error {
	r, err := fetchViaLocal(raw, 15*time.Second)
	if err != nil {
		fmt.Printf("FETCH FAIL %s: %v\n", raw, err)
		return err
	}
	fmt.Printf("FETCH code=%d ttfb=%dms bytes=%d %s\n", r.code, msOf(r.ttfb), r.bytes, raw)
	if r.ttfb > fetchTTFBLimit {
		err = fmt.Errorf("首字节 %dms 超过上限 %dms", msOf(r.ttfb), msOf(fetchTTFBLimit))
		fmt.Printf("FETCH FAIL %s: %v\n", raw, err)
		return err
	}
	return nil
}

// fetchPageCheck：-fetchpage <url>，先验首页本身，再抽样页面里真实引用的
// githubassets 资源逐个取回。一项就盖住"页面能不能打开"和"排版资源缺不缺"两种失败。
func fetchPageCheck(raw string) error {
	page, err := fetchViaLocal(raw, 20*time.Second)
	if err != nil {
		fmt.Printf("PAGE FAIL %s: %v\n", raw, err)
		return err
	}
	fmt.Printf("PAGE code=%d ttfb=%dms bytes=%d\n", page.code, msOf(page.ttfb), page.bytes)

	if page.bytes < fetchPageMin {
		err = fmt.Errorf("正文只有 %d 字节，低于完整页面下限 %d", page.bytes, fetchPageMin)
		fmt.Printf("PAGE FAIL %v\n", err)
		return err
	}
	if page.ttfb > fetchTTFBLimit {
		err = fmt.Errorf("首字节 %dms 超过上限 %dms", msOf(page.ttfb), msOf(fetchTTFBLimit))
		fmt.Printf("PAGE FAIL %v\n", err)
		return err
	}

	// 抽页面里真实引用的资源，按出现顺序去重
	seen := map[string]bool{}
	var assets []string
	for _, m := range fetchAssetRe.FindAllString(string(page.body), -1) {
		if seen[m] {
			continue
		}
		seen[m] = true
		assets = append(assets, m)
		if len(assets) >= fetchAssetCount {
			break
		}
	}
	if len(assets) == 0 {
		err = fmt.Errorf("页面里没找到 githubassets 静态资源，抽样无从进行")
		fmt.Printf("ASSET FAIL %v\n", err)
		return err
	}

	bad := 0
	for _, a := range assets {
		r, ferr := fetchViaLocal(a, 12*time.Second)
		if ferr != nil {
			bad++
			fmt.Printf("ASSET FAIL code=%d ttfb=%dms %v %s\n", r.code, msOf(r.ttfb), ferr, a)
			continue
		}
		if r.ttfb > fetchTTFBLimit {
			bad++
			fmt.Printf("ASSET FAIL code=%d ttfb=%dms 超限 bytes=%d %s\n", r.code, msOf(r.ttfb), r.bytes, a)
			continue
		}
		fmt.Printf("ASSET OK code=%d ttfb=%dms bytes=%d %s\n", r.code, msOf(r.ttfb), r.bytes, a)
	}

	if bad > 0 {
		return fmt.Errorf("%d/%d 条资源没取回", bad, len(assets))
	}
	fmt.Printf("RESULT OK page+%d assets\n", len(assets))
	return nil
}
