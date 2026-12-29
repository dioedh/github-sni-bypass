package main

// 对接 上游实现 自己的云端加速配置。
//
// 口径来源（上游实现 源码，逐条对应）：
//   - 端点：src/ST.Services.CloudService/Services/CloudService/Clients/AccelerateClient.cs
//     GET api/Accelerate/All，isAnonymous = true、isSecurity = false —— 匿名明文，不需要登录、不需要签名。
//   - 主机：https://api.steampp.net（客户端 UrlConstants/CloudServiceSettings 的 ApiBaseUrl）。
//   - 模型：src/ST.Services.CloudService.Models/Models/AccelerateProjectDTO.cs
//       [0] Name  名称
//       [1] PortId 端口
//       [2] DomainNames 要接管的域名（分号分割）
//       [3] ForwardDomainName 转发域名
//       [4] ForwardDomainIP   转发 IP
//       [5] ServerName        连上游时改写的 server_name
//       [6] ProxyType         代理类型
//       [7] Hosts             Host 匹配域名（分号分割）
//       [8] Enable            是否默认启用
//       ForwardDomainIsNameOrIP = string.IsNullOrEmpty(ForwardDomainIP)  —— 有 IP 用 IP，否则用转发域名。
//   - 使用：src/ST.Client/Services/Implementation/HttpProxyServiceImpl.cs:259-266
//       addres = ForwardDomainIsNameOrIP ? ForwardDomainName : ForwardDomainIP
//       ip = GetReverseProxyIp(addres)；UpStreamEndPoint = new IPEndPoint(ip, PortId)
//     即：配置里给了上游地址就直接连它，不再去解析要代理的域名。
//
// 所以本模块开机拉这份配置，只取名字含 Github 的分组，落成 <state>/accelerate.map：
//   域名<TAB>上游地址(IP 或域名)<TAB>ServerName
// 运行时优先按它连上游；拉不到就退回 domains.conf / 跟随 53 的旧路径（不改变默认行为）。

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	steamppAccelerateURL = "https://api.steampp.net/api/Accelerate/All"
	cloudMapFile         = "accelerate.map"
	cloudSyncInterval    = 6 * time.Hour
)

type cloudUp struct {
	addr string // 上游地址：IP 或域名（上游实现的 ForwardDomainIP / ForwardDomainName）
	sni  string // 连上游时改写的 server_name（空＝不发，照 上游实现 删 server_name）
	port int    // 上游端口（上游实现的 [1] PortId，HttpProxyServiceImpl:265 new IPEndPoint(ip, item.PortId))
	// hostsIP 是该域在 hosts 里要指向的地址。空＝127.0.0.1（交给本机引擎）。
	// 非空来自 Hosts 项的「IP 域名」写法（ProxyService.cs:134-138），域名直接指向该 IP，不走代理。
	hostsIP string
}

// cloudFor 查该域名在云端配置里的上游条目（先精确、再按后缀匹配 *.x）。
func (e *engine) cloudFor(host string) (cloudUp, bool) {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	e.cloudMu.RLock()
	defer e.cloudMu.RUnlock()
	if len(e.cloud) == 0 {
		return cloudUp{}, false
	}
	if up, ok := e.cloud[h]; ok {
		return up, true
	}
	for d, up := range e.cloud {
		if strings.HasPrefix(d, ".") && strings.HasSuffix(h, d) {
			return up, true
		}
	}
	return cloudUp{}, false
}

// loadCloud 读上次落盘的云端配置（开机先有配置，不必等网络）。
func (e *engine) loadCloud(state string) {
	path := filepath.Join(state, cloudMapFile)
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	m := map[string]cloudUp{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) < 2 || f[0] == "" || f[1] == "" {
			continue
		}
		sni := ""
		if len(f) >= 3 {
			sni = strings.TrimSpace(f[2])
		}
		port := 443
		if len(f) >= 4 {
			if n, err := strconv.Atoi(strings.TrimSpace(f[3])); err == nil && n > 0 && n < 65536 {
				port = n
			}
		}
		m[strings.ToLower(f[0])] = cloudUp{addr: f[1], sni: sni, port: port}
	}
	e.cloudMu.Lock()
	e.cloud = m
	e.cloudMu.Unlock()
	if len(m) > 0 {
		e.logf("云端配置：读盘 %d 条（%s）", len(m), path)
	}
}

// cloudLoop 照 上游实现：启动时拉一次云端配置；之后每 6 小时刷新一次。
// 拉取失败照 上游实现 用盘上上一份（LoadOrSaveLocalAccelerate 的读缓存路径）。
func (e *engine) cloudLoop(state string) {
	ok := e.syncCloud(state)
	// 开机时机太早会拉不到：2026-12-29 实测开机 8 秒时 `dial tcp 121.37.189.211:443:
	// connect: network is unreachable`，十几秒后同一接口 `code=200 tcp=0.041 total=0.124`。
	// 拉不到就等于整轮开机都用盘上旧表（实测旧表把失效 IP 用在 15 个位置，新表只用 1 组），
	// 所以这里有限次重试、成功即停：不无限重试、不改加速语义。
	if !ok {
		for _, d := range []time.Duration{10 * time.Second, 30 * time.Second, 2 * time.Minute, 5 * time.Minute} {
			time.Sleep(d)
			if e.syncCloud(state) {
				e.logf("云端配置：开机重试成功（首次拉取时机过早）")
				break
			}
		}
	}
	// 不做预热：上游实现 从不预先探测候选（DnsAnalysisServiceImpl 是解析取第一条、不试不测），
	// 预热会在开机网络未就绪时把带宽占满，正好撞上用户打开首个页面的时段（2026-12-29 实测：
	// 18:44:54~18:45:19 整段预热，用户 18:45 打开页面即无样式、十余秒后才补齐）。
	t := time.NewTicker(cloudSyncInterval)
	defer t.Stop()
	for range t.C {
		e.syncCloud(state)
	}
}

func (e *engine) syncCloud(state string) bool {
	// 优先用模块自己读到的系统根库（Android 上就是 /system/etc/security/cacerts + apex）；
	// 读不到时留空，交给 Go 用平台默认根库（诊断子命令在 Windows 上跑就是这条路径）。
	var rootCAs *x509.CertPool
	if e.roots != nil && len(e.roots.Subjects()) > 0 {
		rootCAs = e.roots
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: rootCAs, MinVersion: tls.VersionTLS12},
		// Go 自带解析器会用 /etc/resolv.conf（真机上常见 ::1:53，那里没人应答，报 connection refused）。
		// 这里改成走本模块自己的解析主路径：跟随设备上监听 53 的解析器，没人应答才用内置 DoH。
		DialContext:         e.cloudDial,
		TLSHandshakeTimeout: probeTimeout,
	}
	c := &http.Client{Timeout: 20 * time.Second, Transport: tr}
	// 照 上游实现 Constants.DefaultUserAgent；不需要任何鉴权头（isAnonymous）。
	req, err := http.NewRequest(http.MethodGet, steamppAccelerateURL, nil)
	if err != nil {
		e.logf("云端配置：构造请求失败 %v", err)
		return false
	}
	req.Header.Set("User-Agent", steamppUserAgent)
	req.Header.Set("Accept", "application/json")
	rsp, err := c.Do(req)
	if err != nil {
		e.logf("云端配置：拉取失败 %v（继续用盘上旧配置/域名解析）", err)
		return false
	}
	defer rsp.Body.Close()
	if rsp.StatusCode != http.StatusOK {
		e.logf("云端配置：HTTP %d", rsp.StatusCode)
		return false
	}
	body, err := io.ReadAll(io.LimitReader(rsp.Body, 1<<20))
	if err != nil {
		e.logf("云端配置：读取失败 %v", err)
		return false
	}
	m := parseAccelerate(body)
	if len(m) == 0 {
		e.logf("云端配置：解析出 0 条（响应 %d 字节），保留旧配置", len(body))
		return false
	}
	if err := writeCloudMap(filepath.Join(state, cloudMapFile), m); err != nil {
		e.logf("云端配置：落盘失败 %v", err)
	}
	e.cloudMu.Lock()
	e.cloud = m
	e.cloudMu.Unlock()
	e.logf("云端配置：已更新 %d 条（api.steampp.net/api/Accelerate/All）", len(m))
	return true
}

const steamppUserAgent = "Mozilla/5.0 (Windows Phone 10.0; Android 4.2.1; Microsoft; Lumia 950) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/46.0.2486.0 Mobile Safari/537.36 Edge/14.14263"

// cloudDial 给云端请求用：域名一律走本模块的解析主路径（跟随 53 / 内置 DoH），
// 不走 Go 自带的 resolv.conf 解析，也不走系统 hosts（本模块已把受管域钉到回环）。
func (e *engine) cloudDial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: upConnTimeout}
	if net.ParseIP(host) != nil {
		return d.DialContext(ctx, network, addr)
	}
	ips := e.lookupHost(host)
	if len(ips) == 0 {
		return nil, fmt.Errorf("解析不到 %s（跟随 53 与内置 DoH 都没拿到地址）", host)
	}
	var lastErr error
	for _, ip := range ips {
		c, err := d.DialContext(ctx, network, net.JoinHostPort(ip, port))
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// parseAccelerate 把 api/Accelerate/All 的响应解析成 域名→上游 表。
// 只取组名含 Github 的分组：这份云端配置同时还有游戏平台、直播、模组站等分组，
// 本模块只处理 GitHub 这一条产品线，别的分组一律不碰。
func parseAccelerate(body []byte) map[string]cloudUp {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(body, &root); err != nil {
		return nil
	}
	out := map[string]cloudUp{}
	for _, rawGroups := range root {
		var groups []map[string]json.RawMessage
		if err := json.Unmarshal(rawGroups, &groups); err != nil {
			continue
		}
		for _, g := range groups {
			if !strings.Contains(strings.ToLower(jsonStr(g, "0")), "github") {
				continue
			}
			var items []map[string]json.RawMessage
			if err := json.Unmarshal(g["1"], &items); err != nil {
				continue
			}
			for _, it := range items {
				addItem(out, it)
			}
		}
	}
	return out
}

func addItem(out map[string]cloudUp, it map[string]json.RawMessage) {
	// 照 ForwardDomainIsNameOrIP：有 ForwardDomainIP 就用 IP，否则用 ForwardDomainName。
	addr := jsonStr(it, "4")
	ipIsSet := addr != ""
	if !ipIsSet {
		addr = jsonStr(it, "3")
	}
	sni := jsonStr(it, "5")
	if sni == "@domain" {
		sni = ""
	}
	// 照 上游实现 `new IPEndPoint(ip, item.PortId)`：上游端口取 [1] PortId，缺省 443。
	port := 443
	if v := jsonStr(it, "1"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n < 65536 {
			port = n
		}
	}
	// 同组里还挂着 Docker Hub、greasyfork（HTTP 反代：http://pt.mossimo.net:41080/）这类非 GitHub 目标，
	// 本模块只搬 GitHub 这条产品线，一律不收。
	if strings.Contains(addr, "://") || (strings.Contains(addr, ":") && net.ParseIP(addr) == nil) {
		return
	}
	// 照 上游实现 ProxyService.cs:132-141：hosts 只取条目的 HostsArray（[7]），不退回 DomainNames（[2]）。
	names := splitSemis(jsonStr(it, "7"))
	if len(names) == 0 {
		return
	}
	// 上游既没 IP 也没转发域名：照 上游实现 就是直连真域名，等于本模块现有解析路径，不必入表。
	if addr == "" {
		return
	}
	if ipIsSet && net.ParseIP(addr) == nil {
		// ForwardDomainIP 里放的不是合法 IP，按 上游实现的 IPv4 解析口径会失败，直接弃用这条。
		return
	}
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" || strings.Contains(n, "/") || strings.Contains(n, "://") {
			continue
		}
		// 照 上游实现 ProxyService.cs:134-138：Hosts 项里含空格时是「IP 域名」，
		// 拆成 (h[0]=IP, h[1]=域名)，域名在 hosts 里直接指向该 IP，不再指回本地代理。
		hostsIP := ""
		if strings.Contains(n, " ") {
			f := strings.Fields(n)
			if len(f) < 2 {
				continue
			}
			hostsIP, n = f[0], f[1]
			if net.ParseIP(hostsIP) == nil {
				continue
			}
		}
		n = strings.TrimPrefix(n, "*.")
		if !isGithubDomain(n) {
			continue
		}
		// 照 ToDictionaryIgnoreRepeat：重复域名只保留首次（这里是 map 赋值，天然去重）。
		out[strings.ToLower(n)] = cloudUp{addr: addr, sni: sni, port: port, hostsIP: hostsIP}
	}
}

// isGithubDomain 只认 GitHub 自家的域（含子域）。云端 Github 分组里混着 Docker Hub、
// greasyfork 等其它目标，用户要的是「只搬 GitHub 加速」，这些不能一起接管。
func isGithubDomain(d string) bool {
	d = strings.ToLower(strings.TrimSuffix(d, "."))
	for _, s := range []string{
		"github.com", "github.io", "github.dev", "githubapp.com",
		"githubusercontent.com", "githubassets.com", "github.com",
	} {
		if d == s || strings.HasSuffix(d, "."+s) {
			return true
		}
	}
	return false
}

func splitSemis(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ";")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func jsonStr(m map[string]json.RawMessage, key string) string {
	raw, ok := m[key]
	if !ok {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return ""
	}
	return strings.TrimSpace(s)
}

func writeCloudMap(path string, m map[string]cloudUp) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString("# 由 ghfast 从 https://api.steampp.net/api/Accelerate/All 拉取后生成，只含 Github 分组。\n")
	b.WriteString("# 字段：域名<TAB>上游地址(IP或域名)<TAB>ServerName<TAB>端口<TAB>hosts指向(空=127.0.0.1)；ServerName 空表示连上游不发 SNI。\n")
	b.WriteString(fmt.Sprintf("# 更新时间：%s\n", time.Now().Format("2006-01-02 15:04:05")))
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sortStrings(keys)
	for _, k := range keys {
		up := m[k]
		port := up.port
		if port <= 0 {
			port = 443
		}
		b.WriteString(fmt.Sprintf("%s\t%s\t%s\t%d\t%s\n", k, up.addr, up.sni, port, up.hostsIP))
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
