// meta.go —— GitHub 官方权威网段（候选的唯一权威真源）。
//
// 真源优先级（v5.7.0 起）：
//   ① 官方 https://api.github.com/meta         —— 权威、实时、带精确 /32 与 /128
//   ② gitee 镜像 jiulang/fast-github meta.json  —— 官方拉不到时的备用副本
//   ③ 上次落盘的副本                             —— 两者都失败时的最后退路
//
// 周期：12 小时（metaRefresh）。拉取失败不降级成“无网段”，沿用上一份，
// 并在日志里写明来源与失败原因，不静默。
//
// 代码里不允许出现任何 IP 字面量：候选地址只有三个来源——官方 /32 与 /128 精确地址、
// 该域运行期 DNS 解析结果（shell 侧 hint 采集）。
// 大段（如 140.82.112.0/20、185.199.108.0/22）只按“学习到的末位”组合展开，
// 末位集合为空就跳过该段并记日志——末位来自运行期实测，不写死。
package main

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	metaOfficialURL = "https://api.github.com/meta"
	metaMirrorURL   = "https://gitee.com/jiulang/fast-github/raw/master/FastGithub/meta.json"
	// shell 侧 lib/meta.sh 用 curl（系统 CA，已验证 200）拉官方 /meta 原体落盘；
	// ghrp 自己走 Go 的 TLS 根池时对 GitHub/gitee 证书都报 unknown authority（实测），
	// 所以权威段优先读 shell 的官方原体，只有它过期才自行回源，回源也失败才用旧副本。
	metaSharedPath  = "/data/local/tmp/ghsni-meta.json"
	metaSharedSrc   = "/data/local/tmp/ghsni-meta.src"
	metaCachePath   = "/data/local/tmp/ghsni-meta.json"
	metaCacheSrc    = "/data/local/tmp/ghsni-meta.src"
	metaRefresh     = 12 * time.Hour
	metaFetchTo     = 10 * time.Second
	// metaCandCap 单域由 meta 段生成的候选上限：候选面宽度直接决定探针预算，
	// 大段 × 学习末位不加限会一次吐几百条，把扫描器拖成全量测速。
	metaCandCap = 16
)

// ghMeta 对应 FastGithub Meta.cs 的字段集合（json 名与官方 meta.json 一致）。
type ghMeta struct {
	Web        []string `json:"web"`
	Api        []string `json:"api"`
	Git        []string `json:"git"`
	Pages      []string `json:"pages"`
	Packages   []string `json:"packages"`
	Hooks      []string `json:"hooks"`
	Importer   []string `json:"importer"`
	Actions    []string `json:"actions"`
	Dependabot []string `json:"dependabot"`
}

// group 按角色名取该组原始 CIDR 清单。
func (m *ghMeta) group(name string) []string {
	switch name {
	case "web":
		return m.Web
	case "api":
		return m.Api
	case "git":
		return m.Git
	case "pages":
		return m.Pages
	case "packages":
		return m.Packages
	case "hooks":
		return m.Hooks
	case "importer":
		return m.Importer
	case "actions":
		return m.Actions
	case "dependabot":
		return m.Dependabot
	}
	return nil
}

// v4net 是 CIDR 的整数形式。
type v4net struct{ base, mask uint32 }

func (n v4net) bits() int {
	b := 0
	for m := n.mask; m&0x80000000 != 0; m <<= 1 {
		b++
	}
	return b
}

// size 是该段包含的地址数（/32 → 1）。
func (n v4net) size() uint32 {
	if n.mask == 0xffffffff {
		return 1
	}
	return uint32(1) << (32 - n.bits())
}

func parseCIDR4(s string) (v4net, bool) {
	dash := strings.IndexByte(s, '/')
	if dash <= 0 {
		return v4net{}, false
	}
	ip := net.ParseIP(strings.TrimSpace(s[:dash]))
	if ip == nil || ip.To4() == nil {
		return v4net{}, false
	}
	bits, err := strconv.Atoi(strings.TrimSpace(s[dash+1:]))
	if err != nil || bits < 0 || bits > 32 {
		return v4net{}, false
	}
	b := ip.To4()
	base := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	var mask uint32
	if bits == 0 {
		mask = 0
	} else {
		mask = ^uint32(0) << (32 - bits)
	}
	return v4net{base: base & mask, mask: mask}, true
}

func (n v4net) has(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil || ip.To4() == nil {
		return false
	}
	b := ip.To4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	return v&n.mask == n.base
}

// v6net 是 IPv6 官方段的归属判据。存在的唯一理由：归属门过去只有 v4 段表，
// v4net.has 对 IPv6 恒返回 false，于是官方 pages 的 v6 边缘
// （2606:50c0:8000::153 / 8001 / 8002 / 8003）被整族判成“非官方网段”丢弃，
// github.io 池内只剩一条 v4 位，该位一死整域 502。族别分开判，是这条门的本体。
type v6net struct {
	base   [16]byte
	prefix int
}

func parseCIDR6(s string) (v6net, bool) {
	dash := strings.IndexByte(s, '/')
	if dash <= 0 {
		return v6net{}, false
	}
	ip := net.ParseIP(strings.TrimSpace(s[:dash]))
	if ip == nil || ip.To4() != nil {
		return v6net{}, false
	}
	bits, err := strconv.Atoi(strings.TrimSpace(s[dash+1:]))
	if err != nil || bits < 0 || bits > 128 {
		return v6net{}, false
	}
	var n v6net
	n.prefix = bits
	copy(n.base[:], ip.To16())
	for i := 0; i < 16; i++ {
		rem := bits - i*8
		switch {
		case rem >= 8:
		case rem <= 0:
			n.base[i] = 0
		default:
			n.base[i] &= byte(0xff << (8 - rem))
		}
	}
	return n, true
}

// has 只判 IPv6：传进来的 v4 地址一律 false，避免 v4 混进 v6 归属。
func (n v6net) has(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil || ip.To4() != nil {
		return false
	}
	b := ip.To16()
	for i := 0; i < 16; i++ {
		rem := n.prefix - i*8
		switch {
		case rem >= 8:
			if b[i] != n.base[i] {
				return false
			}
		case rem <= 0:
			return true
		default:
			m := byte(0xff << (8 - rem))
			if b[i]&m != n.base[i]&m {
				return false
			}
		}
	}
	return true
}

// metaLoad 是解析结果：角色网段 + 精确地址 + 全量网段（v4 / v6 两族各一张）。
type metaLoad struct {
	groups   map[string][]v4net
	exact4   []string // 所有 /32 精确地址（官方声明“服务就在这条地址上”）
	exact6   []string // 所有 /128 精确地址
	rawNets  []v4net
	rawNets6 []v6net
}

func parseMeta(m *ghMeta) metaLoad {
	res := metaLoad{groups: map[string][]v4net{}}
	for _, name := range []string{"web", "api", "git", "pages", "packages", "hooks", "importer", "actions", "dependabot"} {
		for _, s := range m.group(name) {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			if strings.Contains(s, ":") {
				// v6：既收 /128 精确地址（沿用原语义，只进 exact6），也收大段进 v6 归属表。
				// 过去这里对大段直接 continue，导致归属门根本没有 v6 依据。
				if strings.HasSuffix(s, "/128") {
					res.exact6 = append(res.exact6, strings.TrimSuffix(s, "/128"))
				}
				if n6, ok := parseCIDR6(s); ok {
					res.rawNets6 = append(res.rawNets6, n6)
				}
				continue
			}
			if !strings.Contains(s, "/") {
				// 裸 v4 地址等同 /32。
				if ip := net.ParseIP(s); ip != nil && ip.To4() != nil {
					s += "/32"
				} else {
					continue
				}
			}
			if n, ok := parseCIDR4(s); ok {
				res.groups[name] = append(res.groups[name], n)
				res.rawNets = append(res.rawNets, n)
				if n.bits() == 32 {
					res.exact4 = append(res.exact4, ipStr(n.base))
				}
			}
		}
	}
	return res
}

func ipStr(v uint32) string {
	return strconv.Itoa(int(v>>24)) + "." + strconv.Itoa(int(v<<8>>24)) + "." +
		strconv.Itoa(int(v<<16>>24)) + "." + strconv.Itoa(int(v<<24>>24))
}

// ensureMeta 拉权威网段：官方优先、镜像兜底、落盘副本最后；12h 一次。
func (p *proxy) ensureMeta(ctx context.Context) {
	p.metaMu.RLock()
	fresh := len(p.metaNets) > 0 && time.Since(p.metaAt) < metaRefresh
	p.metaMu.RUnlock()
	if fresh {
		return
	}

	var body []byte
	src := ""
	// ① shell 官方原体（新鲜则直接用）：这是唯一「官方优先」且在本机实测可用的通道，
	//    Go 自己的 TLS 根池对 api.github.com / gitee 都报 unknown authority。
	if fi, serr := os.Stat(metaSharedPath); serr == nil && time.Since(fi.ModTime()) < metaRefresh {
		if b, rerr := os.ReadFile(metaSharedPath); rerr == nil && len(b) > 0 {
			body = b
			src = "官方 shell 缓存"
			if sb, xerr := os.ReadFile(metaSharedSrc); xerr == nil {
				src = "官方 shell 缓存(" + strings.TrimSpace(string(sb)) + ")"
			}
			log.Printf("[meta] 用 shell 官方原体：%d bytes（年龄 %s）", len(b), time.Since(fi.ModTime()).Round(time.Minute))
		}
	}
	// ② 自己回源（官方 → 镜像）
	var errLast error
	if body == nil {
		if b, s, err := p.fetchMeta(ctx); err == nil {
			body = b
			src = s
			log.Printf("[meta] %s 拉取成功：%d bytes", s, len(b))
			_ = os.WriteFile(metaCachePath, b, 0o600)
			_ = os.WriteFile(metaCacheSrc, []byte(s), 0o600)
		} else {
			errLast = err
		}
	}
	// ③ 自己的旧副本 ④ shell 的旧原体（不看年龄，宁可旧也不要没有）
	if body == nil {
		if b, rerr := os.ReadFile(metaCachePath); rerr == nil && len(b) > 0 {
			body = b
			src = "落盘副本"
			if sb, serr := os.ReadFile(metaCacheSrc); serr == nil {
				src = "落盘副本(" + strings.TrimSpace(string(sb)) + ")"
			}
			log.Printf("[meta] 回源失败（%v），用自己的落盘副本：%d bytes", errLast, len(b))
		} else if b2, rerr2 := os.ReadFile(metaSharedPath); rerr2 == nil && len(b2) > 0 {
			body = b2
			src = "官方 shell 旧缓存"
			log.Printf("[meta] 回源失败且无自己副本（%v），用 shell 旧原体：%d bytes", errLast, len(b2))
		} else {
			log.Printf("[meta] 全部源失败且无落盘副本（%v）：本轮无权威段，候选只靠实时解析", errLast)
			return
		}
	}

	var m ghMeta
	if jerr := json.Unmarshal(body, &m); jerr != nil {
		log.Printf("[meta] 解析失败：%v，本轮无权威段", jerr)
		return
	}
	load := parseMeta(&m)
	if len(load.rawNets) == 0 && len(load.exact6) == 0 && len(load.rawNets6) == 0 {
		log.Printf("[meta] 网段解析为空，本轮无权威段")
		return
	}
	p.metaMu.Lock()
	p.metaNets = load.rawNets
	p.metaNets6 = load.rawNets6
	p.metaGroups = load.groups
	p.metaExact4 = load.exact4
	p.metaExact6 = load.exact6
	p.metaSrc = src
	p.metaAt = time.Now()
	p.metaMu.Unlock()
	log.Printf("[meta] 权威段就绪（来源=%s）：%d 段 / v4 精确 %d 条 / v6 精确 %d 条 / v6 段 %d 条（web %d api %d git %d pages %d）",
		src, len(load.rawNets), len(load.exact4), len(load.exact6), len(load.rawNets6),
		len(load.groups["web"]), len(load.groups["api"]), len(load.groups["git"]), len(load.groups["pages"]))
}

// fetchMeta 按优先级拉取：官方 → 镜像。返回 (body, 来源名, err)。
func (p *proxy) fetchMeta(ctx context.Context) ([]byte, string, error) {
	type src struct{ name, url string }
	list := []src{{"官方 api.github.com/meta", metaOfficialURL}, {"gitee 镜像", metaMirrorURL}}
	var lastErr error
	for _, s := range list {
		b, err := p.getMetaURL(ctx, s.url)
		if err == nil && len(b) > 0 {
			return b, s.name, nil
		}
		if err != nil {
			lastErr = err
			log.Printf("[meta] %s 失败：%v", s.name, err)
		}
	}
	if lastErr == nil {
		lastErr = errIsNot200(0)
	}
	return nil, "", lastErr
}

func (p *proxy) getMetaURL(ctx context.Context, url string) ([]byte, error) {
	fctx, cancel := context.WithTimeout(ctx, metaFetchTo)
	defer cancel()
	req, _ := http.NewRequestWithContext(fctx, http.MethodGet, url, nil)
	req.Header.Set("User-Agent", "ghrp-meta")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errIsNot200(resp.StatusCode)
	}
	buf := make([]byte, 0, 64<<10)
	tmp := make([]byte, 16<<10)
	for {
		n, rerr := resp.Body.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if rerr != nil {
			break
		}
		if len(buf) > 4<<20 {
			break
		}
	}
	return buf, nil
}

type errIsNot200 int

func (e errIsNot200) Error() string { return "meta 返回 HTTP " + strconv.Itoa(int(e)) }

// inGitHub 判定一条 IP 是否落在 GitHub 官方网段内。未加载网段时返回 true（fail-open）。
// 族别分离（v5.7.2）：v4 查 v4 段表、v6 查 v6 段表。旧实现两张表只有 v4，
// v6 地址一律判 false，官方 pages 的 2606:50c0:800X::153 整族被丢，github.io 只剩一条 v4 位。
func (p *proxy) inGitHub(ip string) bool {
	s := strings.TrimSpace(ip)
	parsed := net.ParseIP(s)
	p.metaMu.RLock()
	nets := p.metaNets
	nets6 := p.metaNets6
	p.metaMu.RUnlock()
	if parsed != nil && parsed.To4() == nil {
		// v6：没有 v6 权威段时与 v4 同口径 fail-open（无从判断不等于判死）。
		if len(nets6) == 0 {
			return true
		}
		for _, n := range nets6 {
			if n.has(s) {
				return true
			}
		}
		return false
	}
	if len(nets) == 0 {
		return true
	}
	for _, n := range nets {
		if n.has(s) {
			return true
		}
	}
	return false
}

// ipInNets 判一条 IPv4 是否落在给定段内（精确 /32 只许发本域角色段里的）。
func ipInNets(ip string, nets []v4net) bool {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return false
	}
	v4 := parsed.To4()
	if v4 == nil {
		return false
	}
	u := uint32(v4[0])<<24 | uint32(v4[1])<<16 | uint32(v4[2])<<8 | uint32(v4[3])
	for _, n := range nets {
		b := n.bits()
		if b < 1 || b > 32 {
			continue
		}
		mask := uint32(0xffffffff) << (32 - b)
		if b == 32 {
			mask = 0xffffffff
		}
		if u&mask == n.base&mask {
			return true
		}
	}
	return false
}

// filterGitHub 把候选里不在官方网段的丢掉（保留顺序）。
// 不变量：**过滤不得制造空池**。整池都不在官方网段里时保留原池并写日志。
func (p *proxy) filterGitHub(ips []string) []string {
	if len(ips) == 0 {
		return ips
	}
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		if p.inGitHub(ip) {
			out = append(out, ip)
		} else {
			log.Printf("[meta] 丢弃非官方网段候选：%s", ip)
		}
	}
	if len(out) == 0 {
		log.Printf("[meta] 归属过滤后为空（%d 条候选全不在官方网段），保留原池待实测", len(ips))
		return ips
	}
	return out
}

// ---------- 候选生成：角色 → 官方段 → 精确地址 / 学习末位 ----------

// metaRoles 是“域名 → 官方 json 角色”的静态映射。它只描述“这个域由哪一组官方段承载”，
// 不含任何地址；地址一律从官方 meta 与实时解析里来。
func metaRoles(host string) []string {
	switch {
	case host == "github.dev":
		// github.dev 是独立 vhost（Azure Static Web Apps），官方 web/git 段里没有它的边缘：
		// 用 web/git 候选只会拿到 github.com 的证书（x509 valid for github.com），必须交给 DoH 实时解析。
		return nil
	case host == "github.com", host == "githubapp.com",
		host == "central.github.com", host == "collector.github.com",
		host == "education.github.com", host == "resources.github.com",
		host == "archiveprogram.github.com":
		return []string{"web", "git"}
	case host == "api.github.com":
		return []string{"api"}
	case host == "gist.github.com", host == "codeload.github.com", host == "uploads.github.com":
		return []string{"git", "web"}
	case host == "github.io", host == "githubstatus.com":
		return []string{"pages"}
	case strings.HasSuffix(host, ".githubusercontent.com"), strings.HasSuffix(host, ".githubassets.com"):
		return []string{"pages", "git"}
	}
	return []string{"web", "git"}
}

// candidatesMeta 按官方权威段生成候选：
//   - /32、/128 精确地址 → 直接进候选（官方声明“服务就在这条地址上”）
//   - 大段 → 只与“学习到的末位”组合；没有末位就跳过并记日志
func (p *proxy) candidatesMeta(host string) []string {
	p.metaMu.RLock()
	groups := p.metaGroups
	exact4 := p.metaExact4
	exact6 := p.metaExact6
	p.metaMu.RUnlock()
	if len(groups) == 0 && len(exact4) == 0 && len(exact6) == 0 {
		return nil
	}
	// githubassets：官方 pages 的 /32（::153）
	// 只服务 github.io 与 usercontent 页面，githubassets 不认它（实测 502）。它的活位必带
	// Fastly 末位 215，只能由 DoH 实时解析给出，这里直接让位。
	if strings.HasSuffix(host, ".githubassets.com") {
		logProbeOnce("meta资源域", host, "", "githubassets 不认 pages /32（实测 502），候选交给 DoH 实时解析")
		return nil
	}

	var nets []v4net
	for _, role := range metaRoles(host) {
		nets = append(nets, groups[role]...)
	}
	var out []string
	seen := map[string]bool{}
	add := func(ip string) bool {
		ip = strings.TrimSpace(ip)
		if ip == "" || seen[ip] {
			return false
		}
		seen[ip] = true
		out = append(out, ip)
		return len(out) >= metaCandCap
	}

	// ① 精确地址优先：官方 /32 不需要猜末位。
	for _, n := range nets {
		if n.bits() == 32 && add(ipStr(n.base)) {
			return out
		}
	}
	for _, ip := range exact4 {
		if !ipInNets(ip, nets) {
			continue
		}
		if add(ip) {
			return out
		}
	}
	roles := metaRoles(host)
	wantV6 := (len(roles) > 0 && roles[0] == "pages") || strings.HasSuffix(host, ".githubusercontent.com") ||
		strings.HasSuffix(host, ".githubassets.com")
	if wantV6 {
		for _, ip := range exact6 {
			if add(ip) {
				return out
			}
		}
	}

	// ② 官方大段（/20、/22 这种）官方没有给具体地址，本模块不再自己造末位：
	//    这些域的地址一律来自 shell 侧实时 DoH 解析（每轮重新解析、与官方网段求交后入池）。
	if len(out) == 0 {
		logProbeOnce("meta大段", host, "", "官方只给段不给地址，候选由实时解析补位")
	}
	return out
}
