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
// 代码里不允许出现任何 IP 字面量：候选地址只有两个来源——官方 /32 与 /128 精确地址、
// 该域运行期 DNS 解析结果（shell 侧 hint 采集）。
// 大段（如 140.82.112.0/20、185.199.108.0/22）官方没给具体地址，本模块不自己造末位、
// 也不积累任何末位经验表：这类族的候选一律来自运行期实时解析。
package main

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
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
	metaSharedPath  = "/data/local/tmp/ghsni/meta.json"
	metaSharedSrc   = "/data/local/tmp/ghsni/meta.src"
	metaCachePath   = "/data/local/tmp/ghsni/meta.json"
	metaCacheSrc    = "/data/local/tmp/ghsni/meta.src"
	metaRefresh     = 12 * time.Hour
	metaFetchTo     = 10 * time.Second
	// metaCandCap 单域由 meta 段生成的候选上限（v4+v6 合计）。
	// v4 与 v6 共用这一个上限，不各占一半——族别不分配名额，谁过判据快、稳谁排前面。
	// 取值必须覆盖官方 /32 全量（实测 205 条），否则族内靠前的地址把池子占满、
	// 后面的地址永远不被实测，选路退化成「按官方 JSON 顺序取前几条」。
	// 真正的收口在 shell 侧：全部候选都上探针，按当轮实测耗时取前 HINT_CAND_MAX 条入池。
	metaCandCap = 256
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
	// copilot 是 `*.githubusercontent.com` 这一通配符的官方归属之一。
	Copilot []string `json:"copilot"`
	// Domains 是官方原文的 domains 段：服务名 → 该服务承载的域名/通配符清单。
	// 官方用「域名 → 服务 → 地址」两跳表达归属；只看服务组名会漏掉第二跳。
	// 这一段有两种写法：多数服务是字符串数组，actions_inbound / artifact_attestations
	// 是 {full_domains, wildcard_domains} 对象。保留原始 JSON，由 parseMeta 分别拆。
	Domains map[string]json.RawMessage `json:"domains"`
}

// domainGroup 是 domains 段里嵌套对象形态的写法。
type domainGroup struct {
	Full     []string `json:"full_domains"`
	Wildcard []string `json:"wildcard_domains"`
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
	case "copilot":
		return m.Copilot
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

// metaLoad 是解析结果：角色网段 + 精确地址 + 全量网段（v4 / v6 分族保存）。
type metaLoad struct {
	groups   map[string][]v4net
	exact4   []string // 所有 /32 精确地址（官方声明“服务就在这条地址上”）
	exact6   []string // 所有 /128 精确地址
	rawNets  []v4net
	rawNets6 []*net.IPNet // v6 全量网段：既含 /128 也含大段，供归属判据使用
	// domains 原样保留官方 domains 段，供运行时反查「谁声明承载这个域」。
	domains map[string][]string
}

func parseMeta(m *ghMeta) metaLoad {
	res := metaLoad{groups: map[string][]v4net{}, domains: parseDomains(m.Domains)}
	for _, name := range []string{"web", "api", "git", "pages", "packages", "hooks", "importer", "actions", "dependabot", "copilot"} {
		for _, s := range m.group(name) {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			if strings.Contains(s, ":") {
				// v6 段必须整段留下来：归属判据 inGitHub 按族比对，
				// 丢了 v6 段就等于把每一条 v6 候选都判成「非官方网段」丢掉。
				if strings.HasSuffix(s, "/128") {
					res.exact6 = append(res.exact6, strings.TrimSuffix(s, "/128"))
				}
				if _, n, err := net.ParseCIDR(s); err == nil {
					res.rawNets6 = append(res.rawNets6, n)
				} else if ip := net.ParseIP(s); ip != nil && ip.To4() == nil {
					// 裸 v6 地址等同 /128。
					res.rawNets6 = append(res.rawNets6, &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)})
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

// parseDomains 把官方 domains 段摊平成「服务名 → 域名清单」。
// 两种官方写法都要读：字符串数组，以及 {full_domains, wildcard_domains} 对象。
func parseDomains(raw map[string]json.RawMessage) map[string][]string {
	out := make(map[string][]string, len(raw))
	for svc, body := range raw {
		if len(body) == 0 {
			continue
		}
		var list []string
		if err := json.Unmarshal(body, &list); err == nil {
			if len(list) > 0 {
				out[svc] = list
			}
			continue
		}
		var g domainGroup
		if err := json.Unmarshal(body, &g); err == nil {
			merged := append(append([]string{}, g.Full...), g.Wildcard...)
			if len(merged) > 0 {
				out[svc] = merged
			}
		}
	}
	return out
}

func ipStr(v uint32) string {
	return strconv.Itoa(int(v>>24)) + "." + strconv.Itoa(int(v<<8>>24)) + "." +
		strconv.Itoa(int(v<<16>>24)) + "." + strconv.Itoa(int(v<<24>>24))
}

// loadMetaLocal 在监听之前只从本机副本装权威段。
//
// 根因（v5.9.6）：权威段是候选面的唯一来源，而 ensureMeta 一直是监听之后才以 goroutine 跑。
// 443 一旦对外服务而 metaNets 还是空的，candidates() 归零 → 池子为空 → 每个请求
// 7ms 秒回 502，直到后台网段到位为止，现场表现就是「开机几十秒内上不了 GitHub」。
// 读本机副本是毫秒级、不需要网络、也不需要自己的反代，所以放在监听之前做；
// 网络刷新仍然留在监听之后（受管域在 hosts 里指向本机，监听没起时回源必然失败）。
func (p *proxy) loadMetaLocal() {
	for _, c := range []struct{ path, name string }{
		{metaSharedPath, "官方 shell 缓存"},
		{metaCachePath, "落盘副本"},
	} {
		fi, serr := os.Stat(c.path)
		if serr != nil {
			continue
		}
		b, rerr := os.ReadFile(c.path)
		if rerr != nil || len(b) == 0 {
			continue
		}
		var m ghMeta
		if jerr := json.Unmarshal(b, &m); jerr != nil {
			log.Printf("[meta] 本机副本解析失败（%s）：%v", c.path, jerr)
			continue
		}
		load := parseMeta(&m)
		if len(load.rawNets) == 0 && len(load.exact6) == 0 {
			log.Printf("[meta] 本机副本网段为空（%s），跳过", c.path)
			continue
		}
		p.metaMu.Lock()
		p.metaNets = load.rawNets
		p.metaNets6 = load.rawNets6
		p.metaGroups = load.groups
		p.metaExact4 = load.exact4
		p.metaExact6 = load.exact6
		p.metaDomains = load.domains
		p.metaSrc = c.name
		// 用文件时间而不是当前时间：12h 刷新口径仍按副本年龄算，开机直装不等于刚拉过。
		p.metaAt = fi.ModTime()
		p.metaMu.Unlock()
		log.Printf("[meta] 监听前直装本机权威段（来源=%s，年龄 %s）：%d 段 / v4 精确 %d 条 / v6 精确 %d 条",
			c.name, time.Since(fi.ModTime()).Round(time.Minute),
			len(load.rawNets), len(load.exact4), len(load.exact6))
		return
	}
	log.Printf("[meta] 本机无可用副本：候选暂靠实时解析，监听后从后台拉取")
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
			_ = os.MkdirAll(filepath.Dir(metaCachePath), 0o777)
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
	if len(load.rawNets) == 0 && len(load.exact6) == 0 {
		log.Printf("[meta] 网段解析为空，本轮无权威段")
		return
	}
	p.metaMu.Lock()
	p.metaNets = load.rawNets
	p.metaNets6 = load.rawNets6
	p.metaGroups = load.groups
	p.metaExact4 = load.exact4
	p.metaExact6 = load.exact6
	p.metaDomains = load.domains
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
// 必须按族比对：v4 地址只对 v4 段、v6 地址只对 v6 段。
// 旧实现只拿 v4 段去比，v6 地址永远不匹配 → 每条 v6 候选都被判「非官方网段」丢弃，
// 表现就是 meta.tab 里 v6 恒为 0（2026-12-18 现场：日志 `丢弃非官方网段候选：2606:50c0:8000::153`）。
func (p *proxy) inGitHub(ip string) bool {
	p.metaMu.RLock()
	nets := p.metaNets
	nets6 := p.metaNets6
	p.metaMu.RUnlock()
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return true
	}
	if parsed.To4() == nil {
		if len(nets6) == 0 {
			return true
		}
		for _, n := range nets6 {
			if n.Contains(parsed) {
				return true
			}
		}
		return false
	}
	if len(nets) == 0 {
		return true
	}
	for _, n := range nets {
		if n.has(ip) {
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

// ---------- 候选生成：族 → 官方段 → 官方精确地址 ----------

// metaFamily 把受管域归到一个语义族。族是「地址从哪来」的单位，不是展示分类：
// 同一族的域由同一批边缘承载，候选只算一次、共用一份。
//
// 为什么要分族（2026-12-18 现场）：35 个受管域的权威表写了 264 个 (域,IP) 对，
// 去重后只有 24 个地址，同一份地址被逐域抄了 11 遍；而抄的时候按「域名的语法大类」
// 取组，`.githubusercontent.com` 吃到 `pages` 组的 .153，那是 pages 才认的地址，
// 内容域连上去只会 502。族就是把「谁和谁共用同一批边缘」写成数据。
func metaFamily(host string) string {
	switch {
	case host == "github.githubassets.com":
		// 资产族：官方 meta 没给它精确地址，活位末位（215）只能由实时解析给出。
		return "assets"
	case host == "github.io":
		// Pages 族：官方 pages 组只有 .153 那一批精确地址。
		return "pages"
	case strings.HasSuffix(host, ".githubusercontent.com"):
		// 内容族：官方没把这个域点名到单条地址，但在 domains 段声明了
		// 「*.githubusercontent.com 由 website / copilot / packages 承载」，
		// 第②跳的地址在那三个服务组里，由 rolesForHost 反查取用。
		return "content"
	case host == "github.dev":
		// 独立 vhost（Azure Static Web Apps），官方 web/git 段里没有它的边缘。
		return "solo"
	case host == "api.github.com":
		// API 族：api 组有一套独立于 web 的精确地址（20.205.243.168、20.27.177.116 …），
		// 并进 core 会把它自己的地址换掉。
		return "api"
	}
	// 主站族：github.com / api / gist / codeload / uploads / central / collector /
	// education / resources / archiveprogram / githubapp。
	return "core"
}

// domMatch 判官方 domains 段里的一条清单项是否覆盖 host。
// 官方写法有两类：精确域名（objects.githubusercontent.com）与通配符（*.githubusercontent.com）。
func domMatch(pattern, host string) bool {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	host = strings.ToLower(strings.TrimSpace(host))
	if pattern == "" || host == "" {
		return false
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".githubusercontent.com"
		return strings.HasSuffix(host, suffix) && len(host) > len(suffix)
	}
	return pattern == host
}

// domRoles 读官方 domains 段反查：哪些服务声明承载 host。
// 官方对一部分域不给单条地址，只给「这个域由哪个服务承载」这一跳；
// 拿到服务名后再去同名组里取 /32，才是完整的官方两跳，不用任何推测。
func domRoles(host string, domains map[string][]string) []string {
	if len(domains) == 0 {
		return nil
	}
	names := make([]string, 0, len(domains))
	for svc := range domains {
		names = append(names, svc)
	}
	sort.Strings(names)
	var out []string
	for _, svc := range names {
		for _, p := range domains[svc] {
			if domMatch(p, host) {
				out = append(out, svc)
				break
			}
		}
	}
	return out
}

// familyRoles 族 → 官方 json 角色组。只描述「这个族由哪几组官方段承载」，不含地址。
func familyRoles(fam string) []string {
	switch fam {
	case "pages":
		return []string{"pages"}
	case "api":
		return []string{"api"}
	case "core":
		return []string{"web", "git"}
	}
	// content / assets / solo：官方按域点名的组为空，但 domains 段声明了承载服务，
	// 那一路由 rolesForHost 的 domRoles 补齐。这里返回空是「按域点名为空」，不是「官方没有地址」。
	return nil
}

// rolesForHost 决定某个域的官方组来源，按官方声明的精度分层，两层不重叠：
//   ① 官方按域点名了组（core→web+git、api→api、pages→pages）：直接用，这就是官方对
//      「这个域的地址在哪几组」的原话，不叠加任何别的推导；
//   ② 官方没按域点名（content / assets / solo）：读 domains 段的「这个域由哪个服务承载」，
//      再去那个服务组取 /32——官方两跳里的第二跳。
//
// 为什么不把两层并起来：domains 段里 actions_inbound 也列了 github.com，但那是
// 「Actions 服务需要访问 github.com」的入站清单，方向是「服务 → 目标域」，
// 不是「域 → 承载它的边缘」。并进来会把 core 的 web/git 地址挤掉，换成 Actions 的地址。
func rolesForHost(host string, domains map[string][]string) []string {
	if roles := familyRoles(metaFamily(host)); len(roles) > 0 {
		return roles
	}
	return domRoles(host, domains)
}

// candidatesMeta 按官方权威段生成候选：
//   - /32、/128 精确地址 → 直接进候选（官方声明“服务就在这条地址上”）
//   - 大段不展开：官方没给具体主机位，这里不造、也不留任何末位经验
func (p *proxy) candidatesMeta(host string) []string {
	p.metaMu.RLock()
	groups := p.metaGroups
	exact4 := p.metaExact4
	exact6 := p.metaExact6
	domains := p.metaDomains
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

	fam := metaFamily(host)
	roles := rolesForHost(host, domains)
	if len(roles) == 0 {
		// 官方既没在 domains 段声明承载它的服务，也没按域族点名组：
		// 此时官方原文里确实没有它的地址，候选只来自实时解析。
		logProbeOnce("meta空族", host, "", "官方 domains 与族归属均未声明该域，候选只来自实时解析")
		return nil
	}

	var nets []v4net
	for _, role := range roles {
		nets = append(nets, groups[role]...)
	}
	// v4 / v6 进同一个候选池：不按族别分配名额，也不给某一族设门槛。
	// 谁能进池由 shell 侧同一套判据决定——证书自证（SNI 握手链要过、SAN 认这个域）
	// + 稳定 + 耗时，排序时族别不参与打分。
	var v4, v6 []string
	seen := map[string]bool{}
	add := func(dst *[]string, ip string) {
		ip = strings.TrimSpace(ip)
		if ip == "" || seen[ip] {
			return
		}
		seen[ip] = true
		*dst = append(*dst, ip)
	}

	// ① 精确地址：官方 /32 直接进候选，不需要猜末位。
	for _, n := range nets {
		if n.bits() == 32 {
			add(&v4, ipStr(n.base))
		}
	}
	for _, ip := range exact4 {
		if ipInNets(ip, nets) {
			add(&v4, ip)
		}
	}
	// ② 官方 /128：只有 pages 族确实由这批 /128 承载，才收。
	//    这和族别配额无关，是「这条地址是不是这个族的」判定：官方 /.128 全是 ::153，
	//    内容域认它只会 502（内容族真身是 ::154，来自实时解析）。
	wantV6 := fam == "pages"
	if wantV6 {
		for _, ip := range exact6 {
			add(&v6, ip)
		}
	}

	// ③ 交错输出：v4[0],v6[0],v4[1],v6[1]…，直到 cap。
	//    cap 覆盖官方 /32 全量，避免「族内靠前的地址占满池子、后面的从不实测」。
	//    交错只为让两族都有同等机会被 shell 侧探到，不代表族别优先级。
	out := make([]string, 0, metaCandCap)
	for i := 0; len(out) < metaCandCap && (i < len(v4) || i < len(v6)); i++ {
		if i < len(v4) && len(out) < metaCandCap {
			out = append(out, v4[i])
		}
		if i < len(v6) && len(out) < metaCandCap {
			out = append(out, v6[i])
		}
	}

	// ④ 官方大段（/20、/22 这种）官方没有给具体地址，本模块不再自己造末位：
	//    这些域的地址一律来自 shell 侧实时解析（每轮重新解析、与官方网段求交后入池）。
	if len(out) == 0 {
		logProbeOnce("meta大段", host, "", "官方只给段不给地址，候选由实时解析补位")
	}
	return out
}
