// cache.go —— 静态资源本地缓存。
//
// 为什么需要它（2026-12-21 00:00 现场读数，PKR110 蜂窝）：
//   githubassets 的资源全部经镜像站代取，开机 90 秒内 267 次，单条 1.1–2.8s；
//   同一个 index-plbD5oZY.js 在一个页面周期里被完整拉 15 次，且返回字节忽大忽小
//   （424128B 压缩态 / 1507959B 未压缩态）。上游带 Vary: Accept-Encoding，
//   浏览器缓存按编码分裂，编码一变就必然击穿——这就是「文件夹 / 发布 / Packages
//   点一下转圈十几秒」的账面。
// 浏览器侧已经改成 immutable（mirror.go 的 isFingerprinted 分支），但那只保证
// 「同一设备同一页面第二次不再请求」；首次进页面、切链路之后、清缓存之后，
// 照样要把 100+ 个资源重下一遍，每个 1–2s，6 路并发下首屏就是二十秒级。
// 所以这一层由模块自己兜住：资源落盘一次，此后不管浏览器缓存还在不在、
// 链路换没换，都直接从本地文件回吐，既不经过镜像站，也不再消耗流量。
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// 总量上限按实测定：GitHub 一页资源约 6–10MB，十几套子页共用大部分 chunk，
	// 稳定态 50–70MB。128MB 留了近一倍余量，超了按 mtime 从旧到新淘汰。
	// 刻意不放到几百 MB：手机存储紧，缓存只为提速，不该变成占地。
	cacheMaxBytes = int64(128) << 20
	cacheMaxObj   = int64(8) << 20 // 单个对象上限，超过不缓存（避免大包/视频占满）
	// cacheTTLMax 是一份字节最多能在本地待多久（一年）。上游给 immutable 或
	// 超长 max-age 的指纹资源都归到这一档，反正文件名带哈希、内容不会变。
	cacheTTLMax = int64(365 * 24 * 3600)
	// cacheTTLValid 是「上游只给了 ETag/Last-Modified、没给 max-age」时的保守有效期。
	// 不直接当永久：raw 这类 URL 指向的是分支最新内容，会旧。
	cacheTTLValid = int64(24 * 3600)
)

// cachePassHeader 是落盘时保留的响应头白名单：只留让浏览器能正确理解并复用
// 这份字节的字段。Cache-Control 统一改写为一年 immutable（指纹资源内容永不变），
// 并且把 Vary 丢掉——缓存文件只存一份字节流，编码固定在 meta 里，下游不再按编码分裂。
var cachePassHeader = []string{
	"Content-Type",
	"Content-Encoding",
	// 下载类响应的文件名只存在于 Content-Disposition（上游路径没有扩展名），
	// 落盘时不留下它，命中存储的那一刻就会退回「按路径猜名」，同一个资产
	// 第一次是对的、第二次从存储出来就变成无名文件。与 mirror.headerPass 同口径。
	"Content-Disposition",
	"Content-Language",
	"Etag",
	"Last-Modified",
	"Access-Control-Allow-Origin",
	"Cross-Origin-Resource-Policy",
	"X-Content-Type-Options",
}

type cacheMeta struct {
	Status int         `json:"status"`
	Header http.Header `json:"header"`
	Size   int64       `json:"size"`
	At     int64       `json:"at"`
	TTL    int64       `json:"ttl"`
}

// cacheDir 是资源存储的目录（存储，不是缓存）。
//
// 口径（2026-12-21 纠正）：这份字节是「跨重启、跨客户端共用」的资产，属于存储，
// 必须落在 /data/adb/<id>/http，由 root 独占、模块重建不丢；
// 旧实现按 scanPath 的父目录推导，而 scanstate 在 /data/local/tmp/ghsni/，
// 于是整层资源被放进了缓存盘——系统一清、重启一过就全没了，
// 「换个客户端还得把同一批 JS/CSS 重下一遍」这件事根本没解决。
// 现在只认启动参数 -cache，没给就当场起不来，绝不静默落到 tmp 上去。
func (p *proxy) cacheDir() string {
	return p.cacheRoot
}

// checkStoreDir 自证存储目录真的可写。
//
// 为什么必须自证：这份目录在 /data/adb 下由 root 建立，而进程降权到 uid 2000 之后才写；
// 属主或权限一错，每一条资源都会「读不到、也写不进」，表面上跟上游故障长得一模一样，
// 只会看到页面继续白屏、日志里没有任何一句抱怨。宁可开机就 fatal 报清楚，也不要静默降级。
func (p *proxy) checkStoreDir() error {
	if p.cacheRoot == "" {
		return fmt.Errorf("未指定 -cache：资源存储目录必填（/data/adb/<id>/http）。留空会退化回 tmp 缓存盘，重建即丢，不再是存储")
	}
	st, err := os.Stat(p.cacheRoot)
	if err != nil {
		return fmt.Errorf("资源存储目录不存在（启动脚本须以 root 建好并 chown 给降权用户）%s: %w", p.cacheRoot, err)
	}
	if !st.IsDir() {
		return fmt.Errorf("资源存储路径不是目录: %s", p.cacheRoot)
	}
	probe := filepath.Join(p.cacheRoot, ".wprobe")
	if err := os.WriteFile(probe, []byte("1"), 0o600); err != nil {
		return fmt.Errorf("资源存储目录不可写（属主须为降权用户 2000）%s: %w", p.cacheRoot, err)
	}
	os.Remove(probe)
	return nil
}

// encRank 给内容编码排优先级：压得越狠越优先保留。
// 同一个 URL 只存一份字节（key 刻意不含 Accept-Encoding，否则同一文件按 br/gzip
// 各存一份、白占双倍盘）。但浏览器发 br、命令行发 identity，若让 identity 版
// 覆盖掉 br 版，浏览器下次命中就要多传三倍字节——缓存反而变成减速。所以只许
// 「更好的编码覆盖更差的」，反过来原地不动。
func encRank(enc string) int {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "br", "zstd":
		return 2
	case "gzip", "deflate":
		return 1
	}
	return 0
}

// cacheHostOK 判断这个域的资源该不该进缓存。
//
// 边界按「GitHub 家族」整体放开，而不是只认两个静态域：用户可能在 Firefox、
// Chrome、GitHub Desktop、某个 IDE 插件里同时开 GitHub，各自缓存互不相通，
// 换一个客户端就得把同一批 JS/CSS 重下一遍。缓存放在模块里、以域+路径为键，
// 所有客户端命中的是同一份字节，这才是它比浏览器缓存强的地方。
//
// 但家族里有两类必须排除：
//   api / collector / uploads / alive —— 纯会话态与上报，存下来只会读到别人的旧数据；
//   github.com 的主页 HTML —— 同上，登录态页面存一天就是灾难（下面的路径再判一次）。
func cacheHostOK(host string) bool {
	switch host {
	case "api.github.com", "collector.github.com", "uploads.github.com", "alive.github.com":
		return false
	}
	if host == "github.com" || host == "www.github.com" {
		return true // 具体路径在 cacheable 里再收窄到 /assets/ 与指纹资源
	}
	return strings.HasSuffix(host, ".github.com") ||
		strings.HasSuffix(host, ".githubusercontent.com") ||
		strings.HasSuffix(host, ".githubassets.com")
}

// cacheRespOK 让上游自己裁决「这份字节能不能存」，这是最容易出错的地方：
// 只看路径的话，私有仓库的签名图片（URL 带过期签名）也会被存下来，
// 之后一直回吐一张已失效的图。所以按 RFC 9111 的保守子集来：
//   no-store / no-cache / private —— 一律不存；
//   命中 immutable 或 max-age —— 按它给的 TTL 存；
//   只有 ETag / Last-Modified 而没给 max-age —— 给一个保守 TTL。
func cacheRespOK(hdr http.Header) (ttl int64, ok bool) {
	cc := strings.ToLower(hdr.Get("Cache-Control"))
	if strings.Contains(cc, "no-store") || strings.Contains(cc, "no-cache") || strings.Contains(cc, "private") {
		return 0, false
	}
	if strings.Contains(cc, "immutable") {
		return cacheTTLMax, true
	}
	if v := ccMaxAge(cc); v > 0 {
		if v > cacheTTLMax {
			v = cacheTTLMax
		}
		return v, true
	}
	if hdr.Get("ETag") != "" || hdr.Get("Last-Modified") != "" {
		return cacheTTLValid, true
	}
	return 0, false
}

// ccMaxAge 从 Cache-Control 里抠 max-age 的秒数。
func ccMaxAge(cc string) int64 {
	for _, part := range strings.Split(cc, ",") {
		part = strings.TrimSpace(part)
		if !strings.HasPrefix(part, "max-age") {
			continue
		}
		if i := strings.IndexByte(part, '='); i >= 0 {
			if v, err := strconv.ParseInt(strings.TrimSpace(part[i+1:]), 10, 64); err == nil && v > 0 {
				return v
			}
		}
	}
	return 0
}

func cacheable(r *http.Request, status int, hdr http.Header) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if status != http.StatusOK {
		return false
	}
	// Range 请求（视频拖动、断点续传）只回片段，存下来会污染整份对象。
	if r.Header.Get("Range") != "" {
		return false
	}
	// 带 Cookie / Authorization 的请求结果可能是「这个人」的视图，宁可不缓存。
	if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
		return false
	}
	host := hostOnly(r.Host)
	if !cacheHostOK(host) {
		return false
	}
	// github.com 本体的 HTML 是登录态页面，只认 /assets/ 与带内容指纹的路径。
	if host == "github.com" || host == "www.github.com" {
		if !strings.HasPrefix(r.URL.Path, "/assets/") && !isFingerprinted(r.URL.Path) {
			return false
		}
	}
	// 下载物不进存储：release 资产、源码包、LFS 对象，以及任何 attachment /
	// 压缩类型的响应。它们按仓库分叉、按版本换 URL，客户端下完就不再回看，
	// 存进来只会把 128MB 挤满，把会复用的页面资源（JS/CSS/图片）淘汰掉。
	if isDownload(host, r, hdr) {
		return false
	}
	if _, ok := cacheRespOK(hdr); !ok {
		return false
	}
	return true
}

// isDownload 判定「这份响应是下载物，不该落进本地存储」。
// 三类互相独立的事实，任一命中即排除，不靠路径猜测：
//  1) 归档域：源码包（codeload）、release 资产与 LFS 对象（release-assets / objects）；
//  2) 响应头写明 Content-Disposition: attachment；
//  3) 压缩 / 归档类型，或路径以压缩后缀结尾。
func isDownload(host string, r *http.Request, hdr http.Header) bool {
	switch host {
	case "codeload.github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com":
		return true
	}
	if strings.Contains(strings.ToLower(hdr.Get("Content-Disposition")), "attachment") {
		return true
	}
	ct := strings.ToLower(hdr.Get("Content-Type"))
	for _, t := range []string{
		"application/octet-stream",
		"application/zip",
		"application/x-gzip",
		"application/gzip",
		"application/x-tar",
	} {
		if strings.HasPrefix(ct, t) {
			return true
		}
	}
	p := strings.ToLower(r.URL.Path)
	for _, e := range []string{".zip", ".tar.gz", ".tgz", ".tar", ".7z", ".gz"} {
		if strings.HasSuffix(p, e) {
			return true
		}
	}
	return false
}

// cacheKey：域 + 路径 + query 折叠成 16 字节十六进制。
// 刻意不含 Accept-Encoding：同一 URL 只存一份字节流，编码记在 meta 里，
// 命中时再检查客户端能不能接受这个编码——否则同一文件会按 br/gzip 各存一份。
func cacheKey(host string, r *http.Request) string {
	sum := sha256.Sum256([]byte(host + "\x00" + r.URL.Path + "\x00" + r.URL.RawQuery))
	return hex.EncodeToString(sum[:16])
}

// encAcceptable 判断缓存里固定下来的编码能不能直接回给这个客户端；identity 一律可回。
func encAcceptable(enc, accept string) bool {
	if enc == "" {
		return true
	}
	return strings.Contains(strings.ToLower(accept), strings.ToLower(enc))
}

// cacheGet 命中就返回 meta 与已打开的文件句柄（调用方负责 Close），
// 顺带刷新 mtime，供淘汰时当 LRU 用。
func (p *proxy) cacheGet(host string, r *http.Request) (*cacheMeta, *os.File, bool) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return nil, nil, false
	}
	base := filepath.Join(p.cacheDir(), cacheKey(host, r))
	mb, err := os.ReadFile(base + ".meta")
	if err != nil {
		return nil, nil, false
	}
	var m cacheMeta
	if json.Unmarshal(mb, &m) != nil {
		return nil, nil, false
	}
	if !encAcceptable(m.Header.Get("Content-Encoding"), r.Header.Get("Accept-Encoding")) {
		return nil, nil, false
	}
	// 过期就当作没有：连同两个文件一起删掉，免得占着盘又被反复读到。
	// TTL 来自落盘那一刻上游给的 Cache-Control（见 cacheRespOK）。
	if m.TTL > 0 && m.At+m.TTL < time.Now().Unix() {
		_ = os.Remove(base + ".body")
		_ = os.Remove(base + ".meta")
		return nil, nil, false
	}
	f, err := os.Open(base + ".body")
	if err != nil {
		return nil, nil, false
	}
	now := time.Now()
	_ = os.Chtimes(base+".body", now, now)
	_ = os.Chtimes(base+".meta", now, now)
	return &m, f, true
}

// serveCached 把命中对象原样回吐：头照 meta、长度用实际字节数、body 直接从文件流。
func serveCached(w http.ResponseWriter, r *http.Request, m *cacheMeta, f *os.File) {
	defer f.Close()
	for k, vs := range m.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("Content-Length", strconv.FormatInt(m.Size, 10))
	w.WriteHeader(m.Status)
	if r.Method != http.MethodHead {
		if _, err := io.Copy(w, f); err != nil {
			log.Printf("缓存回吐中断 %s 已发 %d 字节: %v", r.URL.Path, m.Size, err)
		}
	}
}

// cachePut 落盘：先 body 后 meta。meta 是提交标记——两个文件都在才算命中，
// 所以中途被杀进程也不会留下半个对象被当成有效缓存。
func (p *proxy) cachePut(host string, r *http.Request, status int, hdr http.Header, body []byte) {
	if !cacheable(r, status, hdr) || len(body) == 0 || int64(len(body)) > cacheMaxObj {
		return
	}
	ttl, ok := cacheRespOK(hdr)
	if !ok {
		return
	}
	// 指纹资源的语义就是「内容变了文件名就换」，所以它本地永远有效——不管上游
	// 给的 max-age 多短。现场（2026-12-21 00:16）react-8fde0d8abb63d2b8.js 上游
	// 只给 max-age=60，照抄的结果是每分钟过期、每分钟回源，缓存等于没做。
	// no-store/private 的排除仍在上面的 cacheRespOK 里生效，不会被这条绕开。
	if isFingerprinted(r.URL.Path) {
		ttl = cacheTTLMax
	}
	h2 := http.Header{}
	for _, k := range cachePassHeader {
		if v := hdr.Get(k); v != "" {
			h2.Set(k, v)
		}
	}
	// 给浏览器也发一份长缓存：模块这层已经能 3ms 命中，浏览器这层再命中一次
	// 就等于连本机进程都不必进。TTL 跟着上游走，不强行一年（raw 这类会旧）。
	if ttl >= cacheTTLMax {
		h2.Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		h2.Set("Cache-Control", "public, max-age="+strconv.FormatInt(ttl, 10))
	}
	m := cacheMeta{Status: status, Header: h2, Size: int64(len(body)), At: time.Now().Unix(), TTL: ttl}
	mb, err := json.Marshal(&m)
	if err != nil {
		log.Printf("[cache] meta 序列化失败 %s: %v", r.URL.Path, err)
		return
	}
	dir := p.cacheDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		log.Printf("[cache] 建目录失败 %s: %v", dir, err)
		return
	}
	base := filepath.Join(dir, cacheKey(host, r))
	// 已经有一份更狠的编码就别覆盖：identity 盖掉 br 会让下次命中反而变慢。
	if mb0, err0 := os.ReadFile(base + ".meta"); err0 == nil {
		var old cacheMeta
		if json.Unmarshal(mb0, &old) == nil &&
			encRank(h2.Get("Content-Encoding")) < encRank(old.Header.Get("Content-Encoding")) {
			return
		}
	}
	if err := writeAtomic(base+".body", body); err != nil {
		log.Printf("[cache] 写正文失败 %s: %v", base, err)
		return
	}
	if err := writeAtomic(base+".meta", mb); err != nil {
		log.Printf("[cache] 写 meta 失败 %s: %v", base, err)
		return
	}
	p.cacheTrim()
}

// writeAtomic 临时文件 + rename：读到的要么是旧完整文件，要么是新完整文件。
func writeAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// cacheTrim 目录总量超过 cacheMaxBytes 就按 mtime 从旧到新删。
// 用 mtime 而不是另建索引：命中时 Chtimes 会刷新它，天然就是 LRU。
func (p *proxy) cacheTrim() {
	dir := p.cacheDir()
	ent, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	type item struct {
		path string
		size int64
		mod  time.Time
	}
	var total int64
	items := make([]item, 0, len(ent))
	for _, e := range ent {
		info, ierr := e.Info()
		if ierr != nil {
			continue
		}
		items = append(items, item{filepath.Join(dir, e.Name()), info.Size(), info.ModTime()})
		total += info.Size()
	}
	if total <= cacheMaxBytes {
		return
	}
	sort.Slice(items, func(i, j int) bool { return items[i].mod.Before(items[j].mod) })
	var freed int64
	for _, it := range items {
		if total <= cacheMaxBytes {
			break
		}
		if os.Remove(it.path) == nil {
			total -= it.size
			freed += it.size
		}
	}
	if freed > 0 {
		log.Printf("缓存超限，按最久未用淘汰 %d 字节（现 %d 字节）", freed, total)
	}
}
