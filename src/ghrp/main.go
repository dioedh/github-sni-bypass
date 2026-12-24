// ghrp —— 本地 TLS 反向代理（Android/arm64 版，按 4.3.6 行为重建并在其上对齐现役口径）
// 受管域在 hosts 里指向 127.0.0.1，本进程用自签叶子证书完成握手，
// 再以直连（或经本地 SOCKS5/ciadpi）的方式向上游真实 IP 发起独立 TLS 连接。
//
// 与 Windows 蓝本的两处差异（均由现役进程实测口径定死，不许改动语义）：
//   1) -uid 不再忽略：root 拉起后在 loadCA 之后、监听之前 Setgroups→Setgid→Setuid，
//      与现役进程 Uid/Gid=2000、CapEff=0 一致；
//   2) 地址面没有任何写死的域/IP 表：候选只来自官方 meta 精确地址与运行期解析。
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5" //nolint:gosec // OpenSSL 的 subject_hash_old 口径就按 MD5 定义，只用来生成文件名
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// rotLog 是带尺寸上限的日志写入器：到上限就改名让位（当前文件变成 .1），再写新文件。
//
// 历史上这里是「原地 Truncate(0)」，起因是日志当时放在 /data/adb/<id> 下：那是 0700
// 的 root 目录，ghrp 以 -uid 2000 降权运行，连穿过都不行（实测 EACCES），改名要的
// 目录写权限必然失败，重开也被挡住，r.f 变 nil，此后每行 return os.ErrClosed，
// 日志永久静默。原地清零只用已有的可写 fd，绕过了权限问题，但也把历史全部抹掉了。
//
// 现在日志落在 /data/local/tmp（属主 shell=uid 2000，drwxrwx--x）：ghrp 就是目录属主，
// 改名与重开都在权限内（2026-12-21 以 uid 2000 实测 rename 成功）。所以改回改名轮转：
// 换代边界即新文件第一行，旧内容留在 .1，外部读数不会凭空跳变。
type rotLog struct {
	mu   sync.Mutex
	path string
	max  int64
	f    *os.File
	size int64
}

func newRotLog(path string, max int64) *rotLog {
	r := &rotLog{path: path, max: max}
	r.open()
	return r
}

func (r *rotLog) open() {
	f, err := os.OpenFile(r.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	if st, err := f.Stat(); err == nil {
		r.size = st.Size()
	}
	r.f = f
}

// rotateLocked 满上限时改名让位：当前文件改成 <path>.1（覆盖上一份），再重开新文件。
//
// 就地 Truncate(0) 的问题不是「省空间」而是「抹证据」：文件长度瞬间归零，之前的行
// 全部消失，任何外部读数（钩子的 dwait/d502 增量、故障后的现场回看）跨这一下必然
// 跳变或凭空多出一段，而且没有任何标记说明这里发生过一次换代。
// 改名保留最近两份，换代的边界就是新文件的第一行，天然可判。
// 前提已实测：日志在 /data/local/tmp（属主 shell，uid 2000），ghrp 以 uid 2000 运行，
// 对该目录有写权限，rename 成功。
func (r *rotLog) rotateLocked() {
	if r.f == nil {
		return
	}
	r.f.Close()
	r.f = nil
	if err := os.Rename(r.path, r.path+".1"); err != nil {
		// 改名失败就没有「两份」，但绝不能因此停写：重开原文件继续追加，并把这件事
		// 直接写到 stderr（此刻日志句柄本身不可信，stderr 由 logcat/adb 收）。
		os.Stderr.WriteString("[log] 轮转改名失败: " + err.Error() + "\n")
		r.open()
		return
	}
	r.open()
}

func (r *rotLog) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		r.open()
		if r.f == nil {
			return 0, os.ErrClosed
		}
	}
	// 以文件真实大小为唯一判据，不拿内部计数当闸门：别处也可能把这个文件灌大
	// （历史快照、手工追加、改名后的 .1 被写回），内部计数随时是错的。
	// 每行一次 Stat 是微秒级，日志行本身已经要一次 write 系统调用。
	if st, err := r.f.Stat(); err == nil {
		r.size = st.Size()
	}
	if r.size+int64(len(p)) > r.max {
		r.rotateLocked()
	}
	if r.f == nil {
		r.open()
		if r.f == nil {
			return 0, os.ErrClosed
		}
	}
	n, err := r.f.Write(p)
	r.size += int64(n)
	return n, err
}

type proxy struct {
	allowed []string
	// managed 是 -domains 的受管清单（真源 config.conf 的 GHRP_DOMAINS）。
	// 只给 familyCandidates 用：找同一 CDN 家族的兄弟域，把它们的实测活位
	// 当本域的待测候选。不许在这里另存一份域名清单。
	managed []string
	seed    []string
	direct  []string
	cliHint map[string][]string
	// mirrorOK 是同一份池里的镜像候选（域→站）：只收「上一轮实测镜像通道活着」的域，
	// serveMirror 据此决定走镜像还是回落直连。与 cliHint 同锁、同一次换池、同一份文件，
	// 不另存一张表——镜像的死活和 IP 的死活必须同源，否则一边说该域已死、另一边还按旧的活着。
	mirrorOK map[string]string
	hintMu   sync.RWMutex
	hintPath string
	roots    *x509.CertPool
	// rootsN 是根池里的证书张数：纯度判定要拿它当「根池是否可信」的前提，
	// 根池不完整时 unknown authority 只能怪自己，不能拿来判 IP 不纯净。
	rootsN   int
	upALPN   []string
	certMu   sync.Mutex
	certs    map[string]*tls.Certificate
	caCert   *x509.Certificate
	caKey    *ecdsa.PrivateKey
	resMu    sync.Mutex
	resCache map[string]resEntry
	// edgeMu 保护 edges 与 pref —— 选路状态只有这一份真源。
	//
	// 结构缺陷（v5.2.8 重构）：旧实现有三张选路表，两种键：
	//   pref[host] → ip   按域记（对）
	//   lat[ip]    → ms   按 IP 记（错）
	//   fail[ip]   → 时刻 按 IP 记（错）
	// 而一条边缘能不能用，是 (域, IP) 二元组的属性，不是 IP 自己的属性——
	// 实测同一条 2606:50c0:8000::133，对 raw 是 404/0.68s，对 avatars 是 000/5s；
	// 同一条 185.199.111.153，对 avatars 是 000/3.05s，对 raw 却是可用的。
	// 三张表口径不一致的后果：
	//   ① raw 在 8000::133 上成功一次，lat 就把它记成全局 680ms，于是 avatars 也去直取它，
	//      落空后旧版还会把这条 IP 全局拉黑 10 分钟 —— 连本来能用的 raw 一起拖死；
	//   ② 坏边缘表落盘只写 "IP\t时刻"，重启后更无从区分是哪个域用坏的。
	// 于是出现「同一个域一会通一会不通、raw 时快时慢」，前后台都对不上。
	// 现在合成一张 map，键固定为 host|ip，延迟、判死、选中三件事只在这里存。
	edgeMu sync.Mutex
	edges  map[string]*edgeState
	pref   map[string]string
	// lease 记「该 (域,IP) 最近一次握手成功」的时刻，键同 edges（host|ip）。
	//
	// 为什么必须有这一层（2026-12-21 搜索页白屏根因，v5.9.6 重构）：
	// 旧实现每条新连接都要先做一次预试（fastProbeMs），等于把「这条边缘还能不能用」
	// 按连接重算一遍。浏览器开一个搜索页并发十几条连接，就是十几次握手全挤在
	// dialMax=12 的令牌闸上排队；排队一超预算就判「未建好」，接着 dropPref + kickScan，
	// 下一条连接又从头探——自己把自己打成雪崩。现场证据（同一 IP、相隔两秒）：
	//   14:34:10 已知好 IP 20.27.177.113 在 github.com 上 801ms 未建好：context deadline exceeded
	//   14:34:11 上游 20.27.177.113:443 建连（github.com，竞速 4 条取最快 114ms）
	// 一条刚用 114ms 建好的边缘，两秒后又被判死，说明判死的不是网络，是这套按连接重算的口径。
	// 租约把「刚验证过」变成域级事实：edgeLease 内所有新连接直接拨，不再各自预试。
	lease map[string]time.Time
	// verified 记「该 (域,IP) 已验过首响应」的时刻（v5.8.6 返工）。
	// 旧实现每建一条新连接都要另开一条连接做 verifyEdgeFirstResponse（预算 2s），
	// 页面一次开 24-30 个并发请求就变成 24-30 次额外探测 + 双倍拨号，
	// 实测 24 并发平均 4.85s、17 条超 3s。同一条边缘在 10 分钟内已验过就不再验。
	verified map[string]time.Time
	// edgePath 是坏边缘表的落盘位置（留空=只在内存）。失败表原先只活在进程里，
	// 而本模块每次启停、哨兵每次重建都会重启 ghrp（实测日志里 188 次启动），
	// 内存表随进程一起消失，同一批坏 IP 立刻又被选中：实测 20.205.243.168 一个 IP
	// 被降级 16 次、20.247.166.65 10 次，跨了十几次重启。落盘后重启不再清记忆。
	edgePath string
	// scanPath 是扫描结果的落盘文件。它与 edgePath 是一对：
	// edgePath 记「哪条 (域,IP) 被降级」，scanPath 记「哪条 (域,IP) 实测通过」。
	// 少了它，进程一重启扫描表就是空的，scanAllLoop 只能全量重扫，把用户开机后
	// 的几十秒链路全部占满——这正是「每次重启都要挂很久」的根因。
	scanPath string
	// cacheRoot 是静态资源缓存的目录（见 cache.go）。留空时由 cacheDir() 按
	// scanPath 推导：两者都是「跨重启保留的本机状态」，放同一个目录下最省心。
	cacheRoot string
	// edgeWrites 记录落盘追加次数，每 64 次做一次整体裁剪，避免文件无限增长。
	edgeWrites int
	// 出站 Transport 按域分开建，重放时只作废该域的空闲连接。
	// 共享一个 Transport 时 CloseIdleConnections 是实例级的，会把这个 Transport 上
	// 所有 host 的空闲连接一起关掉——页面并发几十个资源，一条撞坏边缘就把其余域
	// 已建好的连接全废掉，每个请求都要重走 TCP+TLS（经 ciadpi 分片每次数百 ms 起）。
	upMu sync.Mutex
	ups  map[string]*http.Transport
	// flyMu/fly 是同域单飞：同一域同时只跑一次选路（竞速），其余请求等它的结论，
	// 然后直接用结论里的 IP 单条拨号。
	// 根因（2026-12-20 18:23 纯蜂窝）：浏览器一页 19 个资源并发、每个域都还没有
	// 「已知好 IP」，于是每个请求各自拉一波竞速——19 × 6 条握手全挤在 dialMax=12
	// 的令牌闸上排队，自己的预算却被排队吃满，日志成片 `上游失败 /: context canceled`
	// 与 `全部候选失败（24 个）`，主页直接 502。选路是「全页共用一次结论」的事，
	// 不是每个请求各选一次。
	flyMu sync.Mutex
	fly   map[string]*dialFlight
	// mobile 只记录「上一次真实上游连接是不是走蜂窝」（1=蜂窝），用于日志与
	// 链路切换清样本；**不再参与任何参数分档**（v5.9.5 起）。出口类型是运营商
	// 随时会改的外部事实，按它写死预算，运营商变了模块就跟着坏；分档只看实测
	// 速率（linkSlow / noteLinkSpeed）。
	mobile int32
	// linkSlow 是链路档位（1=慢档），只由实测速率决定，不看网卡类型。
	// 为什么不再按 rmnet 分：出口类型是运营商随时会改的外部事实，按它写死参数，
	// 运营商改成拥塞/提速后模块依旧按旧标签跑，坏得莫名其妙。判据改成「这条链路
	// 最近几次真实传输有多快」，WiFi 与流量走同一套代码、同一套参数，快慢由样本自己
	// 分出来（noteLinkSpeed）。缺省快档，即原本 WiFi 那一套。
	linkSlow int32
	// linkMu/linkStreak 是连续同向样本计数：连续 2 次低于门槛才升慢档、连续 2 次
	// 不低于才降回快档，避免一次抖动就翻档。
	linkMu     sync.Mutex
	linkStreak int
	// linkAt：最近一次链路切换的时刻（UnixNano，0 表示从未切换）。
	// 用来给「切网稳定窗」定性：WiFi 刚关、蜂窝还没附着完的那几秒里，
	// 上游会回被插入的假响应或直接 reset，此时判「边缘首响应不合格」再吐 502，
	// 等于把运营商切换的空窗期算成模块故障（2026-12-21 17:22:59 现场：
	// 关门 WiFi 瞬间连发三次链路切换，16 条候选全不合格，18.4s 后 502，
	// 而 6 秒后同一条边缘 200）。窗内的失败只重试、不判死、不写进坏边缘表。
	linkAt int64
	// 扫描层（v5.4.3）：探测全在后台，请求侧只查表。移植自 FastGithub 的
	// GithubScanService + GithubContextCollection，结构见 scanner.go。
	scan *scanIndex
	// kickMu / kickAt 防抖：同一域 30s 内只唤醒一次补扫，避免页面并发几十连接刷爆后台。
	kickMu sync.Mutex
	kickAt map[string]time.Time
	// 官方网段（候选的唯一权威真源）：官方优先、镜像兜底、12h 刷新，见 meta.go。
	metaMu     sync.RWMutex
	metaNets   []v4net
	metaNets6  []*net.IPNet // v6 官方段：归属判据按族比对，v6 不能拿 v4 段去判
	metaGroups map[string][]v4net
	metaExact4 []string
	metaExact6 []string
	// metaDomains 是官方 domains 段：服务名 → 承载的域名/通配符。
	// 部分域官方只声明「由哪个服务承载」，地址在服务组里；这一跳必须运行时反查。
	metaDomains map[string][]string
	metaSrc     string
	metaAt      time.Time
}

// edgeState 是「某个域 × 某条边缘 IP」的实测状态，键为 host|ip（见 proxy.edges 注释）。
type edgeState struct {
	ms     int64         // 最近一次握手成功耗时（毫秒），0 表示没有可用实测
	exp    time.Time     // ms 的有效期，过期即作废重新测
	deadAt time.Time     // 判死时刻，零值表示未判死
	ttl    time.Duration // 本次判死的记忆时长；0 表示用默认 ipFailTTL
	// bps 是这条 (域,IP) 实测的正文吞吐（字节/秒，EWMA），bpsAt 是本次更新时刻。
	// 为什么握手耗时不够用：蜂窝现场 v6 边缘握手 127ms 比 v4 的 85ms 只差一点，
	// 但传 128KB 正文要 20s（实测 19–140KB/s），而排序只看握手就会把它排到最前，
	// 于是整页静态资源都挂在这条劣化链路上——「转圈点不了」正是这么来的。
	bps   int64
	bpsAt time.Time
}

type resEntry struct {
	ips []string
	exp time.Time
}

var (
	certDir  string
	caFile   string
	keyFile  string
	frontMap = map[string]string{}
	// mirrorMap 是下载域 → 镜像站（如 objects.githubusercontent.com=gh-proxy.com）：
	// 命中域的请求由本进程代取：向「https://镜像站/https://域/path」取字节并原样回传，
	// 客户端全程只面对 GitHub 原域（实现在 mirror.go 的 serveMirror）。
	// 这两个下载域在本网络直连边缘不可用（Fastly 家族），镜像站是唯一可用上游。
	mirrorMap = map[string]string{}
	// archiveSet 是归档域集合（-archive，真源 config.conf 的 DOM_ARCHIVE）。
	// 这些域的请求若被上游 3xx 弹到别的主机，就是「这条边缘不服务归档」——
	// 实测 20.x 共享前置对 codeload 归档路径一律 301→github.com→404，而它握手更快，
	// 竞速会优先选它；不在这里换边，前台点 Download ZIP 必然落到 404。
	archiveSet map[string]bool
	socksAdr   string
	upALPN     = []string{"http/1.1"}
	leafKey    *ecdsa.PrivateKey
	// dialSem 是全局拨号闸，容量 dialMax。拨号握手在飞数超过上限的候选排队等令牌，
	// 排队不占单条 3s 拨号预算；请求被前台取消时立即退出等待，不留在队列里。
	dialSem = make(chan struct{}, dialMax)
	// warmLinkMu/warmLinkAt：切网撞参的去重状态（稳定窗内只撞一次，见 warmLink）。
	warmLinkMu sync.Mutex
	warmLinkAt time.Time
)

// procStart：进程启动时刻。用来区分「还在开机窗口」与「运行中切网」，
// 两者等待口径不同（开机 25s、运行中 8s，见 netWaitBootTries）。
var procStart = time.Now()

const (
	dialPerIP = 3 * time.Second
	// netWaitStep/netWaitTries：开机窗口「本机还没有网」的等待口径，约 25 秒。
	// 2026-12-21 01:27 实测：等满 9s 时网络才回来，只差一点就吐了 502，故放到 25s。
	// 开机后 ghrp 往往先于 WiFi 关联/蜂窝附着就绪，这段时间 connect 立刻返回
	// network is unreachable（实测 16 个候选 6ms 全灭），旧实现直接回 502，
	// 用户开机第一眼就是坏页面。等网络就绪的代价远小于一次 502。
	// netWaitStep：轮询间隔。200ms 让「网络刚回来」的那一枪尽早发出，
	// 不再白等半秒一轮（2026-12-21 第 5 项：恢复要快）。
	netWaitStep = 200 * time.Millisecond
	// netWaitTries：运行中（进程启动满 150s 之后）切网/断网的最长等待 = 8s。
	// 用户口径（2026-12-21 01:55）：10 秒都嫌长，宁可早失败让浏览器重试，
	// 也不要把「秒回 502」换成「白屏半分钟」。
	netWaitTries = 40
	// netWaitBootTries：开机窗口专用 = 25s。开机时 ghrp 先于 WiFi 关联/蜂窝附着就绪，
	// 实测首枪要等到第 11s 才成功，8s 窗口会直接把 502 甩给用户开机第一眼，
	// 故进程启动前 150s 仍按 25s 等。
	netWaitBootTries = 125
	// bootWindowInside：判「还在开机窗口内」的时长。
	bootWindowInside = 150 * time.Second
	raceN            = scanGroupSize // 每波并发握手的候选条数 = 一组 4 条，组间串行推进
	// raceWaves 只封顶，不固定：真实波次由候选条数决定（见 raceWavesFor）。
	// 旧值固定 2 是 v5.2.8 的真缺陷：候选池铺全后资源域有 36 条（v6 12 + v4 24），
	// 固定 2 波只试到 8 条，活位若排在后面就永远试不到，整域被判「全部候选失败」，
	// 现场就是 release-assets 6.5s 才失败、avatars 12s 超时。现在按候选数派生波次，
	// 让活位一定落在某波里。
	// raceWaves 是组数上限，由候选面推导而不是预设：候选面 16 条、组粒度 4 条，
	// 最多 4 组；实际用几组取决于该域真正可用的条数，不足 4 条的尾组照常参与。
	raceWaves = scanCandPerHost / scanGroupSize
	// raceDialRetry 是第 2 波及以后的单条拨号预算。首波用 dialPerIP（3s）给足余量，
	// 后续波已经是在「首波全败」之后赌，正常边缘 200-400ms 就出结果，没必要每条占满 3s：
	// 收紧到 1.2s 才能让 36 条候选在浏览器耐心内走完。
	raceDialRetry = 1200 * time.Millisecond

	// edgeVerifyTo 是「竞速胜出后验首响应」的单次预算（v5.4.1 起）。
	// 为什么必须有这一关：raceUpstream 的胜出判据只有 TLS 握手成功，而握得上不等于这条边缘
	// 在服务这个前端——实测 185.199.108.133 对 objects 握手 233ms 后一个字节不回、
	// 185.199.108.154 对 favicons 回 500。旧实现要等真正请求撞上 ResponseHeaderTimeout(5s)
	// 才判坏边缘、再换边缘重放最多 3 次，前台就是 12.0s 挂死（验收里 githubapp/dev 恒
	// `000 12.003s`、private-user-images `404 10.7s` 都是这笔账）。校验前移后，坏边缘在选路
	// 当场就被判死，不会再进连接池，首屏不会为它等十秒。
	edgeVerifyTo = 2 * time.Second
	// 慢档预算（v5.9.5 起按实测速率分档，不再按出口类型）。为什么单独留一套：
	// 现场读数（2026-12-20 17:50 慢链路）：3s 首响应预算被大面积触发（日志满屏
	// timeout awaiting response headers，紧接「换边缘重放成功」），主页 6.78s、
	// 24 并发平均 4.63s、最长 17.47s；同一链路 WiFi 是 0.53s / 0.92s。慢链路 RTT 高 +
	// 分片重传，正常首字节本就要 4-6s，被 3s 误杀后重发一遍，等于自己拖慢自己。
	// 快慢由 noteLinkSpeed 的实测样本判定：WiFi 与流量跑同一套代码，不认网卡类型。
	headerFast = 3 * time.Second
	// 2026-12-21 00:22 纯蜂窝现场，这两个值都吃紧了：
	// 失败样本量出两组干净的数字——3.007s 与 6.019s。3.007s 是 dialPerIPSlow 打满
	// （一批 3 条候选同时 3s 超时，整域直接判死）；6.019s 是 headerSlow 打满
	// （握手成了，但 GitHub 一个字节不回，日志 `timeout awaiting response headers`）。
	// 同一时刻用 80 端口直连 5 个 GitHub IP 全部 301、0.18~1.5s，说明网络通、IP 没被封，
	// 慢的是 443 上的握手与首字节——分片 ClientHello 在蜂窝上要多花几个 RTT。
	// 所以把慢档预算抬到「比实测上限再留一档」：握手 5s、首字节 10s。
	// 代价是极端坏边缘会多等几秒；收益是不再把「只是慢」的边缘误判成「不可用」而吐 502。
	headerSlow        = 10 * time.Second
	// mirrorHeadWait 是「直连已经失败、只剩镜像这条通道」时给镜像的等待上限。
	// 2026-12-23 22:02 纯蜂窝现场（raw.githubusercontent.com）：镜像 gh-proxy.com
	// 用了 1.6–2.0s 才回 200/331B，而旧版这里只等 400ms 就转去换边缘重放，
	// 结果请求以 502 收场，同一秒的日志里却留着 `镜像代取 ... -> 200 331 字节`。
	// 直连那一枪已经废了，等镜像没有额外成本；上限取 headerSlow 同档，防止镜像站
	// 半死不活时把请求无限拖住。
	mirrorHeadWait    = 10 * time.Second
	dialPerIPSlow     = 5 * time.Second
	raceDialRetrySlow = 2500 * time.Millisecond
	edgeVerifyToSlow  = 5 * time.Second
	latTTL            = 10 * time.Minute
	resTTL            = 10 * time.Minute
	// dialMax 是全局同时在飞的「建连 + TLS 握手」上限。旧版每域 raceN×raceWaves
	// 各自并发、全局没有闸：11 个资源域一起被火狐拉起时，几十条握手同时在飞，把本机
	// 端口、连接表和 ciadpi 分片通道打满，候选在自己 3s 窗口内超时，被误判成坏边缘
	// （实测反复验证过的活边缘 2606:50c0:8000::154 整族被拉黑）。
	//
	// v5.2.6 根因：闸只有 5，而 dialUpstream 每个新连接都拉 raceN×raceWaves 竞速，
	// 想拿 4 条令牌 → 浏览器并发一开，请求全在排队等令牌，就绪被拖进 8 秒
	// （现场实测 raw 就绪=7.957s，总=10.591s）。现在拨号侧先走「已知好 IP 单条直取」，
	// 稳态每域只占 1 条令牌，闸抬到 12 才够 11 域并发；竞速只在首次或好 IP 已死时发生，
	// 此时 4 条一波仍在 12 以内，不再把后续请求堵死。
	dialMax = 12
	// ipFailTTL 是「一条边缘被证明不能用」的记忆时长。旧值 60s 太短：实测
	// 20.205.243.168 对 github.com / codeload 恒回 400（TCP 只要 205ms），60 秒一到它
	// 又凭速度回到首波，于是每次开主站都先吃一次 Bad Request。抬到 10 分钟，让它在
	// 下一轮快照重建（哨兵 120s 一轮）之前都进不了候选。
	ipFailTTL = 10 * time.Minute
	// ipFailTTLSoft 是「这一枪没答」的记忆时长，只用于建连/首字节超时这类「不能证明
	// 这条边缘坏、只说明此刻没赶上」的失败。
	// 为什么必须分开（2026-12-21 00:22 蜂窝现场）：一轮 502 在 4 分钟内往失败表里
	// 写了 99 条 github 域记录，而这些 IP 里 20.205.243.166 / 140.82.112.3 / 20.27.177.113
	// 用 80 端口当场实测全部 301、0.18~1.5s——它们没坏，只是在 443 上那一枪超时了。
	// 按满额 10 分钟记，等于把好 IP 集体拔掉，池子越用越空、502 越修越多，形成死循环。
	// 超时只记 60 秒：够把这一枪的坏运气挡在下一轮之外，又不至于让一条慢边缘长期出局。
	ipFailTTLSoft = 60 * time.Second
	// coldWaitEdge：该域一条实测可用边缘都没有时的原地等待上限。
	// 开机时 443 先起来、可达性后测出来，这段窗口实测约 10s（11s 连续 502、23s 转 200）；
	// 等待是为了把这段窗口变成「慢一点但成功」，而不是把错误页甩给浏览器。
	coldWaitEdge = 10 * time.Second
	// slowBps 是「实测吞吐低到不可用」的水位（字节/秒）。低于它的边缘不算死，
	// 只是在排序里降级到所有正常边缘之后：正常 Fastly 边缘在同一条蜂窝链路上
	// 传 33KB 是 140–260KB/s，劣化边缘只有 19–47KB/s（2026-12-20 纯蜂窝实测）。
	// 64KB/s 意味着 128KB 的 GitHub 404 页要 2s、一个页面几十个资源要几十秒——
	// 那就是「转圈点不了」。这个值只用来排序降级，不做判死，避免一时抖动把边缘拔掉。
	slowBps = 64 * 1024
	// bpsFastEnough 是「够快，能把页面打开利索」的门槛（字节/秒）。用户口径（2026-12-20）：
	// 排序以延迟为主，吞吐只要达到这个门槛就算合格，**不比较谁吞吐更高**。
	// 256KB/s 时 278KB 的仓库页正文约 1.1s，加上握手与子资源仍在可接受范围；
	// 低于它的边缘降一档沉后，但仍留在候选里（不判死）。
	bpsFastEnough = 256 * 1024
	// bpsMinBytes 是「够不够格拿来做吞吐评分」的响应体下限：小于它的响应（favicon、
	// 小 JS）耗时全被 RTT 主导，量出来的不是吞吐。
	bpsMinBytes = 8192
	// fastMaxMs 是「已知好 IP 直取」的可接受上限：超过它说明这条边缘已经劣化，
	// 本次仍用已建好的连接，但撤掉偏好，让下一轮竞速换一条更快的。
	fastMaxMs = 1200
	// fastProbeMs 是「已知好 IP 直取」的试探预算。它只是一次省时间的预试，不是对
	// 结果的裁决权：超过这个预算（含拨号卡住、边缘已死）立刻并行竞速重选，绝不让
	// 缓存的旧 IP 把首包拖死——实测两个下载域曾因旧 IP 拨号失败吃满拨号超时，
	// 首包被拖到 8~10s，表现就是「点下载没反应」。
	//
	// 必须带 *time.Millisecond，不能只写 800：const 块里裸数字是无类型整数，
	// 交给 context.WithTimeout 会被隐式转成 time.Duration(800) = 800 **纳秒**，
	// 预试一进去就已过期，直接返回 `dial tcp …: i/o timeout` 且耗时 0ms。
	// 现场（2026-12-21）：`已知好 IP … 0ms 未建好` 1319 条、`直取成功` **0** 条、
	// `偏慢` 0 条 —— 缓存里刚验过的 IP 一次都没被复用，每条新连接都重新竞速，
	// 这就是「每次上 GitHub 都要拼速」和 200MB/天 流量的唯一来源。
	fastProbeMs = 1200 * time.Millisecond
	// edgeLease 是「刚握手成功」这条事实的有效期：期内该域的新连接直接拨，不再预试。
	//
	// 取值依据（实测，不是拍的）：一次成功的 TLS 握手在现场是 100–600ms，
	// 浏览器同页并发连接都落在同一两秒内，15 秒足够覆盖整页的所有连接，
	// 又短到「边缘真挂了」最多只影响这 15 秒里的一次预试。
	edgeLease = 15 * time.Second
)

// ---------- 候选来源：官方精确地址 + 运行期解析 ----------
//
// hosts 把受管域全指向 127.0.0.1，系统解析拿不到真实地址，二进制自身必须有一份兜底。
// 候选生成（纯动态，v5.7.0）：官方 /32 与 /128 精确地址 + 官方大段交给 shell 侧实时解析。
// 不再有 coreNets/azFam 这类“经验值表”，也没有任何跨轮累积的末位经验表：那类表只有人跟着现场改才不失效，
// 与“一劳永逸”相反。地址面完全由官方 meta（12h、官方优先）与 shell 实时解析驱动。
func (p *proxy) candidates(host string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(ips []string) {
		for _, ip := range ips {
			if ip == "" || seen[ip] {
				continue
			}
			seen[ip] = true
			out = append(out, ip)
		}
	}

	// ② 官方权威段：只取官方精确地址；官方只给大段的族不造地址（过滤不制造空池，见 filterGitHub）。
	add(p.filterGitHub(p.candidatesMeta(host)))
	return out
}

// acquireRunLock 用内核 flock 拿到「全局唯一运行权」，保证同一时刻只有一个 ghrp。
//
// 为什么是 flock，而不是 pid 文件探测 / mkdir 锁 / 定时巡检：
//   - flock 的持有者是内核里的打开文件描述，进程以任何方式消失（正常退出、
//     kill -9、被 OOM 杀、断电）都会由内核自动释放，不存在「锁残留」这种需要
//     陈旧判定和回收脚本的状态。pid 文件只能证明「曾有进程写过这行」，
//     证明不了「那个进程还在」——6.0.6 里那套 mkdir 无主锁就是这么卡死两天的。
//   - 巡检式做法（每 N 秒数进程、多了就杀）永远有窗口：多出来的那个在窗口内
//     已经在服务、在拨号、在写状态文件。互斥必须在「启动的第一步」完成，
//     让第二个实例根本没有机会跑起来。
//
// 二选一策略：抢不到锁说明已有实例在跑，就结束它并接管，而不是让自己退出。
// 启动方（service.sh / deploy / 用户点安装）的意图永远是「让模块跑起来」，
// 新实例默默退出会让模块看起来装好了、其实还是旧二进制在跑（v5.1.7 现场）。
// 结束旧实例是唯一同时满足「单实例」与「启动即生效」的做法。
//
// 返回的 *os.File 必须持有到进程结束：Close 或进程退出才释放锁。
func acquireRunLock(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	lock := func() bool {
		return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil
	}
	if !lock() {
		// 已有实例持锁：只有它自己写的 pid 可信，读出来结束掉。
		b, _ := io.ReadAll(io.NewSectionReader(f, 0, 32))
		old, e := strconv.Atoi(strings.TrimSpace(string(b)))
		if e == nil && old > 1 && old != os.Getpid() {
			if syscall.Kill(old, syscall.SIGKILL) == nil {
				log.Printf("单实例：已在运行的 ghrp pid=%d 已结束，本进程接管运行权", old)
			}
		}
		// 旧实例可能还要几毫秒才真正退出（内核回收 → 释放锁），等它。
		got := false
		for i := 0; i < 100; i++ {
			time.Sleep(50 * time.Millisecond)
			if lock() {
				got = true
				break
			}
		}
		if !got {
			return nil, errors.New("单实例：旧实例未在 5 秒内释放运行权")
		}
	}
	// 拿到锁后写下自己的 pid：只为「下一个实例知道该结束谁」，判定永远只看 flock。
	if err := f.Truncate(0); err == nil {
		if _, err := f.Seek(0, 0); err == nil {
			fmt.Fprintf(f, "%d\n", os.Getpid())
		}
	}
	return f, nil
}

func main() {
	pidLock := flag.String("pidlock", "/data/local/tmp/ghrp.pid", "单实例运行权锁文件（内核 flock 独占；留空则不启用）")
	addr := flag.String("addr", "127.0.0.1:8766", "监听地址（只允许本机回环）")
	allow := flag.String("allow", "github.com,githubusercontent.com,githubassets.com,github.dev,ghcr.io", "允许代理的域名后缀，逗号分隔")
	caDir := flag.String("ca", "/data/adb/ghsni/ca", "CA 与缓存目录")
	logFile := flag.String("log", "", "日志文件（留空输出到 stderr）")
	hint := flag.String("hint", "", "启动时由模块带进来的「域名 IP」结果，分号分隔")
	hintFile := flag.String("hintfile", "", "运行期热重载的上游快照文件（mtime 变化即原地换池，不重启进程）")
	seed := flag.String("seed", "", "github.com 系的最后兜底上游 IP，空格或逗号分隔")
	initOnly := flag.Bool("init", false, "只生成/读取 CA 并打印落位信息，不启动服务")
	probeHost := flag.String("probe", "", "自检：直连该域名并打印对端证书与校验结果后退出")
	showRoots := flag.Bool("roots", false, "自检：打印可用根证书数量后退出")
	showTable := flag.Bool("table", false, "自检：打印受管域兜底候选（段族展开结果）后退出")
	// 出站 ALPN 只能报 http/1.1（v5.8.6 返工）：上游 transport 已禁用 h2，
	// 若握手仍报 h2，服务端按 h2 应答而本进程没有 h2 实现，连接会被判协议不匹配，
	// 整页所有子域直接 502（装机实测：24 并发全 502、平均 7.29s）。
	alpn := flag.String("alpn", "http/1.1", "出站 ALPN，逗号分隔")
	uidFlag := flag.Int("uid", 0, "降权到该 uid（root 拉起时生效；0 表示不降权，Windows 版语义保留）")
	pass := flag.Bool("pass", true, "未知 SNI 直通：不在许可后缀的域名原样转发")
	ffront := flag.String("front", "", "SNI 前置：域名=替身SNI，逗号分隔")
	fmirror := flag.String("mirror", "", "下载域镜像：域=镜像站，逗号分隔（该域请求改写为 镜像站/https://域/path，由镜像站代取）")
	fsocks := flag.String("socks", "", "出站走本地 SOCKS5（如 ciadpi 127.0.0.1:1081）")
	fdirect := flag.String("direct", "", "直连域名（后缀匹配）：这些域先直连，失败再走 SOCKS")
	edgeFail := flag.String("edgefail", "", "坏边缘表的落盘文件（留空则只在内存；降权进程写不进 /data/adb，故落在 /data/local/tmp）")
	scanState := flag.String("scanstate", "", "扫描结果的落盘文件（留空则只在内存）。重启是重启、不是换网，上一轮验过的名单必须读回来，不能每次开机都全量重扫")
	storeDir := flag.String("cache", "", "资源存储目录（存储，不是缓存）：落在 /data/adb/<id>/http，root 独占、重建不丢。必填")
	domains := flag.String("domains", "", "受管域名清单（逗号分隔），真源是 config.conf 的 GHRP_DOMAINS")
	archiveDomains := flag.String("archive", "", "归档域清单（逗号分隔），真源是 config.conf 的 DOM_ARCHIVE：这些域请求若被 3xx 弹到别的主机，判该边缘不服务归档并换边")
	utcOffset := flag.Int("utcoffset", -1, "日志时间的本地时区偏移（秒，东八区=28800）；-1 表示沿用 time.Local")
	flag.Parse()

	// Android 没有 /etc/localtime，/system/usr/share/zoneinfo 下只有打包的 tzdata 单文件，
	// 没有 Asia/Shanghai 这类 IANA 条目；本二进制是 GOOS=linux 交叉编译，Go 的 time.Local
	// 初始化两条来源都走不通，一律回落 UTC，日志比 busybox date 早 8 小时，排错时会把刚写的
	// 日志读成没写。启动脚本用 date +%z 把系统当前偏移算成秒传进来，直接换掉 Local。
	if *utcOffset != -1 {
		time.Local = time.FixedZone("LOCAL", *utcOffset)
	}

	// 受管域清单只认 -domains：config.conf 的 GHRP_DOMAINS 是唯一真源，启动脚本原样传进来。
	// 二进制里不再抄一份，所以这里为空就是调用方漏传，直接拒绝启动而不是悄悄用默认表。
	// 例外：-init 只生成/读取 CA 并打印指纹（cacert.sh 用它装配系统证书库），全程不碰域清单，
	// 对它是必需参数就会把证书装配打死——v5.3.2 现场就是每次 -init 都 FATAL，系统库一张都没装进。
	managedDomains := splitList(*domains)
	if len(managedDomains) == 0 && !*initOnly {
		fatal("缺少 -domains：受管域清单的真源是 config.conf 的 GHRP_DOMAINS，必须由启动脚本传入")
	}

	certDir = *caDir
	caFile = filepath.Join(certDir, "ca.crt")
	keyFile = filepath.Join(certDir, "ca.key")
	upALPN = splitList(*alpn)
	frontMap = parseFront(*ffront)
	mirrorMap = parseMirror(*fmirror)
	// 归档域（-archive，真源 config.conf 的 DOM_ARCHIVE）：这些域的请求只认「本域直接出字节」。
	// 现场（2026-12-21 真重启后）：系统 DNS 给 codeload 的 20.x 共享前置对归档路径一律
	// 301→github.com→404，而竞速偏偏选它（0.2s 比真边缘 0.78s 快），前台点 Download ZIP
	// 就落到 404。所以请求期必须把「3xx 弹到别的主机」当成该边缘不服务归档，换边重放。
	archiveSet = map[string]bool{}
	for _, h := range splitList(*archiveDomains) {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			archiveSet[h] = true
		}
	}
	socksAdr = strings.TrimSpace(*fsocks)

	// 自检口：把受管域的权威候选表打印出来，用于核对「族 × 段」有没有落进二进制。
	// 判据要求可自证（§14），所以不靠 strings 猜，直接问进程。
	//
	// 输出是两段式，不是「每域一行各抄一份」：
	//   F\t<族>\t<该族地址，逗号分隔>     族只写一次
	//   D\t<域>\t<族>                    域只写归属
	// 旧格式 35 个域写了 264 个 (域,IP) 对、去重只有 24 个地址，同一份地址抄了 11 遍；
	// 抄的时候还按语法定角色，把 pages 的 .153 灌进内容域，整族 502。
	if *showTable {
		// 否则打印出来的是“还没起床”的空表，自证会失真。
		tp := &proxy{}
		tp.ensureMeta(context.Background())
		famIP := map[string][]string{}
		var famOrder []string
		for _, h := range managedDomains {
			f := metaFamily(h)
			if _, ok := famIP[f]; !ok {
				// 同族共用一份候选：拿族里第一个域算一次即可，后面同族域不再重复算。
				famIP[f] = tp.candidates(h)
				famOrder = append(famOrder, f)
			}
		}
		for _, f := range famOrder {
			fmt.Printf("F\t%s\t%s\n", f, strings.Join(famIP[f], ","))
		}
		for _, h := range managedDomains {
			fmt.Printf("D\t%s\t%s\n", h, metaFamily(h))
		}
		return
	}

	if *logFile != "" {
		if err := os.MkdirAll(filepath.Dir(*logFile), 0o755); err == nil {
			log.SetOutput(newRotLog(*logFile, 8<<20))
		}
	}
	log.SetFlags(log.LstdFlags)

	// 单实例在「做任何事之前」定下来：抢不到运行权就结束旧实例接管，见 acquireRunLock。
	// 放在日志初始化之后，是因为接管动作要留下可读的一行；放在建 proxy / 起 goroutine
	// 之前，是为了让第二个实例连一个监听都来不及建。
	var runLock *os.File
	if lp := strings.TrimSpace(*pidLock); lp != "" && !*initOnly {
		l, err := acquireRunLock(lp)
		if err != nil {
			log.Printf("单实例：%v", err)
			fmt.Fprintf(os.Stderr, "单实例：%v\n", err)
			os.Exit(1)
		}
		runLock = l
		defer runLock.Close()
	}

	p := &proxy{allowed: splitList(*allow), managed: splitList(*domains), seed: splitList(*seed), direct: splitList(*fdirect), cliHint: parseHint(*hint), mirrorOK: parseMirrorHint(*hint), hintPath: strings.TrimSpace(*hintFile), edgePath: strings.TrimSpace(*edgeFail), scanPath: strings.TrimSpace(*scanState), cacheRoot: strings.TrimSpace(*storeDir),
		certs: map[string]*tls.Certificate{}, resCache: map[string]resEntry{}, pref: map[string]string{}, edges: map[string]*edgeState{}, verified: map[string]time.Time{}, lease: map[string]time.Time{}}
	// 扫描层要在降权之前建好（补扫时读状态目录是 root 权限），但扫描本身在后台线程跑。
	p.scan = newScanIndex()
	p.kickAt = map[string]time.Time{}
	if err := p.loadCA(); err != nil {
		fatal("CA 初始化失败: %v", err)
	}
	// 出站校验用的根池必须在 -probe / -roots / 服务三个入口之前就装好，
	// 否则 -probe 拿空池去验上游证书，必然报 unknown authority。
	p.roots = loadRoots(filepath.Join(certDir, "store"))
	p.rootsN = len(p.roots.Subjects())
	if *initOnly {
		// CA_HASH_NAME 是脚本与二进制的唯一契约：post-fs-data.sh 按这一行拿系统库文件名。
		// 缺了这行，脚本在解析处直接 abort，整条系统库挂载一次都不会执行（v5.0.9 现场事故）。
		// 改键名必须同步改 post-fs-data.sh，tools\check.local.ps1 有断言守着。
		fmt.Printf("CA=%s\nKEY=%s\nSUBJECT=%s\nNOTAFTER=%s\nCA_HASH_NAME=%s\n",
			caFile, keyFile, p.caCert.Subject.CommonName, p.caCert.NotAfter.Format("2006-01-02"), certHashName(p.caCert))
		return
	}
	if *showRoots {
		fmt.Printf("ROOTS=%d\n", len(p.roots.Subjects()))
		return
	}
	if *probeHost != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		c, ip, err := p.dialUpstream(ctx, *probeHost)
		if err != nil {
			fmt.Printf("PROBE=FAIL %s %v\n", *probeHost, err)
			os.Exit(1)
		}
		cs := c.(*tls.Conn).ConnectionState()
		fmt.Printf("PROBE=OK %s ip=%s tls=%d\n", *probeHost, ip, cs.Version)
		c.Close()
		return
	}
	if *hint != "" {
		log.Printf("hint 载入 %d 个域名", len(p.cliHint))
		if len(p.mirrorOK) > 0 {
			log.Printf("镜像候选载入 %d 个域（池内实测已通，未通则回落直连）", len(p.mirrorOK))
		}
	}
	p.ups = map[string]*http.Transport{}
	// 坏边缘表要在降权之前载入：root 阶段读得到 /data/adb 与 /data/local/tmp，
	// 载入后统一把落盘文件放开到可写，否则降权到 uid 2000 之后 append 会 EACCES，
	// 落盘就变成「只读一次、之后永不更新」的空架。
	p.loadEdgeFail()
	// 扫描结果也在降权之前读回：重启只是重启，上一轮验过的 (域,IP) 名单必须还在，
	// 读回来之后 scanAllLoop 会跳过这些域，不再把开机后的几十秒链路拿去全量重扫。
	// 只有「第一次装模块」（盘上没有文件）才走全量扫描，这正是应有的口径。
	p.loadScanState()
	// 冷启时不载入就等于把整个大段候选面归零。
	// 监听必须在降权之前：443 是特权端口，降到 uid 2000 后再 bind 会 EPERM。
	// 现役进程实测口径就是「root 先绑 443，再降权，然后 CapEff=0 只做转发」。
	// 权威段必须在监听之前从本机副本装好：候选面全靠它，晚一步就是「开机几十秒 502 空窗」。
	// 这里只读本机文件（毫秒级、不走网络）；网络刷新仍放监听之后的后台。
	p.loadMetaLocal()
	// 开机竞态：lo 上的 ::1 是内核在启动过程中挂上去的，而 ghrp 由 service.sh 拉起时
	// 可能比它更早。2026-12-23 20:52 真重启现场就是这一瞬间：
	//   `FATAL IPv6 回环监听失败: listen tcp6 [::1]:443: bind: cannot assign requested address`
	// （日志时间戳还是未对时的 1971/07/09）。进程当场退出 → 443 无人监听 →
	// service.sh 摘掉 443 接管 → 整站回落系统基线，用户看到的就是「开机后 GitHub 全打不开」。
	// 这里只做一件事：等内核把 ::1 准备好（有界，见 loopback6Wait），等不到仍按原口径 fatal。
	// 不静默降级成只绑 v4：hosts 已把受管域同时指到 127.0.0.1 与 ::1，缺 v6 监听等于
	// 一半请求打空，而那种「只有一半坏」的故障比启动失败更难查。
	if err := waitLoopback6(); err != nil {
		fatal("IPv6 回环地址 ::1 在 %s 内不可用（hosts 已把受管域指到 ::1）: %v", loopback6Wait, err)
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		fatal("监听失败: %v", err)
	}
	// 权威段（官方优先、镜像兜底、12h）：必须等 443 起来之后再拉——受管域在 hosts 里
	// 指向 127.0.0.1，拉取本身要经本进程自己的反代出站，监听未起时拉必然失败。
	// 放后台：两源各 10s 上限，不许挡住首屏。
	go p.ensureMeta(context.Background())
	// 双栈监听：受管域在 hosts 里同时指向 127.0.0.1 与 ::1。火狐的 AAAA 查询拿的是真实
	// IPv6（2606:50c0::），只监听 IPv4 时浏览器按 Happy Eyeballs 会挑那条 IPv6 裸连
	// Fastly——绕过反代、绕开坏边缘保护，实测 raw 走 v6 要 3.84s，资源域整页转圈十几秒。
	// IPv6 回环必须一起接住；绑不上直接 fatal：hosts 已经指了 ::1，缺这个监听等于把
	// 一半请求打空，静默降级比启动失败更难查。
	_port := ""
	if _, pt, e := net.SplitHostPort(*addr); e == nil {
		_port = pt
	} else {
		fatal("监听地址解析失败（-addr 需要 host:port 形式）: %v", e)
	}
	ln6, err6 := net.Listen("tcp6", net.JoinHostPort("::1", _port))
	if err6 != nil {
		fatal("IPv6 回环监听失败（hosts 已把受管域指到 ::1，缺它会整片连不上）: %v", err6)
	}
	// 降权：CA 私钥是 0600、只有 root 能读，所以必须放在 loadCA 之后；
	// 端口已绑好，此后出站与转发都在 uid 2000 下跑。
	// -init / -probe / -roots 三个自检口在脚本里以 root 跑，不降权。
	if err := demote(*uidFlag); err != nil {
		fatal("降权失败: %v", err)
	}
	// 资源存储目录必须由启动脚本以 root 建好并交给降权用户（0700、属主 2000），
	// 这里只做可用性自证：拿不到就当场起不来，绝不静默回落到 tmp 缓存盘。
	// 口径：这份字节是存储不是缓存 —— 跨重启、跨客户端共用，清掉就得重下一遍。
	if err := p.checkStoreDir(); err != nil {
		fatal("%v", err)
	}
	ch := make(chan net.Conn, 64)
	go p.acceptLoop(ln, ch, *pass)
	go p.acceptLoop(ln6, ch, *pass)
	// 两条后台扫描线（对应 FastGithub 的两个 HostedService）：
	// 全量扫描先跑一轮再按 2h 间隔；结果复扫每 1min 只复扫已可用集合。
	sctx, scancel := context.WithCancel(context.Background())
	defer scancel()
	// 扫描面只含「走真实 GitHub 边缘」的域。镜像映射的下载域不碰 GitHub 边缘，
	// 照扫只会每次握手失败被判死、刷「全部候选失败」，扫描线白跑、日志全是噪声。
	scanDoms := make([]string, 0, len(managedDomains))
	for _, h := range managedDomains {
		if mirrorFor(h) != "" {
			continue
		}
		scanDoms = append(scanDoms, h)
	}
	// 扫描有三个触发点，没有高频周期任务：
	//   ① 启动时跑一次 scanAll —— 盘上有名单就整域跳过（scanFresh），
	//      所以它等价于「只有第一次装模块才全量扫」；
	//   ② 请求侧实测 —— dialUpstreamRace 每建连都真握手计时，已知好 IP 偏慢或
	//      超时就 dropPref 并在后台 kickScan 重测该域（对应「操作 GitHub 时瞬时探测」）；
	//   ③ 每 scanProbeEvery(1h) 一次体检 —— 只验每域当前在用的第 1 组 4 条。
	// 删掉 1min 结果复扫和 2h 全量循环的原因：单条探测要付完整 TLS 握手、证书链
	// 4–6KB，一组 140 条约 0.84MB；1 分钟一组就是 50MB/小时，纯后台把移动流量吃光。
	// ③ 的代价是 14 域 × 4 条约 336KB/小时 ≈ 8MB/天，用作「长期不访问的域」的兜底。
	go p.scanAll(sctx, scanDoms)
	go p.scanResultLoop(sctx)
	// 快照热重载：哨兵重写 -hintfile 后这里 20s 内原地换池，不 kill 进程、不断在途连接。
	if p.hintPath != "" {
		go p.watchHint(p.hintPath, 20*time.Second)
	}
	// 链路切换（WiFi↔蜂窝）：旧的选路记忆一律作废，见 watchLink 注释。
	// 链路切换的检测间隔：原来是 2s，等于切网后最多 2 秒仍在用旧网的选路记忆。
	// 2026-12-21 01:42 互切实测：切到蜂窝首枪 1.22s、切回 WiFi 有一枪顶到 5.0s（-m 5 打满），
	// 期间全是 200 但明显卡顿。linkSig 只读内核网卡表（不 spawn 进程），500ms 一次成本可忽略。
	go p.watchLink(scanDoms, 500*time.Millisecond)
	// TLSConfig 这里不参与握手（握手在 handleConn 里用逐 SNI 的叶子证书自己做），
	// 它的唯一作用是让 http.Server.Serve 注册内置 HTTP/2：Go 的 setupHTTP2_Serve 只在
	// 「TLSConfig 非空且 NextProtos 含 h2」时才挂上 h2 handler；挂上之后，ALPN 协商到 h2 的连接
	// 会自动走 h2，没协商到的仍是 h1，两条都能用。
	// 为什么必须上 h2：主页首屏 99 个 githubassets 资源，h1 下浏览器对单域只有 6 路并发，
	// 每资源实测 1.6s → 首屏 20s 以上；h2 把并发折进同一连接，首屏由最慢那条决定。
	srv := &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         &tls.Config{NextProtos: []string{"h2", "http/1.1"}},
	}
	log.Printf("ghrp 启动：监听 %s + %s（双栈），允许后缀 %v，CA 到期 %s", *addr, ln6.Addr(), p.allowed, p.caCert.NotAfter.Format("2006-01-02"))
	if err := srv.Serve(&chanListener{ch: ch, addr: ln.Addr()}); err != nil {
		fatal("服务退出: %v", err)
	}
}

// ---------- 监听与 SNI 分流 ----------

type chanListener struct {
	ch   chan net.Conn
	addr net.Addr
}

func (l *chanListener) Accept() (net.Conn, error) {
	c, ok := <-l.ch
	if !ok {
		return nil, errors.New("closed")
	}
	return c, nil
}
func (l *chanListener) Close() error   { return nil }
func (l *chanListener) Addr() net.Addr { return l.addr }

type prefixConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixConn) Read(b []byte) (int, error) { return c.r.Read(b) }

func (p *proxy) acceptLoop(ln net.Listener, ch chan net.Conn, passthru bool) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go p.handleConn(c, ch, passthru)
	}
}

func (p *proxy) handleConn(raw net.Conn, ch chan net.Conn, passthru bool) {
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	hello, sni, err := readHello(raw)
	if err != nil || sni == "" {
		raw.Close()
		return
	}
	if !p.isAllowed(sni) {
		if passthru {
			p.rawPassthrough(raw, hello, sni)
		} else {
			raw.Close()
		}
		return
	}
	cert, err := p.leafFor(sni)
	if err != nil {
		log.Printf("签发叶子失败 %s: %v", sni, err)
		raw.Close()
		return
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}
	pc := &prefixConn{Conn: raw, r: io.MultiReader(bytes.NewReader(hello), raw)}
	tc := tls.Server(pc, cfg)
	if err := tc.Handshake(); err != nil {
		// 浏览器拒证时会在 TLS 层回 alert（unknown_ca / bad_certificate / certificate_expired
		// / access_denied ...），Go 会把它渲染成 "remote error: tls: ..."。
		// 这一行曾静默 return，导致「浏览器为什么拒我们的证书」长期没有任何现场证据，
		// 只能靠反推系统库/扩展去猜。任何握手失败都必须留痕，否则等于把唯一的判据扔掉。
		log.Printf("客户端握手失败 %s: %v", sni, err)
		raw.Close()
		return
	}
	_ = tc.SetDeadline(time.Time{})
	ch <- tc
}

func (p *proxy) rawPassthrough(raw net.Conn, hello []byte, sni string) {
	defer raw.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	up, err := dialTarget(ctx, sni, "443")
	if err != nil {
		return
	}
	defer up.Close()
	if _, err := up.Write(hello); err != nil {
		return
	}
	go func() { io.Copy(up, raw); up.Close() }()
	io.Copy(raw, up)
}

func (p *proxy) isAllowed(host string) bool {
	host = strings.ToLower(host)
	for _, s := range p.allowed {
		if host == s || strings.HasSuffix(host, "."+s) {
			return true
		}
	}
	return false
}

// readHello 读到完整 ClientHello 并取出 SNI（返回已读字节，供后续复用）。
func readHello(c net.Conn) ([]byte, string, error) {
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 1024)
	for len(buf) < 16384 {
		n, err := c.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if sni, ok := parseSNI(buf); ok {
				return buf, sni, nil
			}
		}
		if err != nil {
			return buf, "", err
		}
	}
	return buf, "", errors.New("ClientHello 过大或缺少 SNI")
}

func parseSNI(b []byte) (string, bool) {
	if len(b) < 5 || b[0] != 0x16 {
		return "", false
	}
	recLen := int(b[3])<<8 | int(b[4])
	if len(b) < 5+recLen {
		return "", false
	}
	h := b[5 : 5+recLen]
	if len(h) < 4 || h[0] != 1 {
		return "", false
	}
	hsLen := int(h[1])<<16 | int(h[2])<<8 | int(h[3])
	if len(h) < 4+hsLen {
		return "", false
	}
	body := h[4 : 4+hsLen]
	if len(body) < 34 {
		return "", false
	}
	i := 34
	if i >= len(body) {
		return "", false
	}
	sidLen := int(body[i])
	i += 1 + sidLen
	if i+2 > len(body) {
		return "", false
	}
	csLen := int(body[i])<<8 | int(body[i+1])
	i += 2 + csLen
	if i >= len(body) {
		return "", false
	}
	compLen := int(body[i])
	i += 1 + compLen
	if i+2 > len(body) {
		return "", false
	}
	extLen := int(body[i])<<8 | int(body[i+1])
	i += 2
	end := i + extLen
	if end > len(body) {
		end = len(body)
	}
	for i+4 <= end {
		et := int(body[i])<<8 | int(body[i+1])
		el := int(body[i+2])<<8 | int(body[i+3])
		i += 4
		if i+el > end {
			break
		}
		if et == 0 && el >= 3 {
			d := body[i : i+el]
			nl := int(d[3])<<8 | int(d[4])
			if 5+nl <= len(d) {
				return string(d[5 : 5+nl]), true
			}
		}
		i += el
	}
	return "", false
}

// ---------- CA 与叶子证书 ----------

// loadRoots 装出站校验用的根池。
//
// 为什么要读 ca/store，而不是只靠 x509.SystemCertPool：
// Android 上没有 /etc/ssl/certs 这套路径，Go（CGO 关闭）拿到的系统池是空的——
// 实测同一个二进制在设备上 ROOTS=0，上游一律报 unknown authority；
// 而模块已把 /system/etc/security/cacerts 拷进 ca/store（现役二进制 -roots 报 ROOTS=146）。
// 所以这里两路合并：先取系统池（Windows 等平台有），再逐个吃 store 里的证书文件；
// 同一份根池给 -roots / -probe / 服务三个入口用，三处口径不许分叉。
// loadRoots 装出站校验用的根池：系统根 + store 目录里的证书，但**排除模块自己的 CA**。
//
// 为什么必须排除（2026-12-21 00:20 现场）：ca/store 这个目录同时干了两件事——
//  ① 被 bind 挂到系统证书库，让「浏览器 → 本模块」这一段信任模块 CA；
//  ② 被这里读成「本模块 → GitHub 上游」的信任根。
// 一个目录、两个方向、信任级别完全相反。模块 CA 的私钥就躺在本机（ca.key），
// 任何拿到它的人都能签出「看起来是 GitHub」的证书；而实测里它确实在 store 的
// 146 张中占了一席（ca.crt 与 store/1d4dddea.0 的 sha256 完全相同）。于是上游
// 校验等于对伪造证书敞开，现场表现就是用户说的「页面显示 OK / 整页崩掉」。
//
// 实现上只跳过「文件名等于模块 CA 那个 hash」的这一个文件，其余证书仍走
// AppendCertsFromPEM 原路径——上一版把循环改写成逐块 PEM 解析，结果把系统根
// 一起读丢了，上游立刻报 unknown authority、整池判死（现场 00:20 全 502）。
// 能少动就少动：这里要的只是「少信任一张」，不是「自己重写证书加载」。
func loadRoots(storeDir string) *x509.CertPool {
	pool, _ := x509.SystemCertPool()
	if pool == nil {
		pool = x509.NewCertPool()
	}
	self := ""
	if b, err := os.ReadFile(filepath.Join(filepath.Dir(storeDir), "hash")); err == nil {
		self = strings.TrimSpace(string(b))
	}
	ents, err := os.ReadDir(storeDir)
	if err != nil {
		return pool
	}
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		// hash 文件里存的是 subject_hash_old（如 1d4dddea），store 里的文件名是
		// 「该 hash + .0」。两边都去掉 .0 再比，避免两个来源的写法差异漏判。
		if self != "" && strings.TrimSuffix(e.Name(), ".0") == strings.TrimSuffix(self, ".0") {
			continue
		}
		b, rerr := os.ReadFile(filepath.Join(storeDir, e.Name()))
		if rerr != nil {
			continue
		}
		// Android 的 cacerts 是 PEM（带 "# Issuer:" 注释头）；个别环境给 DER，两条都收。
		if pool.AppendCertsFromPEM(b) {
			continue
		}
		if c, perr := x509.ParseCertificate(b); perr == nil {
			pool.AddCert(c)
		}
	}
	return pool
}

// certHashName 返回 Android 系统证书库认的文件名（<subject_hash_old>.0）。
// 口径不是"整张证书的 MD5"，而是 OpenSSL -subject_hash_old：
// MD5(DER 编码的 Subject) 前 4 字节按小端拼成 uint32，再补足 8 位小写十六进制。
// 两个开源实现互证（zchee/mitmproxy-go internal/magisk/magisk.go、
// enowdev/antares internal/intercept/trust.go），算法一致。
// 现存 ab6d7867.0 与 `openssl x509 -subject_hash_old` 输出一致，可作回归基准。
func certHashName(c *x509.Certificate) string {
	d := md5.Sum(c.RawSubject)
	v := uint32(d[0]) | uint32(d[1])<<8 | uint32(d[2])<<16 | uint32(d[3])<<24
	return fmt.Sprintf("%08x.0", v)
}

func (p *proxy) loadCA() error {
	if err := os.MkdirAll(certDir, 0o755); err != nil {
		return err
	}
	if b, err := os.ReadFile(caFile); err == nil {
		kb, kerr := os.ReadFile(keyFile)
		if kerr == nil {
			cb, _ := pem.Decode(b)
			kb2, _ := pem.Decode(kb)
			if cb != nil && kb2 != nil {
				cert, err := x509.ParseCertificate(cb.Bytes)
				if err == nil {
					k, err := x509.ParseECPrivateKey(kb2.Bytes)
					if err == nil {
						p.caCert, p.caKey = cert, k
						leafKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
						return nil
					}
				}
			}
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "github-sni-bypass Local Root"},
		NotBefore:             certEpochBegin,
		NotAfter:              certEpochEnd,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	cert, _ := x509.ParseCertificate(der)
	p.caCert, p.caKey = cert, key
	leafKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return err
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	return os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
}

// 证书有效期必须与该设备此刻的时钟无关。
//
// 根因（2026-12-21 22:16 现场，本机可查）：自签 CA 与叶子原来都写
// `NotBefore: time.Now().Add(-time.Hour)`。开机早期 NTP 还没同步，系统时间是
// 1971-07-06，于是那时生成的证书 NotBefore 落在 1971；反过来在时钟正常时
// 生成（比如热重启时是 2026-12-21）NotBefore 就落在 2026。设备一旦重启、时钟
// 回退到 1971，浏览器对叶子证书做链验证会判 `certificate is not yet valid`，
// 握手失败 → 页面 HTML 到了但 CSS/JS 全挂 → 整页白屏；等 NTP 把时间拉回正确值，
// 刷新几次又好了。用户原话「打开是白屏，刷新几次就正常」，正是这个时间窗。
// 实测证据：本次开机生成的 ca.crt，NotBefore = 1971-07-06 03:06:21 UTC。
//
// 自签根只服务本机，不需要「现在才生效」这层语义；窗口开到 1970→2100，
// 任何可能的设备时钟（含未同步的 1971）都落在有效区间内，白屏的时间窗被消除。
var (
	certEpochBegin = time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC)
	certEpochEnd   = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
)

func (p *proxy) leafFor(sni string) (*tls.Certificate, error) {
	p.certMu.Lock()
	defer p.certMu.Unlock()
	if c, ok := p.certs[sni]; ok {
		return c, nil
	}
	if leafKey == nil {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		leafKey = k
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: sni},
		DNSNames:     []string{sni},
		NotBefore:    certEpochBegin,
		NotAfter:     certEpochEnd,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, p.caCert, &leafKey.PublicKey, p.caKey)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: leafKey}
	p.certs[sni] = c
	return c, nil
}

// ---------- 上游选路 ----------

// hosts 已把受管域指向 127.0.0.1，系统解析拿不到真实 IP 时，绕过 hosts 直接问外部 DNS。
// resolve 是请求路径唯一的候选来源，只查扫描表（对应 FastGithub GithubRequestResolver
// → GithubScanService.FindFastAddress）。请求路径从此不再做任何现场探测。
// 唯一的例外是冷启动：该域还没扫过一轮时回落到 poolFor 模板池，避免首次开机全站不可用；
// 一旦扫过（含扫完整族但全不可用），就只返回表里的结果，空即空，由 dialUpstream 秒级失败
// 并唤醒后台补扫——不许把 36 条盲试重新算进浏览器等待时间。
func (p *proxy) resolve(host string) []string {
	// 候选面按「降级不剔除」给：先放扫描表本轮验活的（前排），再把池子里其余候选接在后面。
	// 旧实现只给 fastList 的 3 条活位，判死的地址连候选都进不去——于是
	// ①「越早判死越沉底」的排序无从生效；②池子越用越小（现场日志 `全部候选失败（1 个）`）；
	// ③地址后来恢复了也没有机会被重测回前排。垫后的地址只会在前排全失败时被试到，
	// 总数封顶到一轮竞速能试完的量（raceN × raceWaves），不会退化成「现场盲试全族」。
	// 前排给全部实测可用的边缘（最多 scanKeepPerHost 条 = 3 组 × 4 条），
	// 竞速按 4 条一组串行推进：第 1 组全败换第 2 组，再败换第 3 组。
	// 旧实现只取 3 条，后面全是未实测的池子候选，一旦这 3 条在当刻全慢，
	// 就只能盲试池子——这正是「组」形同虚设的原因。
	live := p.scan.fastList(host, scanKeepPerHost)
	pool := p.poolFor(host)
	seen := make(map[string]bool, len(live)+len(pool))
	out := make([]string, 0, len(live)+len(pool))
	add := func(ip string) {
		ip = strings.TrimSpace(ip)
		if ip == "" || seen[ip] {
			return
		}
		seen[ip] = true
		out = append(out, ip)
	}
	for _, ip := range live {
		add(ip)
	}
	for _, ip := range pool {
		add(ip)
	}
	if lim := raceN * raceWaves; len(out) > lim {
		out = out[:lim]
	}
	return out
}

// poolFor 是候选池的唯一来源：hint 本轮实测 > 内置段族 > seed > 系统解析。
// 只允许扫描层与冷启动引导期调用；请求路径直接用它就会退化成「现场盲试 36 条」。
func (p *proxy) poolFor(host string) []string {
	p.resMu.Lock()
	if e, ok := p.resCache[host]; ok && time.Now().Before(e.exp) {
		ips := append([]string{}, e.ips...)
		p.resMu.Unlock()
		return ips
	}
	p.resMu.Unlock()

	// 归档域只认「本轮实测过的池」，不掺内置段族与系统解析的候选。
	// 现场（2026-12-21 真重启后）：池里 140.82.x.9 直连归档 200 + 4,525,570B 真 gzip，
	// 但竞速把 4.208.26.197 / 48.204.201.5 这类握手更快的 Azure 边缘排到第一，它们对
	// 归档路径一律 301→github.com→404；请求期收口只能一次次换边再 502。
	// 归档域的判据必须是「对归档路径出字节」，而这只由扫描线验证过——
	// 把没验过的地址塞进竞速，等于让快的坏边缘挤掉慢的好边缘。
	if archiveSet[strings.ToLower(hostOnly(host))] {
		if ips := p.hintFor(host); len(ips) > 0 {
			return append([]string{}, ips...)
		}
		return nil
	}

	// Fastly 族（资源域 / 静态域）有实测池时只认实测池，不掺内置段族与系统解析。
	// 与归档域同一条理由：这些域的「活」必须由对本域资源路径真出内容证明（证书自证 + 非空壳），
	// 而内置段族里大量 Azure 共享前置对它们回 200 + "OK"，握手 200ms、比真边缘快一个量级，
	// 竞速必然先把首波给空壳，请求期只能一次次判空壳换边（现场 2026-12-21 17:51–17:52：
	// gist.githubusercontent.com 连打 5 枪全是 502，日志里全是「换边缘后仍是空壳 OK」）。
	// 池为空时保持原逻辑（内置族兜底仍在），避免把没测过池的域直接打成无候选。
	// host 参数可能带端口（"gist.githubusercontent.com:443"），族判定必须用裸域。
	// 现场（2026-12-21 18:14）：isFastlyFamily 直接拿 host 精确匹配，带端口时整个分支
	// 被跳过，gist 一路落回内置段族候选（20.x/4.x Azure 前置，对本前端只回 200+"OK"），
	// 池子里明明写着四条 185.199.x 也没用——竞速永远先给空壳。
	_fastly := isFastlyFamily(hostOnly(host))
	if _fastly {
		if ips := p.hintFor(host); len(ips) > 0 {
			return append([]string{}, ips...)
		}
	}

	seen := map[string]bool{}
	var out []string
	add := func(ip string) {
		ip = strings.TrimSpace(ip)
		if ip == "" || seen[ip] {
			return
		}
		seen[ip] = true
		out = append(out, ip)
	}
	// 首波顺序仍要看：竞速首波取前 raceN 条，谁进首波决定首撞耗时，但不再决定生死
	// （首波全死时还有第二波；旧串行口径才是前几条死位就把整域判死）。
	// Fastly 族（资源域/静态域）v4 呈间歇可用、v6 为稳态活位：两者都进首波，各占一半。
	// 因此这两族「内置 v6 家族起头、hint 后置」，其余域维持「hint（本轮实测）优先」。
	if !_fastly {
		for _, ip := range p.hintFor(host) {
			add(ip)
		}
	}
	for _, ip := range p.candidates(host) {
		add(ip)
	}
	if _fastly {
		for _, ip := range p.hintFor(host) {
			add(ip)
		}
	}
	if isGitHubWeb(hostOnly(host)) {
		for _, ip := range p.seed {
			add(ip)
		}
	}
	// 这里曾经加过「同族借用」（本域候选不足 12 条时从 api/codeload/gist 等同族域借
	// 实测可用 IP）。2026-12-21 00:34 现场证伪并已撤除：
	// 借来的地址里混着 20.87.245.2 这类只签 *.githubusercontent.com 的边缘，
	// 拿它去连 github.com，握手被 x509 直接拒掉，一轮之内把 github.com 的候选面
	// 全打空——加借用之前（00:29）主页第 2、3 次都是 200，加了之后主页与全部子页 502。
	// 结论：GitHub 的「同族」在证书层面并不通用，靠域名后缀推不出来，
	// 只有一条边缘真的对某个域握过手，才算这个域的候选。候选面就按每域自己的
	// 实测结果来，不再跨域借。
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	// 资源族共用候选面：同一 CDN 家族（后两段相同）里已有实测活位的兄弟域，
	// 把它的地址当「待测候选」给本域。只作候选——本域照样按自己的 SNI 与证书真握手，
	// 通不过就只是失败一条，绝不进本域可用集（判据一点没放宽）。
	// 适用范围只到证书为通配的资源族（*.githubassets.com / *.githubusercontent.com）：
	// github.com 系是单域证书，跨 host 借用在 2026-12-21 00:34 已被现场证伪。
	// 为什么需要它：opengraph.githubassets.com 的 DNS 只给 v4（185.199.10x.154，实测 8s 超时），
	// 能跑通的 2606:50c0::215 只出现在兄弟域的实测活位里，靠解析永远拿不到。
	for _, ip := range p.familyCandidates(host) {
		add(ip)
	}
	if ips, err := net.DefaultResolver.LookupIPAddr(ctx, host); err == nil {
		for _, a := range ips {
			if a.IP.To4() == nil {
				continue
			}
			s := a.IP.String()
			// hosts 已把受管域指向 127.0.0.1，必须排除，否则自环
			if s == "127.0.0.1" || s == "0.0.0.0" {
				continue
			}
			add(s)
		}
	}
	// 先过官方网段归属，再进缓存：缓存里必须是过滤后的结果，否则下一次命中缓存
	// 又会把被丢掉的假答案放回来（等于没过滤）。
	out = p.filterGitHub(out)
	p.resMu.Lock()
	p.resCache[host] = resEntry{ips: out, exp: time.Now().Add(resTTL)}
	p.resMu.Unlock()
	return out
}

// edgeKey 是选路状态的唯一键：(域, IP)。可用性属于二元组，不属于 IP 本身。
func edgeKey(host, ip string) string { return host + "|" + ip }

// edgeOf 取一条 (域,IP) 的实测状态，没有就返回零值。
func (p *proxy) edgeOf(host, ip string) edgeState {
	p.edgeMu.Lock()
	defer p.edgeMu.Unlock()
	if st, ok := p.edges[edgeKey(host, ip)]; ok && st != nil {
		return *st
	}
	return edgeState{}
}

// noteEdgeOK 记一次成功握手：写入该 (域,IP) 的实测耗时并清掉判死标记。
// ms<=0 表示只清判死、不改延迟记录。
func (p *proxy) noteEdgeOK(host, ip string, ms int64) {
	k := edgeKey(host, ip)
	now := time.Now()
	p.edgeMu.Lock()
	st := p.edges[k]
	if st == nil {
		st = &edgeState{}
		p.edges[k] = st
	}
	if ms > 0 {
		st.ms = ms
		st.exp = now.Add(latTTL)
	}
	st.deadAt = time.Time{}
	p.edgeMu.Unlock()
	p.noteLease(host, ip)
}

// leaseFresh 报告该 (域,IP) 的握手成功是否还在租约期内。
func (p *proxy) leaseFresh(host, ip string) bool {
	p.edgeMu.Lock()
	defer p.edgeMu.Unlock()
	t, ok := p.lease[edgeKey(host, ip)]
	return ok && time.Since(t) < edgeLease
}

// noteLease 记一次该 (域,IP) 的握手成功时刻（租约起点）。
func (p *proxy) noteLease(host, ip string) {
	if host == "" || ip == "" {
		return
	}
	p.edgeMu.Lock()
	if p.lease == nil {
		p.lease = map[string]time.Time{}
	}
	p.lease[edgeKey(host, ip)] = time.Now()
	p.edgeMu.Unlock()
}

// clearLease 作废租约：边缘被判死、偏慢或拨号失败时必须清，否则下一条连接
// 还会按「刚验证过」直接拨一条已经坏掉的链路。
func (p *proxy) clearLease(host, ip string) {
	p.edgeMu.Lock()
	delete(p.lease, edgeKey(host, ip))
	p.edgeMu.Unlock()
}

// noteEdgeSpeed 记一次「这条边缘实际把正文传完了」的吞吐（字节/秒，EWMA）。
// 只在大正文（≥ bpsMinBytes）且耗时可用时采信：小响应的耗时由 RTT 主导，
// 拿它算吞吐会把「RTT 低但一传大文件就掉速」的边缘评成好边缘。
// 这是选路唯一新增的实测维度，判据完全来自本进程真实转发的字节数，不额外发探针。
func (p *proxy) noteEdgeSpeed(host, ip string, n int64, d time.Duration) {
	if host == "" || ip == "" || n < bpsMinBytes || d <= 0 {
		return
	}
	v := n * int64(time.Second) / int64(d)
	if v <= 0 {
		return
	}
	k := edgeKey(host, ip)
	now := time.Now()
	p.edgeMu.Lock()
	st := p.edges[k]
	if st == nil {
		st = &edgeState{}
		p.edges[k] = st
	}
	// 0.5 的 EWMA：一条边缘的吞吐随时间/链路漂移（实测同一条 v6 边缘连用 5 次
	// 会从 190ms 退化到 3.5s），加权平均才能跟上漂移，又不会被单次抖动带偏。
	if st.bps > 0 {
		st.bps = (st.bps + v) / 2
	} else {
		st.bps = v
	}
	st.bpsAt = now
	p.edgeMu.Unlock()
}

// markEdgeSlow 把一条 (域,IP) 当场标成「劣化」：握手/首响应都正常，但正文传不动。
// 蜂窝现场（2026-12-20）10KB 资源传 12.7s≈0.8KB/s，而同轮其它请求 1MB/s 以上，
// 说明这条链路在传输阶段丢包重传——握手排名看不见它，只有吞吐样本能把它压到后面。
func (p *proxy) markEdgeSlow(host, ip string) {
	if host == "" || ip == "" {
		return
	}
	k := edgeKey(host, ip)
	p.edgeMu.Lock()
	st := p.edges[k]
	if st == nil {
		st = &edgeState{}
		p.edges[k] = st
	}
	st.bps = slowBps / 4
	st.bpsAt = time.Now()
	p.edgeMu.Unlock()
}

// resetEdgeSpeed 清空全部吞吐评分。链路一换（WiFi ↔ 蜂窝），吞吐的历史样本
// 就是另一条链路的结论，必须作废重测；握手耗时（ms）保留，它与链路相关性小。
func (p *proxy) resetEdgeSpeed() {
	p.edgeMu.Lock()
	for _, st := range p.edges {
		if st != nil {
			st.bps = 0
			st.bpsAt = time.Time{}
		}
	}
	p.edgeMu.Unlock()
}

// markEdgeDead 判死一条 (域,IP)，并落盘记住是哪个域用坏的。ttl<=0 用默认 ipFailTTL。
func (p *proxy) markEdgeDead(host, ip string, ttl time.Duration) {
	if ip == "" {
		return
	}
	// 换手期不记坏边缘：链路正在换，这时候的超时/重置证明不了边缘坏。
	// 现场（2026-12-21 17:30:17）：关 WiFi 后 3 秒，20.27.177.113 报
	// `timeout awaiting response headers` 被按满额降级 10 分钟，而它在新链路上
	// 4 秒后就是唯一能用的边缘（17:30:34 200/3.9s）——一次换手等于把自己手上
	// 唯一的好地址封了 10 分钟，之后每枪都「全部候选失败」。
	if p.linkSettling() {
		log.Printf("换手期失败不记坏边缘：%s @ %s（链路切换后 %.0fs 内）", ip, host, linkSettleWindow.Seconds())
		return
	}
	if ttl <= 0 {
		ttl = ipFailTTL
	}
	k := edgeKey(host, ip)
	now := time.Now()
	p.edgeMu.Lock()
	st := p.edges[k]
	if st == nil {
		st = &edgeState{}
		p.edges[k] = st
	}
	st.deadAt = now
	st.ttl = ttl
	p.edgeMu.Unlock()
	// 判死的边缘必须同时撤掉域级租约：租约的语义是「刚验证过、期内直接拨」，
	// 一条已被证死（空壳 / 协议级错误）的边缘留在租约里，后续请求会跳过竞速继续用它。
	// 现场（2026-12-21 17:52）：52.140.63.241 被判坏并写进 10 分钟失败表，
	// 紧接着三枪仍是「租约内直连」打它、回空壳 502——失败表在，租约把它盖住了。
	p.dropPref(host, ip)
	p.saveEdgeFail(host, ip, now, ttl)
}

// edgeFailTTL 按失败类型决定这条 (域,IP) 该记多久。
//
// 分界只有一句话：这次失败能不能证明「这条边缘坏」。
//   - 超时、被重置（RST）：证明不了。国内的 RST 是 SNI 阻断的签名，注入在好 IP 上
//     一样发生；00:34 现场 16 条 github.com 候选在一轮竞速里全被 RST，按满额记
//     直接把候选面清空，所有页面 502。
//   - 被拒、TLS 证书验不过、协议级错误：能证明。按满额记。
//     证书一类尤其要按满额：这正是用户要的「用证书做纯净 IP 筛选」——
//     能给出错误证书的边缘，本身就是被中间人插手的边缘，不配再进候选。
func edgeFailTTL(err error) time.Duration {
	if err == nil {
		return ipFailTTL
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return ipFailTTLSoft
	}
	s := err.Error()
	if strings.Contains(s, "deadline exceeded") || strings.Contains(s, "i/o timeout") ||
		strings.Contains(s, "timeout awaiting response headers") || strings.Contains(s, "context canceled") ||
		strings.Contains(s, "connection reset") || strings.Contains(s, "EOF") ||
		strings.Contains(s, "broken pipe") {
		return ipFailTTLSoft
	}
	return ipFailTTL
}

// purityFail 判断一次失败是不是「这条边缘给了不该给的东西」——证书对不上、
// 或者回了协议级坏应答。只有这类证据才配让一条边缘按满额出局。
//
// 为什么必须收窄（2026-12-21 00:34 现场）：竞速里每条候选失败都会调 markEdgeDead，
// 而这段蜂窝链路上 16 条 github.com 候选在同一轮里全部 `read: connection reset by peer`，
// 一轮就把候选面清空，主页与全部子页 502，且要等 10 分钟才解冻。
// 传输层失败的正确处理是「换下一条继续试」——竞速本身就在做这件事，
// 不需要额外给它记一笔十年账。
// purityFail 只在「对端证书本身证明这条 IP 不是本域的 GitHub 边缘」时成立。
//
// 根因（v5.9.6）：旧实现见 certificate 字样就判纯，把两类完全不同的错误混成一种：
// ① `x509: certificate is valid for X, not host`——对端真的不是本域边缘，该踢；
// ② `x509: certificate signed by unknown authority`——视根池是否完整而定（见下）；
// ③ `remote error: tls: bad certificate`——是客户端/服务端 alert，属于传输层噪声。
// ③ 被判死时，一条握手噪声就能把该域候选面整轮清空，现象就是「开机一阵能上一阵不能」。
//
// ②的处理依据实测：真 GitHub 边缘的叶子证书都能链到公共根（本进程根池 =
// SystemCertPool + ca/store 146 张），而现场被判 unknown authority 的那批
// （20.205.243.161 / 185.199.110.133 / 20.175.192.147 / 20.27.177.113 / 4.237.22.36）
// 同刻别的域正常，说明是这些 IP 的证书本身不可公共信任，正是「用证书筛纯净 IP」要踢的。
// 但只在根池确实完整（>=100 张）时才认这条，否则是我们自己没装好根，不能倒过来怪 IP。
func (p *proxy) purityFail(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	if strings.Contains(s, "x509") {
		for _, k := range []string{
			"certificate is valid for", // 只对别的域有效
			"certificate is not valid for",
			"cannot validate certificate for", // 不含该域
			"not valid for any host",          // 完全不含域名
		} {
			if strings.Contains(s, k) {
				return true
			}
		}
		if strings.Contains(s, "unknown authority") && p.rootsN >= 100 {
			return true
		}
	}
	// 「状态码=NNN」这类协议级判定（如 GitHub 的 400 Bad Request 页 / 返回 OK 的假边缘）：
	// 对端应答本身不是 GitHub 的内容，属于硬证据。
	return strings.Contains(s, "状态码") || strings.Contains(s, "协议级")
}

// edgeDead 判断某条 (域,IP) 是否还在判死期内。
func (p *proxy) edgeDead(host, ip string) bool {
	p.edgeMu.Lock()
	defer p.edgeMu.Unlock()
	st, ok := p.edges[edgeKey(host, ip)]
	if !ok || st == nil || st.deadAt.IsZero() {
		return false
	}
	ttl := st.ttl
	if ttl <= 0 {
		ttl = ipFailTTL
	}
	return time.Since(st.deadAt) < ttl
}

// edgeVerified / noteVerified：同一条 (域,IP) 的首响应验证在 latTTL 内只做一次。
// 页面并发时每个新连接都验一遍等于把成本倍增（实测 24 并发 4.85s、17 条 >3s）。
func (p *proxy) edgeVerified(host, ip string) bool {
	p.edgeMu.Lock()
	defer p.edgeMu.Unlock()
	t, ok := p.verified[edgeKey(host, ip)]
	return ok && time.Since(t) < latTTL
}

func (p *proxy) noteVerified(host, ip string) {
	p.edgeMu.Lock()
	defer p.edgeMu.Unlock()
	p.verified[edgeKey(host, ip)] = time.Now()
}

// loadEdgeFail 启动时把落盘的坏边缘表读回内存。过期条目直接丢弃。
// 为什么必须落盘：内存表随进程消失，而本模块启停/哨兵重建会反复重启 ghrp
// （实测日志 188 次启动），每次重启都从零开始重新踩同一批坏边缘，
// 前台表现就是页面一直在转圈、资源域偶发整片加载不出来。
// 落盘格式是 host\tip\t时间戳 —— 旧版只写 ip，重启后分不清是哪个域用坏的，
// 一条对 raw 可用的 IP 会被全域拉黑。
func (p *proxy) loadEdgeFail() {
	if p.edgePath == "" {
		return
	}
	b, err := os.ReadFile(p.edgePath)
	if err != nil {
		return
	}
	now := time.Now()
	n := 0
	p.edgeMu.Lock()
	for _, ln := range strings.Split(string(b), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		f := strings.SplitN(ln, "\t", 4)
		if len(f) < 3 || f[0] == "" || f[1] == "" {
			continue
		}
		ts, perr := strconv.ParseInt(f[2], 10, 64)
		if perr != nil {
			continue
		}
		// 第 4 列是这条判死自己的记忆秒数（没有则按满额），
		// 让「超时 60s / 硬失败 10min」的区分能跨重启保留。
		ttl := ipFailTTL
		if len(f) == 4 {
			if sec, terr := strconv.ParseInt(f[3], 10, 64); terr == nil && sec > 0 {
				ttl = time.Duration(sec) * time.Second
			}
		}
		t := time.Unix(ts, 0)
		if now.Sub(t) >= ttl {
			continue
		}
		k := edgeKey(f[0], f[1])
		st := p.edges[k]
		if st == nil {
			st = &edgeState{}
			p.edges[k] = st
		}
		if st.deadAt.IsZero() || t.After(st.deadAt) {
			st.deadAt = t
			st.ttl = ttl
		}
		n++
	}
	p.edgeMu.Unlock()
	if n > 0 {
		log.Printf("坏边缘表已从磁盘载入 %d 条（按域避让，重启后继续生效）", n)
	}
	p.rewriteEdgeFail()
}

// rewriteEdgeFail 用内存表整体重写落盘文件：只留未过期条目，控制体积。
func (p *proxy) rewriteEdgeFail() {
	if p.edgePath == "" {
		return
	}
	now := time.Now()
	var sb strings.Builder
	n := 0
	p.edgeMu.Lock()
	for k, st := range p.edges {
		if st == nil || st.deadAt.IsZero() {
			continue
		}
		ttl := st.ttl
		if ttl <= 0 {
			ttl = ipFailTTL
		}
		if now.Sub(st.deadAt) >= ttl {
			continue
		}
		host, ip, ok := strings.Cut(k, "|")
		if !ok || host == "" || ip == "" {
			continue
		}
		sb.WriteString(host)
		sb.WriteString("\t")
		sb.WriteString(ip)
		sb.WriteString("\t")
		sb.WriteString(strconv.FormatInt(st.deadAt.Unix(), 10))
		sb.WriteString("\t")
		sb.WriteString(strconv.FormatInt(int64(ttl/time.Second), 10))
		sb.WriteString("\n")
		n++
	}
	p.edgeMu.Unlock()
	if n == 0 {
		_ = os.Remove(p.edgePath)
		return
	}
	tmp := p.edgePath + ".tmp"
	if err := os.WriteFile(tmp, []byte(sb.String()), 0o644); err != nil {
		return
	}
	if err := os.Rename(tmp, p.edgePath); err != nil {
		return
	}
	// 放开写权限：文件在 root 阶段建立，而追加写在降权（uid 2000）之后，
	// 不放开的话 append 会 EACCES，坏边缘表就永远停在启动那一刻的旧内容。
	// 内容只是「域 + IP + 时间戳」，不含敏感信息，放在 /data/local/tmp 里可接受。
	_ = os.Chmod(p.edgePath, 0o666)
}

// saveEdgeFail 把一条新降级的 (域,IP) 追加落盘，每 64 条整体裁剪一次。
func (p *proxy) saveEdgeFail(host, ip string, t time.Time, ttl time.Duration) {
	if p.edgePath == "" || ip == "" || host == "" {
		return
	}
	if ttl <= 0 {
		ttl = ipFailTTL
	}
	f, err := os.OpenFile(p.edgePath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o666)
	if err != nil {
		// 权限被 root 阶段卡成 0644 时补一次 chmod 再重试，避免落盘静默停摆。
		if chErr := os.Chmod(p.edgePath, 0o666); chErr == nil {
			f, err = os.OpenFile(p.edgePath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o666)
		}
		if err != nil {
			return
		}
	}
	_, _ = f.WriteString(host + "\t" + ip + "\t" + strconv.FormatInt(t.Unix(), 10) + "\t" +
		strconv.FormatInt(int64(ttl/time.Second), 10) + "\n")
	_ = f.Close()
	p.edgeMu.Lock()
	p.edgeWrites++
	needTrim := p.edgeWrites%64 == 0
	p.edgeMu.Unlock()
	if needTrim {
		p.rewriteEdgeFail()
	}
}

func (p *proxy) forget(host string) {
	p.resMu.Lock()
	delete(p.resCache, host)
	p.resMu.Unlock()
}

// clearEdgeFailHost 撤掉一个域在判死表里的全部记录，返回撤掉的条数。
//
// 为什么必须撤（2026-12-21 21:46 现场，手机侧日志逐条可查）：链路对 GitHub 443 的一次
// 集中封锁里，16 条候选在 2 分 35 秒内被逐条判死、每条记满 10 分钟；封锁第 3 分钟就过去了，
// 而判死表还压着它们，池子归零 → 之后每一枪都「全部候选失败（16 个）」→ 整站 502，
// 要等一个从没被写进表的 IP 出现才恢复。用户看到的正是「上不了 GitHub，过一阵自己好了」。
//
// 撤表的依据不是「放宽判据」：单条 IP 在竞速里失败一次，仍然照原样判死、照原样记时长。
// 只有走到这一步（本域本轮全部候选都试过且全失败）才撤——那一刻「这条 IP 此刻不可用」
// 这个结论本身就是不可信的（封锁会把整段同时挂住），继续留着只会让池子自锁。
func (p *proxy) clearEdgeFailHost(host string) int {
	if host == "" {
		return 0
	}
	pre := host + "|"
	p.edgeMu.Lock()
	n := 0
	for k := range p.edges {
		if strings.HasPrefix(k, pre) {
			delete(p.edges, k)
			n++
		}
	}
	p.edgeMu.Unlock()
	if n == 0 || p.edgePath == "" {
		return n
	}
	// 落盘同步重写，否则重启后旧记录又被 loadEdgeFail 读回来压住新池。
	now := time.Now()
	var b strings.Builder
	p.edgeMu.Lock()
	for k, st := range p.edges {
		if st == nil || st.deadAt.IsZero() || st.ttl <= 0 {
			continue
		}
		if now.Sub(st.deadAt) >= st.ttl {
			continue
		}
		h, ip, ok := strings.Cut(k, "|")
		if !ok || h == "" || ip == "" {
			continue
		}
		b.WriteString(h + "\t" + ip + "\t" + strconv.FormatInt(st.deadAt.Unix(), 10) + "\t" +
			strconv.FormatInt(int64(st.ttl/time.Second), 10) + "\n")
	}
	p.edgeMu.Unlock()
	_ = os.WriteFile(p.edgePath, []byte(b.String()), 0o666)
	return n
}

// hintFor 读启动快照。加锁是因为 -hintfile 会在运行期原地换池（见 watchHint），
// 而 resolve 在每条连接里都可能读这张表；无锁读 map 会直接触发 runtime 的并发写检测。
func (p *proxy) hintFor(host string) []string {
	p.hintMu.RLock()
	defer p.hintMu.RUnlock()
	return append([]string{}, p.cliHint[host]...)
}

// mirrorHitFor 报告该域这一轮是否测通了镜像通道，且测通的就是当前配置的站。
// 站名不一致（config 换了镜像站、池里还是上一轮的旧站名）按不可用处理：
// 宁可先回落直连一轮，也不能把请求送到一个配置上已经不存在的站。
// 返回的 IP 列表是本进程代取时要 dial 的地址：ghrp 降权后做不了 DNS，站名必须由池带下来。
// 没有 IP 也算不可用——那意味着池是 v5.9.2 时代的旧条目，代取无从建连。
func (p *proxy) mirrorHitFor(host, station string) []string {
	p.hintMu.RLock()
	defer p.hintMu.RUnlock()
	got, ok := p.mirrorOK[host]
	if !ok {
		return nil
	}
	st, ips := mirrorSplit(got)
	if st != strings.ToLower(station) || len(ips) == 0 {
		return nil
	}
	return ips
}

// swapHint 用新快照整体替换内存池，并清掉解析缓存——不清的话，旧 IP 还能再被用 resTTL 那么久，
// 换池就变成「过十分钟才生效」。
// 镜像候选同一次换入：池里没有某个域的镜像行，就意味着这一轮它没测通，请求当场回落直连。
func (p *proxy) swapHint(m map[string][]string, mk map[string]string) {
	p.hintMu.Lock()
	p.cliHint = m
	p.mirrorOK = mk
	p.hintMu.Unlock()
	p.resMu.Lock()
	p.resCache = map[string]resEntry{}
	p.resMu.Unlock()
}

// watchHint 盯着 -hintfile 的 mtime，变了就原地换池。
// 根因：旧口径下哨兵判「快照陈旧」只能 kill 进程再拉起（lib/sentinel.sh），
// 那一杀会把正在传输的连接全部 Reset（实测 3.2s 断连、20 次里 6 次失败）。
// 二进制自己会重载快照后，哨兵只需要重写文件，不必再重启任何进程。
func (p *proxy) watchHint(path string, every time.Duration) {
	// 不用 os.Stat 判变更：降权到 uid2000 后，SELinux 域与 root 不同，
	// stat 可能直接 EACCES（实测 su 2000 下 stat 就是 Permission denied），
	// 那样「mtime 没变」会永远成立，热重载静默失效。这里改读内容比对，并把错误留痕。
	var last string
	var lastErr string
	for range time.Tick(every) {
		b, err := os.ReadFile(path)
		if err != nil {
			if err.Error() != lastErr {
				lastErr = err.Error()
				log.Printf("热重载快照读取失败 %s: %v", path, err)
			}
			continue
		}
		lastErr = ""
		cur := string(b)
		if cur == last {
			continue
		}
		m := parseHint(cur)
		if len(m) == 0 {
			log.Printf("热重载快照为空，保留旧池（%s）", path)
			continue
		}
		last = cur
		p.swapHint(m, parseMirrorHint(cur))
		log.Printf("快照热重载完成：%d 个域名（未重启进程）", len(m))
	}
}

// isFastlyFamily 判断一个域是否走 Fastly 共享段（资源域与静态域）。
// 这两族的候选顺序另有口径：内置 v6 家族优先，见 resolve 里的注释。
func isFastlyFamily(host string) bool {
	switch host {
	case "raw.githubusercontent.com",
		"avatars.githubusercontent.com",
		"gist.githubusercontent.com":
		return true
	}
	// githubassets 整族（github. 与 opengraph. 等）都是同一支 Fastly 车队：
	// 官方 /meta 对 githubassets 直接让位，候选只来自实时解析，所以必须按族判，不逐个点名，
	// 否则新进的资源子域会漏掉「内置段族起头」这条口径，首波撞到的全是远位。
	if strings.HasSuffix(host, ".githubassets.com") {
		return true
	}
	return false
}

// isAssetHost 报告该域是否为发布资产的下载域。
//
// 这两域刻意不归入 Fastly 族：现场「全部候选失败（24 个）」的成因就是内置段族占了
// 首波，把这轮实测可用的 hint 候选（如 20.207.73.89）推到 15s 预算之外，好 IP
// 一次都没被试到，故它们改走 hint 前置。同时它们的首响应判据更严：只有真资产
// （octet-stream / 302 / 404）才算合格，前置层那种 text/plain 的 `OK` 空壳必须
// 判不合格——实测它会让下载跳到一个写着 OK 的空白页。
func isAssetHost(host string) bool {
	return host == "objects.githubusercontent.com" || host == "release-assets.githubusercontent.com"
}

func isGitHubWeb(host string) bool {
	return host == "github.com" || strings.HasSuffix(host, ".github.com")
}

// dialFlight 是一次进行中的同域选路：followers 等 done 关闭后读 ip/err。
type dialFlight struct {
	done chan struct{}
	ip   string
	err  error
}

// egressIP 取「当前默认出口的本地源地址」。
//
// 做法是对公网地址做一次 UDP connect：不发送任何报文，只让内核走一遍路由查找，
// 然后把选中的源地址读回来。开销是一次系统调用级，可每秒调用数次。
// 这是唯一能直接问到「内核此刻认为出口是哪张网、源地址是什么」的廉价手段；
// 读 /proc/net/route 在 Android 策略路由下只给主表，看不见 per-uid 选路，不可用。
// 返回空串表示此刻没有可用默认路由（网卡换手中、飞行模式等）。
//
// 探测目标必须来自运行时数据（-seed 给的最后兜底上游），不能写死某个公网地址：
// 本模块的判据里「Go 源码不得出现 IP 字面量」是硬约束，写死一个探测目标等于把
// 某个第三方地址固化进二进制。UDP connect 不发包，目标是否可达与本函数无关，
// 只借它触发一次内核路由查找，所以用 seed 里任意一条都成立。
func (p *proxy) egressIP() string {
	if len(p.seed) == 0 || p.seed[0] == "" {
		return ""
	}
	c, err := net.Dial("udp4", net.JoinHostPort(p.seed[0], "53"))
	if err != nil {
		return ""
	}
	defer c.Close()
	if ua, ok := c.LocalAddr().(*net.UDPAddr); ok && ua.IP != nil {
		return ua.IP.String()
	}
	return ""
}

// waitEgressStable 等到「连续两次采样到同一个非空出口地址」才返回，最多等 max。
//
// 为什么需要它（根因，2026-12-22 18:31 现场）：
// Android 切换默认网络不是原子的。关 WiFi 或开 WiFi 的那一刻，旧接口仍保持可达
// 约 1 秒（18:31:15 开 WiFi 后 uid0 路由仍在 rmnet_data2，池里 14 条连接源地址
// 全是 100.246.177.211），直到 18:31:16 才出现一次 Network is unreachable 并翻到
// wlan0。在这 1 秒里拨出去的连接，源地址绑的是即将被拆的接口；接口一拆，这些连接
// 的每个报文都被策略路由丢弃，TCP 不返回任何东西，请求只能在首响应预算上挂死
// （实测切回 WiFi 头两枪 15s/20s 全超时，第三枪才 0.5s）。
//
// 所以「建连时赌出口」本身就是缺陷：清连接池只能扔掉已经建好的，扔不掉正在建的。
// 唯一可靠的口径是拿出口地址当事实源——连续两次一致才认为新出口已经落定。
func (p *proxy) waitEgressStable(max time.Duration) string {
	deadline := time.Now().Add(max)
	last := ""
	for {
		time.Sleep(120 * time.Millisecond)
		cur := p.egressIP()
		if cur != "" && cur == last {
			return cur
		}
		last = cur
		if time.Now().After(deadline) {
			return cur
		}
	}
}

func (p *proxy) dialUpstream(ctx context.Context, host string) (net.Conn, string, error) {
	// 换手期不在「即将废弃的出口」上建连，见 waitEgressStable 的现场注释。
	// 预算 1.5s：实测出口落定需 0.3–1.0s，最坏 1.5s 后仍抖也照常拨号，不把请求堵死。
	if p.linkSettling() {
		p.waitEgressStable(1500 * time.Millisecond)
	}
	p.flyMu.Lock()
	if p.fly == nil {
		p.fly = map[string]*dialFlight{}
	}
	if f, ok := p.fly[host]; ok {
		p.flyMu.Unlock()
		select {
		case <-f.done:
		case <-ctx.Done():
			return nil, "", ctx.Err()
		}
		if f.ip == "" {
			if f.err == nil {
				return nil, "", errors.New("同域选路未得出可用边缘")
			}
			return nil, "", f.err
		}
		// 复用别的请求刚选出的那条边缘：只做一次单条拨号，不再竞速。
		tc, err := p.upstreamTLS(ctx, f.ip, host, p.isDirectHost(host), 0)
		if err == nil {
			p.noteEdgeOK(host, f.ip, 0)
			return tc, f.ip, nil
		}
		p.markEdgeDead(host, f.ip, edgeFailTTL(err))
		return nil, "", err
	}
	f := &dialFlight{done: make(chan struct{})}
	p.fly[host] = f
	p.flyMu.Unlock()

	tc, ip, err := p.dialUpstreamRace(ctx, host)
	p.flyMu.Lock()
	f.ip, f.err = ip, err
	delete(p.fly, host)
	p.flyMu.Unlock()
	close(f.done)
	return tc, ip, err
}

// isDirectHost 报告该域是否在 -direct 清单里（这类域先直连、失败再回落 SOCKS）。
func (p *proxy) isDirectHost(host string) bool {
	for _, d := range p.direct {
		if d != "" && d == host {
			return true
		}
	}
	return false
}

// familyOf 取域名的「CDN 家族」= 后两段（opengraph.githubassets.com → githubassets.com）。
func familyOf(host string) string {
	parts := strings.Split(strings.TrimSuffix(strings.TrimSpace(host), "."), ".")
	if len(parts) < 2 {
		return ""
	}
	return strings.Join(parts[len(parts)-2:], ".")
}

// familyCandidates 返回「同一资源族里兄弟域已实测活位」，只作本域的待测候选。
//
// 与「跨域借边缘直接用」的区别必须写明：这里出的只是候选，本域的开关仍是
// upstreamTLS 的真实握手 + 证书按本域校验；借错的地址当场失败，不会进 scan 表。
// 只对 githubassets.com 一族生效：该族是同一个静态前端（一张 *.githubassets.com
// 证书、同一套 tile/asset 后端），兄弟域活位在本域就是同一批边缘。
// githubusercontent.com 明确不在借用范围：2026-12-21 实测该族各子域前端不同——
// 把 avatars 的 20.x 活位借给 raw，握手与证书都过（同族通配证书），但那条边缘
// 对 raw 只回 200 + "OK" 空壳，raw 的内容永远取不到。证书能过不等于在服务本域，
// 这一层的判据在 scanner 的 looksLikeEmptyAck，不靠借用面收敛来兜。
// github.com 系（api/codeload/gist…）同理更不借，那条路已在 2026-12-21 00:34
// 被 x509 拒握手证伪。
func (p *proxy) familyCandidates(host string) []string {
	if !strings.HasSuffix(host, ".githubassets.com") {
		return nil
	}
	fam := familyOf(host)
	if fam == "" {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, d := range p.managed {
		if d == host || familyOf(d) != fam || d == fam {
			continue
		}
		for _, ip := range p.scan.fastList(d, scanGroupSize) {
			if seen[ip] {
				continue
			}
			seen[ip] = true
			out = append(out, ip)
			if len(out) >= scanGroupSize {
				return out
			}
		}
	}
	return out
}

// dnsEdges 用系统解析给「不在扫描清单里」的域取候选地址。
//
// 只给清单外的域用（清单内的域仍以扫描实测为准，单一真源不变）：
// 这类域的候选没有预置的必要，系统解析给出的就是它真实的落地地址，
// 取回来照样要经 upstreamTLS 真实拨号才算数，不引入任何旁路判据。
// 注意这是最后一道：Java/Go 进程拿不到 netd 的 DNS 列表，只能读 /etc/resolv.conf，
// 在 Android 上经常为空——所以家族沿用排在它前面（见 familyEdges）。
func (p *proxy) dnsEdges(host string) []string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, a := range addrs {
		if a.IP == nil || a.IP.IsLoopback() || a.IP.IsUnspecified() {
			continue // 回环/未指定：那是本机 hosts 屏蔽的结果，拿去拨只会自环
		}
		s := a.IP.String()
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func (p *proxy) dialUpstreamRace(ctx context.Context, host string) (net.Conn, string, error) {
	ips := p.resolve(host)
	if f := frontFor(host); f != host {
		for _, ip := range p.resolve(f) {
			dup := false
			for _, x := range ips {
				if x == ip {
					dup = true
					break
				}
			}
			if !dup {
				ips = append(ips, ip)
			}
		}
	}
	// 上次在该域成功的 IP 即使这一轮扫描表没给，也要留在候选里：
	// 否则后台复扫把某条判死后，已知能用的落地 IP 会一起丢，表现就是「一阵能上一阵不能」。
	good := p.prefOf(host)
	if good != "" {
		found := false
		for _, x := range ips {
			if x == good {
				found = true
				break
			}
		}
		if !found {
			ips = append([]string{good}, ips...)
		}
	}
	if len(ips) == 0 {
		// 冷启动窗口：开机时 443 已经先起来了，而这一域的可达性还没测出来。
		// 旧实现在这里当场回 502（实测开机 11–20s 连续 502，23s 才 200），
		// 浏览器拿到的是错误页，用户看到的就是「刚开机上不了 GitHub」。
		// 请求该由「这一域到底通不通」决定，而扫描正是这个判断的唯一来源，
		// 所以在原地等它给出第一条实测可用的边缘（有界），不另造任何旁路判据。
		p.kickScan(host)
		waitUntil := time.Now().Add(coldWaitEdge)
		for time.Now().Before(waitUntil) {
			if ctx.Err() != nil {
				break
			}
			if live := p.scan.fastList(host, scanKeepPerHost); len(live) > 0 {
				ips = live
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if len(ips) == 0 {
			// 清单外的域（如独立资源子域）扫描永远不会给边缘，旧实现到这里直接 502，
			// 而每次 502 之前还要在冷启动窗口空等 10 秒、之后连同 30 秒的重试一起占着连接。
			// 根因是拿「扫描表」回答「这个域现在能不能上」，可扫描表的输入本来只有 -domains 清单。
			// 所以做法是「按需解析取真实地址 + 照常真实拨号」，不预置清单、也不跨域借边缘
			// （跨域借在 2026-12-21 00:34 被证伪过：借来的地址只签别的域，握手被 x509 拒掉）。
			// 常驻需求的域（如 opengraph.githubassets.com）应当直接进 GHRP_DOMAINS 由扫描线自己验。
			if dns := p.dnsEdges(host); len(dns) > 0 {
				log.Printf("该域不在扫描清单，改用系统解析取候选（%s → %d 条）", host, len(dns))
				ips = dns
			}
		}
		if len(ips) == 0 {
			return nil, "", fmt.Errorf("该域既不在扫描清单也无系统解析结果: %s", host)
		}
	}
	// 候选排序只走这一个入口：按 (域,IP) 实测历史升序、按域过滤判死、hint 层优先。
	ips = p.rankEdges(host, ips)
	var lastErr error
	directHost := false
	for _, d := range p.direct {
		if strings.TrimSpace(d) != "" && host == strings.TrimSpace(d) {
			directHost = true
			break
		}
	}
	// 快速通道：该域上次已握手成功的那条 IP，直接单条拨号，不竞速。
	// 根因（v5.2.6）：旧实现每个新连接都拉 raceN×raceWaves 竞速，浏览器一页几十连接
	// 就同时要几十×4 个拨号令牌，全部挤在 dialSem 上排队，就绪被拖到 8 秒
	// （现场 raw 就绪=7.957s）。稳态下这一条已知好 IP 就够用，只有它拨不通
	// （该域上已被判死或真挂了）才回落到竞速重选，把「正常浏览」和「重新选路」拆开。
	//
	// 但它只是「预试」，不给裁决权（v5.8.x）：旧实现用父 ctx 全量拨号，旧 IP 一死
	// 就要吃满拨号超时才回落，首包被拖到 8~10s，用户看到的就是「点下载没反应」。
	// 现在给它 fastProbeMs 的独立预算，超时即放弃并立刻并行竞速，且超时本身不判死
	// （可能只是慢），只是撤掉这次的预试位。
	if !directHost && good != "" && !p.edgeDead(host, good) {
		if p.leaseFresh(host, good) {
			// 租约期内：这条边缘刚在 edgeLease 内握手成功过，直接拨，不做预试。
			// 一页十几条并发连接共用这一次成功，令牌闸不再被 N 倍握手塞满。
			tc, err := p.upstreamTLS(ctx, good, host, false, 0)
			if err == nil {
				p.noteEdgeOK(host, good, 0)
				log.Printf("上游 %s:443 建连（%s，租约内直连）", good, host)
				return tc, good, nil
			}
			// 租约内仍拨不通：只对「证据级」失败（证书对不上/协议级坏应答）判死——
			// 竞速路径 raceUpstream 就是这个口径（传输层失败不进失败表，见其注释），
			// 租约路径不能例外。现场（2026-12-23 20:39:29）：20.87.245.0 租约内 dial
			// 超时被判死+撤选中位，而它 4 秒前刚 1444ms 竞速成功、17 秒后（20:39:45）
			// 同一条又 557ms 成功——超时只是 dialSem 排队/换手窗口抖动，不是边缘坏。
			// 判死+dropPref 的连锁是「prefOf 空 → 冷启动只试前几条 → 全灭 → 整域 502」
			// 循环的引擎。传输层失败只撤租约：下一枪走预试（独立 1200ms 预算），
			// 真坏自然在预试路径判死（见下）。
			if p.purityFail(err) {
				p.markEdgeDead(host, good, ipFailTTL)
				p.dropPref(host, good)
			}
			p.clearLease(host, good)
			log.Printf("已知好 IP %s 在 %s 上租约内拨号失败：%v，撤租约立即竞速重选", good, host, err)
		} else {
			// 租约过期后的第一次（每个域每 edgeLease 只跑一次）：做一次预试，判断这条边缘还值不值得用。
			parentCtx := ctx
			ctx, probeCancel := context.WithTimeout(ctx, fastProbeMs)
			tFast := time.Now()
			tc, err := p.upstreamTLS(ctx, good, host, false, 0)
			fastMs := time.Since(tFast).Milliseconds()
			if err == nil {
				p.noteEdgeOK(host, good, fastMs)
				if fastMs <= fastMaxMs {
					log.Printf("上游 %s:443 建连（%s，已知好 IP 直取 %dms）", good, host, fastMs)
					// 握手已完成，这个 ctx 只作用于拨号与握手阶段；释放它是为了让 vet
					// 的 lostcancel 通过，已建立的 net.Conn 不随 ctx 取消而关闭。
					probeCancel()
					return tc, good, nil
				}
				// 成功但明显偏慢（实测同一 v6 边缘连用 5 次会从 190ms 退化到 3.5s，
				// 随后 i/o timeout）：本次照用这条已建好的连接，但撤掉选中位，
				// 让下一次新连接去竞速换一条更快的边缘，不让自己锁死在劣化链路上。
				probeCancel()
				log.Printf("已知好 IP %s 在 %s 上偏慢（%dms），本次照用、下次重选", good, host, fastMs)
				p.dropPref(host, good)
				p.clearLease(host, good)
				// 即时探测：既然这条在本次链路上偏慢，就让后台按当前链路把该域重测一遍，
				// 下次请求直接用实测最快的那条。这就是「操作 GitHub 时才探测」的落点，
				// 没有周期任务，不访问就不测。
				p.kickScan(host)
				return tc, good, nil
			}
			timedOut := ctx.Err() == context.DeadlineExceeded
			probeCancel()
			if timedOut || parentCtx.Err() != nil {
				// 预试超预算只说明「这次没赶上」，不构成「这条边缘坏了」的证据：
				// 并发高峰时握手在 dialSem 上排队，排过 fastProbeMs 就超时，与边缘质量无关。
				// 旧实现在这里 dropPref + kickScan，等于把刚验证过的好边缘踢掉、再拉起重扫，
				// 而高峰里每条连接都会触发一次——这是白屏雪崩的第二个推手，必须止住。
				log.Printf("已知好 IP %s 在 %s 上预试 %dms 未完成（超预算，不判死），本次竞速、保留偏好", good, host, fastMs)
			} else {
				p.markEdgeDead(host, good, edgeFailTTL(err))
				p.dropPref(host, good)
				p.clearLease(host, good)
				p.kickScan(host)
				log.Printf("已知好 IP %s 在 %s 上 %dms 建连失败：%v，判死并竞速重选", good, host, fastMs, err)
			}
		}
	}
	// 并发竞速：一波内多条候选同时握手，首个成功者胜出。
	// 旧的串行口径（3 条 × 3s）里，若前几条正落在当刻死位，整个域就判死，
	// 而同一时刻排在后面的活位一次都没被试到（raw/release-assets 曾 12s 000 即此因）。
	//
	// 波次按候选条数派生（不是固定 2 波），保证活位一定落在某一波里；
	// 首波给足 dialPerIP，后续波收紧到 raceDialRetry——首波已经证明「慢的都不可用」，
	// 再让每条占满 3s 只会把整域拖到十几秒。
	waves := raceWavesFor(len(ips))
	// 竞速面必须收窄（v5.8.6 返工第四段）：池子宽是为了「有得选」，不是为了「一次全打」。
	// 现场（2026-12-20 18:19 纯蜂窝）：池子放到 8 条后，19 个并发请求各自拉 6 条竞速，
	// 一次性要吃 100+ 个拨号令牌，而 dialMax=12——全在令牌闸排队，平均从 0.89s 涨到 4.25s，
	// 还打出 `全部候选失败（24 个）`。现在只对排在最前的几条竞速（顺序由实测吞吐 +
	// 握手耗时决定），慢档再收一档：慢链路 RTT 高，同时能有效并发的握手更少。
	// 慢档由实测速率判定（noteLinkSpeed），不看出口是 wlan 还是 rmnet。
	width := raceN
	maxWaves := raceWaves
	// 收窄并发面只在「慢档已被实测确认」之后做，不在切网瞬间做。
	// 收窄的本意是给真慢链路省拨号令牌，但切网起步时档位只是「暂定慢档」——
	// 新链路一条样本都没有（resetLinkSample 现在落到慢档）。这时还收窄到 3 条 × 2 波，
	// 16 个候选只试到 6 条：2026-12-21 19:40 蜂窝→WiFi 现场，前 6 条恰好都不在当下可用位，
	// 慢档每条要等满 5s，13s 后整域判「全部候选失败」再靠补扫救回，首枪就绪 11.7s。
	// 而预算该不该放宽与「能并行试几条」是两件事：前者要一次成功传输才能纠，
	// 后者只要并起来跑几百毫秒就知道。所以预算立即宽松、并发面照常铺开。
	//
	// 冷启动（prefOf 空）除外：排序最不可信的时刻恰恰是冷启动——候选面还没被本链路
	// 实测过（真重启后快照是旧链路的）。2026-12-23 20:39:33 现场：慢档+冷启动只试 6 条，
	// 6 条全灭 502，而第 9+ 条（20.87.245.0）20:39:45 实测 557ms 成功。收窄是在「前几条
	// 基本可信」前提下省令牌，冷启动没有这个前提，收窄就是拿前几条赌命。
	if p.slowConfirmed() && p.prefOf(host) != "" {
		width = 3
		maxWaves = 2
	}
	// 冷启动（该域在当前链路上还没有任何一条验证通过的 IP）不再收窄波次。
	// 曾经收窄到 2 波的依据是 00:12 那次「主页转 22 秒然后 502」——但那次真正拖垮它的是
	// 四波 × 6s 再叠一次重放再加首响应校验，不是「多打第二波」本身（现在后续波预算
	// 已收紧到 1200ms/2500ms）。00:22 蜂窝现场反过来证明：一波 3 条全落在当刻不通的
	// 候选上，整域立刻 502，而下一波里明明有能握上的（日志 244ms/929ms 都出现过）。
	// 一批 3 条同时不通只说明「最前面几条此刻不好」，不等于整张名单作废。
	// 冷启动仍不做 replayOut（见请求阶段），避免同一请求打第三轮。
	try := ips
	if lim := width * maxWaves; len(try) > lim {
		try = try[:lim]
	}
	waves = (len(try) + width - 1) / width
	if waves > maxWaves {
		waves = maxWaves
	}
	// 首响应校验不合格时留一条已握好的连接做兜底，见下面校验分支的注释。
	var fallback net.Conn
	var fallbackIP string
	for wave := 0; wave < waves; wave++ {
		perDial := dialPerIP
		if p.slowLink() {
			perDial = dialPerIPSlow
		}
		if wave > 0 {
			perDial = raceDialRetry
			if p.slowLink() {
				perDial = raceDialRetrySlow
			}
		}
		lo := wave * width
		if lo >= len(try) {
			break
		}
		hi := lo + width
		if hi > len(try) {
			hi = len(try)
		}
		tc, ip, err := p.raceUpstream(ctx, try[lo:hi], host, directHost, perDial)
		if err != nil {
			lastErr = err
			continue
		}
		log.Printf("上游 %s:443 建连（%s）", ip, host)
		// 竞速只证明了「握得上」。这里再验一次首响应码：不合格就换下一条，
		// 不把坏边缘交给请求阶段去等首响应超时 + 重放。
		// 慢档必须同样验（v5.9.5 返工）：旧实现用 `!p.slowLink() &&` 把慢档整段短路，
		// 于是「握手快、之后一个字节不回话」的边缘（如 4.237.22.38）直接进了真实请求，
		// 请求只能等满 headerSlow 才判死再重放。2026-12-20 纯蜂窝现场：
		// overview-files/main 首跳等 6.0s、换边 0.2s 成功，单条 10.33s —— 用户看到的转圈。
		// 旧注释担心的「慢档双拨误杀、24 候选撞空 502」不会重演：校验失败只换下一条、
		// 不进坏表，全波次不合格时仍把最后一条已握好的连接交给真实请求（下面的 fallback），
		// 真实请求本身还有 replayOut 换边兜住。
		if !p.edgeVerified(host, ip) && !p.verifyEdgeFirstResponse(ctx, host, ip, directHost) {
			// 校验只是「尽量早点发现问题」，不是放行闸门，它的失败也不能当边缘死刑：
			// 它是另开一条连接做的，v4 还要过 ciadpi 分片，并发突发时先被自己的流量挤掉。
			// 2026-12-20 19:13 实测：突发取消 18 个请求后，连续 6 条好边缘被判「首响应不合格」
			// 写进坏表，4 波 24 个候选一路撞空 —— 主页 5.09s、仓库页 502；空闲 6s 后
			// 同一批边缘 0.28s/0.56s 全 200。所以这里只换下一条、不进坏表；
			// 全波次都不合格时，把最后一条已握好的连接交给真实请求判（isBadEdge 与换边重放兜住真坏）。
			if fallback != nil {
				fallback.Close()
			}
			fallback, fallbackIP = tc, ip
			lastErr = errors.New("边缘首响应不合格")
			continue
		}
		p.noteVerified(host, ip)
		p.setPref(host, ip)
		if fallback != nil {
			fallback.Close()
		}
		return tc, ip, nil
	}
	if ctx.Err() != nil {
		// 客户端已经走了（浏览器刷新/关标签/切页），这一波失败说明不了上游好坏：
		// 既不许丢解析缓存，也不许唤醒后台补扫。旧实现不区分这两件事，取消一次就把
		// 该域候选面清空重来，页面并发时越刷越慢——现场日志成片 `上游失败 /: context canceled`
		// 紧跟 `上游 <域> 全部候选失败（N 个），已丢弃解析缓存`（2026-12-20 19:08）。
		// 坏边缘表那边同理，已由 raceUpstream 用 ctx.Err() 守住。
		if fallback != nil {
			fallback.Close()
		}
		if lastErr == nil {
			lastErr = ctx.Err()
		}
		return nil, "", lastErr
	}
	if fallback != nil {
		// 全波次都没通过首响应校验，但每一条都是真握手成功的。与其在这里发 502，
		// 不如把最后一条交给请求期：真实请求带回真实响应，isBadEdge 会识别空壳并换边重放。
		log.Printf("上游 %s 全波次首响应校验未过，改用最后一条已握手连接（%s）交给请求期判定", host, fallbackIP)
		p.setPref(host, fallbackIP)
		return fallback, fallbackIP, nil
	}
	if lastErr == nil {
		lastErr = errors.New("上游无可用 IP")
	}
	p.forget(host)
	// 整域已无路可走：撤掉本域全部判死记录，让下一枪能重新试。
	// 不撤的后果见 clearEdgeFailHost 注释（封锁结束后仍被压 10 分钟，整站 502）。
	if n := p.clearEdgeFailHost(host); n > 0 {
		log.Printf("上游 %s 全部候选失败（%d 个）：撤掉该域 %d 条判死记录，下一枪重新试", host, len(ips), n)
	}
	p.kickScan(host)
	log.Printf("上游 %s 全部候选失败（%d 个），已丢弃解析缓存", host, len(ips))
	return nil, "", lastErr
}

// prefOf 取该域当前选中的边缘。
// isNetDown 报告这个错误是不是「本机此刻还没有可用网络」，而不是上游拒绝。
// 开机后 ghrp 往往先于 WiFi 关联 / 蜂窝附着就绪：这时 connect 立刻被内核打回
// ENETUNREACH / ENETDOWN / EHOSTUNREACH，表现为「16 个候选 6ms 全灭」。
// 区分这两类很关键：上游坏要立刻换边缘，没网只能等——把前者当后者会白等，
// 把后者当前者就是开机第一眼一个 502 坏页面。
func isNetDown(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	for _, kw := range []string{"network is unreachable", "network is down", "no route to host"} {
		if strings.Contains(s, kw) {
			return true
		}
	}
	var se *os.SyscallError
	if errors.As(err, &se) {
		if en, ok := se.Err.(syscall.Errno); ok {
			return en == syscall.ENETUNREACH || en == syscall.ENETDOWN || en == syscall.EHOSTUNREACH
		}
	}
	var en syscall.Errno
	return errors.As(err, &en) && (en == syscall.ENETUNREACH || en == syscall.ENETDOWN || en == syscall.EHOSTUNREACH)
}

// isLinkHandoverErr 判「这次失败是链路换手造成的，不是边缘坏」。
//
// 与 isNetDown 的分工：isNetDown 只认内核明确报 unreachable/down；
// 而关 WiFi、开飞行、切运营商的那几秒，内核往往还留着默认路由，
// 于是错误落在三种形态上——连接超时、全部候选都失败、边缘回了插入页
// （判据判它「首响应不合格」）。这三种在换手期一律不该算作模块故障：
//   2026-12-21 17:26:17 现场：关 WiFi 后 1 秒发请求，16 条候选全不合格，
//   18.2s 后 502；同一条边缘在蜂窝附着的第 3 秒就 200/1.2s。
// 换手期能做的只有等新链路可用，因此这几种错误都进「等网络」分支重试。
func isLinkHandoverErr(err error) bool {
	if err == nil {
		return false
	}
	if isNetDown(err) {
		return true
	}
	s := err.Error()
	for _, kw := range []string{
		"全部候选失败",
		"边缘首响应不合格",
		"context deadline exceeded",
		"i/o timeout",
		"timeout awaiting response headers",
		"TLS handshake timeout",
		"connection reset by peer",
		"connection refused",
		"unexpected EOF",
	} {
		if strings.Contains(s, kw) {
			return true
		}
	}
	return false
}

func (p *proxy) prefOf(host string) string {
	p.edgeMu.Lock()
	defer p.edgeMu.Unlock()
	return p.pref[host]
}

// setPref 记下该域选中的边缘。
func (p *proxy) setPref(host, ip string) {
	if host == "" || ip == "" {
		return
	}
	p.edgeMu.Lock()
	p.pref[host] = ip
	p.edgeMu.Unlock()
}

// dropPref 撤掉该域的选中位——只在「撤掉的正是当前那条」时生效，避免并发下
// 一个迟到的失败把别人刚选好的新边缘也一并撤掉。
func (p *proxy) dropPref(host, ip string) {
	p.edgeMu.Lock()
	if p.pref[host] == ip {
		delete(p.pref, host)
	}
	p.edgeMu.Unlock()
}

// rankEdges 是唯一的候选排序入口，键口径与 edges 一致（域+IP）。
//
// 借鉴 sing-box urltest（SagerNet/sing-box，protocol/group/urltest.go 的
// URLTestGroup.Select 与 common/urltest 包，MulanPSL-2.0）：它的做法是不给每个候选
// 记一堆分散的全局状态，而是按「这个目标 × 这个出口」维护一份实测延迟历史，
// 选路只读这一份历史，并留 tolerance 容差防抖。这里照这个口径重写：
//
//   - 第一条判据是「这个域在这条 IP 上实测过多少毫秒」，不是「这条 IP 全局多快」；
//   - 判死也按 (域,IP) 记，一个域用坏了不牵连别的域（旧版按 IP 拉黑，raw 被 avatars 拖死）。
//
// 两条分层是既有正确约束，保留下来：
//
//	第一层：本轮 hint 实测给出的候选段——这些是照着域测过的，可以抢首波；
//	第二层：内置兜底族与 DNS 解析值——它们 TCP 建连只要 205ms 却回 400
//	        （实测 20.205.243.168 对 github.com 恒 400），跨来源按时延重排会让坏边缘
//	        每轮都夺魁，前台就是整站 Bad Request，所以整层固定在 hint 层之后。
func (p *proxy) rankEdges(host string, ips []string) []string {
	if len(ips) < 2 {
		return ips
	}
	hint := p.hintFor(host)
	in := make(map[string]bool, len(hint))
	for _, x := range hint {
		if x != "" {
			in[x] = true
		}
	}
	now := time.Now()
	p.edgeMu.Lock()
	ms := make(map[string]int64, len(ips))
	dead := make(map[string]bool, len(ips))
	deadAt := make(map[string]time.Time, len(ips))
	bps := make(map[string]int64, len(ips))
	for _, ip := range ips {
		st, ok := p.edges[edgeKey(host, ip)]
		if !ok || st == nil {
			continue
		}
		if st.ms > 0 && !st.exp.IsZero() && now.Before(st.exp) {
			ms[ip] = st.ms
		}
		if !st.deadAt.IsZero() && now.Sub(st.deadAt) < ipFailTTL {
			dead[ip] = true
			deadAt[ip] = st.deadAt
		}
		if st.bps > 0 {
			bps[ip] = st.bps
		}
	}
	p.edgeMu.Unlock()

	// hint 层按「候选表开头那段连续属于 hint 的」界定，与原口径一致。
	n := 0
	for n < len(ips) && in[ips[n]] {
		n++
	}
	if n < 2 {
		return sortByMs(append([]string{}, ips...), ms, dead, deadAt, bps)
	}
	head := sortByMs(append([]string{}, ips[:n]...), ms, dead, deadAt, bps)
	return append(head, sortByMs(append([]string{}, ips[n:]...), ms, dead, deadAt, bps)...)
}

// sortByMs 层内排序：**降级不剔除**。
//
// 排序口径（2026-12-20 用户口径修正：**延迟为主，吞吐只当门槛**）：
//
//	① 先分三档，档内一律按实测握手延迟升序（连得最快的先上）：
//	   档 0 = 有吞吐样本且 ≥ bpsFastEnough（够快，能快速打开页面）；
//	   档 1 = 没有吞吐样本（还不知道，握手快就给机会；不能因为"未知"沉底）；
//	   档 2 = 有吞吐样本但 < bpsFastEnough（已证明传不动，沉到最后）。
//	② 档内主序是握手耗时（ms）升序，没有握手实测的排在有实测的后面。
//	③ 吞吐**不再参与比较高低**：够门槛就是够，不需要"最高吞吐"。要求最高吞吐会把
//	   首包快的边缘挤掉，页面打开反而更慢——这正是用户否掉「吞吐为主」的原因。
//	④ 死的排最后，越早判死的越沉底。
//
// 判死项不剔除的理由：旧实现把 dead 整段剔出候选，池子越用越小，现场日志
// `全部候选失败（1 个）` 就是池被削到 1 条的结果；每次取用都重排一次，
// 「活的自己上前、死的自己沉底」会自动发生，不需要额外恢复流程。
func sortByMs(ips []string, ms map[string]int64, dead map[string]bool, deadAt map[string]time.Time, bps map[string]int64) []string {
	if len(ips) < 2 {
		return ips
	}
	bad := make([]string, 0, len(ips))
	live := make([]string, 0, len(ips))
	for _, ip := range ips {
		if dead[ip] {
			bad = append(bad, ip)
			continue
		}
		live = append(live, ip)
	}
	// bpsTier 只回答「够不够快」，不参与比较谁更快：
	//   0 = 样本达到快速开页门槛；1 = 没样本（未知）；2 = 样本证明传不动。
	tier := func(ip string) int {
		v, ok := bps[ip]
		if !ok || v <= 0 {
			return 1
		}
		if v >= bpsFastEnough {
			return 0
		}
		return 2
	}
	sort.SliceStable(live, func(i, j int) bool {
		a, b := live[i], live[j]
		if ta, tb := tier(a), tier(b); ta != tb {
			return ta < tb // 够快 → 未知 → 传不动
		}
		mi, oi := ms[a]
		mj, oj := ms[b]
		if oi != oj {
			return oi // 有握手实测的在前
		}
		if oi {
			return mi < mj // 主序：连得最快的先上
		}
		return false
	})
	// 死的按判死时刻倒序：最近判死的排在死组最前，最早判死的沉到最末。
	sort.SliceStable(bad, func(i, j int) bool {
		ti, tj := deadAt[bad[i]], deadAt[bad[j]]
		if ti.Equal(tj) {
			return false
		}
		return ti.After(tj)
	})
	return append(live, bad...)
}

// raceWavesFor 按候选条数派生波次数，封顶 raceWaves。
// 一域候选可能有 36 条（v6 12 + v4 24），固定 2 波（8 条）会让排在后面的活位永远试不到。
func raceWavesFor(n int) int {
	if n <= 0 {
		return 1
	}
	w := (n + raceN - 1) / raceN
	if w > raceWaves {
		w = raceWaves
	}
	return w
}

// raceUpstream 对一批候选并发完成「建连 + TLS 握手」，首个成功者胜出。// 判活口径必须是 TLS 握手而不是 TCP connect：本网络对同一 IP 是 sni=raw 通、sni=github.com 断，
// 只测 TCP 会把「TCP 通但 TLS 死」误判成活位。落败者关闭连接、记入 fail 表，
// 胜者与次快者的实测耗时写进 lat 表供下一轮排序。
func (p *proxy) raceUpstream(ctx context.Context, ips []string, host string, directHost bool, perDial time.Duration) (*tls.Conn, string, error) {
	type res struct {
		tc  *tls.Conn
		ip  string
		ms  int64
		err error
		// soft 表示「握手成功、但首响应探针没过」：只说明这一枪没答上来，
		// 不能当边缘死刑写进失败表（慢链路抖动会误杀，旧实现在这里翻过车）。
		soft bool
	}
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ch := make(chan res, len(ips))
	for _, ip := range ips {
		go func(ip string) {
			t0 := time.Now()
			var tc *tls.Conn
			var err error
			soft := false
			if directHost {
				// 这类域经 ciadpi 分片会把 TLS 握手打断（release-assets 实测），先直连；
				// 直连失败再回落到 SOCKS，不放弃原链。
				tc, err = p.upstreamTLS(rctx, ip, host, true, perDial)
				if tc == nil {
					log.Printf("上游 %s 直连失败（%s）：%v，回落到 SOCKS", ip, host, err)
				}
			}
			if tc == nil {
				tc, err = p.upstreamTLS(rctx, ip, host, false, perDial)
			}
			// 竞速的判据必须包含「真的回话」，不能只看握手（v5.9.5 返工）。
			// 4.237.22.38 这类边缘握手 496ms 就赢了，之后一个字节不回；只按握手选它，
			// 真实请求就得等满一个首响应超时才判死再重放。探针在同一条刚握好的连接上做，
			// 不吃额外拨号名额；用完即关，胜出后重拨一条干净的交给真实请求。
			if tc != nil && !p.edgeVerified(host, ip) {
				if !p.verifyOnConn(tc, host) {
					tc.Close()
					tc = nil
					err = errors.New("边缘首响应不合格")
					soft = true
				} else {
					p.noteVerified(host, ip)
					tc.Close()
					tc, err = p.upstreamTLS(rctx, ip, host, directHost, perDial)
					if err != nil {
						tc = nil
					}
				}
			}
			ch <- res{tc: tc, ip: ip, ms: time.Since(t0).Milliseconds(), err: err, soft: soft}
		}(ip)
	}
	var lastErr error
	for i := 0; i < len(ips); i++ {
		r := <-ch
		if r.tc != nil {
			// 实测耗时记在 (域,IP) 上——同一个 IP 在不同域上的耗时与可用性都不同，
			// 写进全局 IP 表会让别的域也照这条排序（旧版结构缺陷，见 proxy.edges 注释）。
			p.noteEdgeOK(host, r.ip, r.ms)
			cancel() // 其余候选立即放弃，不再吃流量
			// 收尾：迟到者（含此刻已取消但已建成的连接）一律关闭，防止泄漏
			left := len(ips) - i - 1
			if left > 0 {
				go func(left int) {
					for j := 0; j < left; j++ {
						if rr := <-ch; rr.tc != nil {
							rr.tc.Close()
						}
					}
				}(left)
			}
			log.Printf("上游 %s:443 建连（%s，竞速 %d 条取最快 %dms）", r.ip, host, len(ips), r.ms)
			return r.tc, r.ip, nil
		}
		if r.err != nil {
			lastErr = r.err
			// 只有「父请求还活着」时的候选失败才算上游的错。
			// 火狐切页/超时会让请求 ctx 取消，cancel 会连带打断这一波的全部候选——
			// 实测 21:32 一次取消就把 Fastly 整族 4 条（含活边缘 8000::154）同时记成坏，
			// 黑了 10 分钟；落盘之后这种误判还会跨重启存活，比原先内存表更糟。
			// soft（握手过、探针没过）同样不进失败表：那不是「连不上」，是「这一枪没答」。
			// 只有「父请求还活着」且失败属于「证据级」（证书对不上 / 协议级坏应答）
			// 时才让一条边缘按满额出局。
			// 传输层失败（超时、RST）不进失败表：竞速本身就会换下一条继续试，
			// 再给它记 10 分钟没有任何收益，反而会在蜂窝链路上把候选面清空。
			if ctx.Err() == nil && !r.soft && p.purityFail(r.err) {
				p.markEdgeDead(host, r.ip, ipFailTTL)
			}
		}
	}
	if lastErr == nil {
		lastErr = errors.New("上游候选全部握手失败")
	}
	return nil, "", lastErr
}

// upstreamTLS 完成一次“建连 + TLS 握手”。direct 为 true 时绕过 SOCKS。
// budget 是这一枪的单条拨号预算，0 表示用默认 dialPerIP（首波口径）。
func (p *proxy) upstreamTLS(ctx context.Context, ip, host string, direct bool, budget time.Duration) (*tls.Conn, error) {
	// 全局拨号闸：等令牌不算进单条拨号预算；请求被前台取消就退出等待，不留队。
	select {
	case dialSem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-dialSem }()
	if budget <= 0 {
		budget = dialPerIP
	}
	dctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	var raw net.Conn
	var err error
	if direct {
		raw, err = (&net.Dialer{}).DialContext(dctx, "tcp", net.JoinHostPort(ip, "443"))
	} else {
		raw, err = dialTarget(dctx, ip, "443")
	}
	if err != nil {
		return nil, err
	}
	tc := tls.Client(raw, &tls.Config{ServerName: frontFor(host), RootCAs: p.roots, MinVersion: tls.VersionTLS12, NextProtos: upALPN})
	if herr := tc.HandshakeContext(dctx); herr != nil {
		tc.Close()
		return nil, herr
	}
	return tc, nil
}

// verifyEdgeFirstResponse 在竞速胜出的当场验一次真实首响应码（v5.4.1）。
// 用一条独立短连接，出站路径与竞速一致（directHost 先直连、失败回落 SOCKS）；
// 只协商 http/1.1——出站 ALPN 是 h2,http/1.1，协商到 h2 会把明文请求读成乱码。
// 判据与请求期的 isBadEdge 对齐：协议级错误码 400/405/501 判坏；严格主域根路径 4xx 判坏；
// 其余（2xx/3xx、资源域 404、Fastly 的 403/404 业务答案）都算「这条边缘在服务这个前端」。
func (p *proxy) verifyEdgeFirstResponse(ctx context.Context, host, ip string, directHost bool) bool {
	// 资产域（objects / release-assets）跳过根路径探测：探测是另开一条连接，与被选中的
	// 竞速连接不是同一条链路，实测会大量误杀（对象域因此整域 502、24 个候选全灭）。
	// 这两域的纯净度交给主链路 isBadEdge 判——用真实请求拿到的响应判，才是用户实际
	// 拿到的东西。前置层那种 200 + text/plain 的 `OK` 空壳在那里被识别并换边缘重放。
	if isAssetHost(host) {
		return true
	}
	_vto := edgeVerifyTo
	if p.slowLink() {
		_vto = edgeVerifyToSlow
	}
	dctx, cancel := context.WithTimeout(ctx, _vto)
	defer cancel()
	var raw net.Conn
	var err error
	if directHost {
		raw, err = (&net.Dialer{}).DialContext(dctx, "tcp", net.JoinHostPort(ip, "443"))
		_ = err
	}
	if raw == nil {
		raw, err = dialTarget(dctx, ip, "443")
		_ = err
	}
	if raw == nil {
		return false
	}
	tc := tls.Client(raw, &tls.Config{
		ServerName: frontFor(host),
		RootCAs:    p.roots,
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
	})
	defer tc.Close()
	if herr := tc.HandshakeContext(dctx); herr != nil {
		return false
	}
	_ = tc.SetDeadline(time.Now().Add(_vto))
	req := "GET / HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: ghrp-verify\r\nAccept: */*\r\nConnection: close\r\n\r\n"
	if _, werr := io.WriteString(tc, req); werr != nil {
		return false
	}
	code := readStatusCode(tc)
	if code == 0 || badEdgeStatus(code) {
		return false
	}
	if _, isCore := coreHost(host); isCore && code >= 400 && code < 500 {
		return false
	}
	return true
}

// verifyOnConn 在一条已经握好手的连接上验「这条边缘真的在服务这个域」。
// 判据与 verifyEdgeFirstResponse 一致，区别是**不另开连接**：竞速刚在它上面握完手，
// 就在同一条链路、同一时刻验，不额外吃拨号闸名额，也不会因为并发突发被自己的流量
// 挤掉。旧实现另开一条连接去验，慢档下把好边缘判成不合格、24 个候选一路撞空，
// 才逼出「慢档干脆不验」的短路——代价就是撞上 4.237.22.38 这类「握手快、不回话」
// 的边缘时，真实请求白白等满一个首响应超时（纯蜂窝实测单条 10.33s）。
// 探针用 HEAD：无正文，读完状态行即结束；这条连接随即关闭，由调用方重拨给真实请求。
func (p *proxy) verifyOnConn(tc *tls.Conn, host string) bool {
	if isAssetHost(host) {
		return true
	}
	_vto := edgeVerifyTo
	if p.slowLink() {
		_vto = edgeVerifyToSlow
	}
	_ = tc.SetDeadline(time.Now().Add(_vto))
	req := "HEAD " + probePathFor(host) + " HTTP/1.1\r\nHost: " + host +
		"\r\nUser-Agent: ghrp-verify\r\nAccept: */*\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(tc, req); err != nil {
		return false
	}
	code := readStatusCode(tc)
	if code == 0 || badEdgeStatus(code) {
		return false
	}
	if _, isCore := coreHost(host); isCore && code >= 400 && code < 500 {
		return false
	}
	return true
}

// readStatusCode 只读响应首行里的三位状态码，不读正文——正文会拖慢校验且没有判据价值。
func readStatusCode(r io.Reader) int {
	line := make([]byte, 0, 32)
	b := make([]byte, 1)
	for i := 0; i < 32; i++ {
		n, rerr := r.Read(b)
		if n == 0 || rerr != nil {
			break
		}
		if b[0] == '\n' {
			break
		}
		if b[0] != '\r' {
			line = append(line, b[0])
		}
	}
	s := string(line)
	if !strings.HasPrefix(s, "HTTP/") {
		return 0
	}
	sp := strings.IndexByte(s, ' ')
	if sp < 0 || sp+4 > len(s) {
		return 0
	}
	v := 0
	for _, ch := range []byte(s[sp+1 : sp+4]) {
		if ch < '0' || ch > '9' {
			return 0
		}
		v = v*10 + int(ch-'0')
	}
	return v
}

// dialTarget 直连或经 SOCKS5 建到目标 IP:port。
// SOCKS5 链路（ciadpi 分片）只承载 IPv4：本实现的 socks5 协商用 ATYP=1（IPv4 地址），
// v6 目标发进去必被拒。所以 v6 目标一律直连——这是链路本身的固有限制，不是兜底：
// 非 directHost 的资源域候选里大量是 v6（hint 实测 Fastly v4 在国内基本不可用），
// 若把 v6 塞给 SOCKS 会整族失败，竞速里 v6 候选等于白试。
func dialTarget(ctx context.Context, ip, port string) (net.Conn, error) {
	d := &net.Dialer{}
	if socksAdr == "" || net.ParseIP(ip).To4() == nil {
		return d.DialContext(ctx, "tcp", net.JoinHostPort(ip, port))
	}
	c, err := d.DialContext(ctx, "tcp", socksAdr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	if err := socks5(c, ip, port); err != nil {
		c.Close()
		return nil, err
	}
	c.SetDeadline(time.Time{})
	return c, nil
}

func socks5(c net.Conn, ip, port string) error {
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	b := make([]byte, 2)
	if _, err := io.ReadFull(c, b); err != nil {
		return err
	}
	if b[0] != 5 || b[1] != 0 {
		return fmt.Errorf("socks5 协商失败 %d/%d", b[0], b[1])
	}
	// 地址类型必须两种都支持：受管域在 hosts 里同时指向 127.0.0.1 与 ::1，
	// 资源族（Fastly）的稳态活位又大量在 2606:50c0::/32。旧实现只发 ATYP=1，
	// v6 目标在这里被「需要 IPv4」直接打回，只能裸直连——裸连没有分片，
	// SNI 阻断下必然 RST，于是 v6 候选全是废位，冷启动首轮撞上去就是 502。
	p, err := strconv.Atoi(port)
	if err != nil || p <= 0 || p > 65535 {
		return fmt.Errorf("端口非法 %s", port)
	}
	var req []byte
	if v4 := net.ParseIP(ip).To4(); v4 != nil {
		req = append([]byte{5, 1, 0, 1}, v4...)
	} else if v6 := net.ParseIP(ip).To16(); v6 != nil {
		req = append([]byte{5, 1, 0, 4}, v6...)
	} else {
		return fmt.Errorf("地址非法: %s", ip)
	}
	req = append(req, byte(p>>8), byte(p&0xff))
	if _, err := c.Write(req); err != nil {
		return err
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil {
		return err
	}
	if rep[1] != 0 {
		return fmt.Errorf("socks5 CONNECT 被拒 %d", rep[1])
	}
	return nil
}

// ---------- HTTP 转发 ----------

// newUpstreamTransport 每个受管域各建一个（见 transportFor）。http.Transport 自身按
// host 维护空闲连接池，但 CloseIdleConnections 是实例级的——共享一个实例时，为某个域
// 换边缘会连带清掉其它域的空闲连接，等于让整页资源重走 TCP + TLS。
func (p *proxy) newUpstreamTransport(slow bool) *http.Transport {
	// 首响应预算按「实测档位」分，不按出口类型分：快档 3s、慢档 6s。
	// 慢链路上 3s 会把 4–6s 的正常响应误判成坏边缘再重发一遍（实测主页 6.78s、
	// 24 并发平均 4.63s）；而这条链路到底是快是慢由 noteLinkSpeed 的实测样本决定，
	// 与它是 wlan 还是 rmnet 无关。
	hto := headerFast
	if slow {
		hto = headerSlow
	}
	return &http.Transport{
		// 根因（v5.8.6 返工）：上游必须走 HTTP/1.1，不能开 h2。
		// h2 把一条连接上的所有并发流复用在一起，仓库主页一次开 30 多个子域请求，
		// 每个域只留 1 条 h2 连接 —— 于是某条边缘一旦开始静默丢包，整页几十个
		// 请求会同时挂在那一条连接上一起等 5s 首响应超时，而 h2 的流无法换连接重放。
		// 现场读数（2026-12-20）：ghrp.log「上游失败」1771 行，失败原因全部是
		// `http2: timeout awaiting response headers`，而「换边缘重放成功」只有 5 次
		// ——重放对 h2 近乎失效，这就是「主页一直转圈、点不动」的成因。
		// h1 下一条连接只跑一个请求：坏边缘只拖住它自己那一个，其余请求走别的连接，
		// 且失败后 replayOut 换边能真正生效（h1 可用)。
		ForceAttemptHTTP2: false,
		// TLSNextProto 给一个非 nil 空表，禁止 net/http 在 TLS 后协商 h2。
		TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
		// 首响应超时：竞速只判到 TLS 握手，握得上不等于边缘在服务这个前端。
		// 实测 185.199.108.133 对 objects.githubusercontent.com 握手 233ms，
		// 之后一个字节都不回，前台就是 12-20s 挂死。把预算压到 5s，让它尽早进换边缘重放。
		ResponseHeaderTimeout: hto,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host := addr
			if h, _, err := net.SplitHostPort(addr); err == nil {
				host = h
			}
			c, _, err := p.dialUpstream(ctx, strings.ToLower(host))
			return c, err
		},
	}
}

// transportFor 取该域自己的出站 Transport（懒建）。按域分开的唯一目的是让「换边缘」
// 只作废本域的空闲连接，不波及其它域在页面并发中已建好的连接。
func (p *proxy) transportFor(host string, slow bool) *http.Transport {
	// 键里带档位：快慢两档的首响应预算不同，CloseIdleConnections 又是实例级的，
	// 两套分开才不会一边换边一边把另一套的连接清掉。
	key := host
	if slow {
		key = host + "|s"
	}
	p.upMu.Lock()
	defer p.upMu.Unlock()
	if tr, ok := p.ups[key]; ok {
		return tr
	}
	tr := p.newUpstreamTransport(slow)
	p.ups[key] = tr
	return tr
}

// isArchiveMissEdge 判「这条边缘不服务归档」：归档域的请求被 3xx 弹到别的主机。
//
// 现场（2026-12-21，真重启后，三处对照）：
//   - 20.x 共享前置对 /owner/repo/tar.gz/<ref> 一律 301 → github.com/<同路径> → 404；
//   - 140.82.x.9（GitHub 自有段的归档前端）同路径直接 200 + 4,525,570B 真 gzip；
//   - 同段 .3 位是主站边缘，用归档 SNI 打它也只会 301 → 404。
//
// 所以「3xx 且 Location 的主机不是本域」就是该边缘不服务归档的确证（同域 302 是正常业务，
// 例如私有仓要登录，那种要原样返回）。它与资源族的「空壳 OK」「Site not found」同源，
// 处理也照同一口径：换一条边缘重放一次，仍不服务就回 502 让浏览器重试，
// 绝不把「301 到主站」透传给前台——那等于把用户送到一个 404 页。
// isArchiveFetchPath 判这条请求路径是不是归档下载形态
// （/owner/repo/{tar.gz,zip,tarball,zipball,legacy.tar.gz,legacy.zip}/<ref>）。
//
// 只有这些路径才存在「3xx 弹到别域 = 这条边缘不服务归档」的语义。codeload 的其它路径
// （根路径 / 是最常被直接打开的一条）对任何边缘都回 301 → github.com，那是它的正常业务：
// 现场（2026-12-21 验收）codeload 请求 / 被自有段边缘正常 301，旧判据不看路径一律当
// 「不服务归档」，把合法 301 打成 502。路径不落在归档形态上就原样透传。
func isArchiveFetchPath(p string) bool {
	lp := strings.ToLower(p)
	for _, seg := range []string{"/tar.gz/", "/zip/", "/tarball/", "/zipball/", "/legacy.tar.gz/", "/legacy.zip/"} {
		if strings.Contains(lp, seg) {
			return true
		}
	}
	return false
}

func isArchiveMissEdge(resp *http.Response, host, path string) bool {
	if len(archiveSet) == 0 || !archiveSet[strings.ToLower(hostOnly(host))] {
		return false
	}
	if !isArchiveFetchPath(path) {
		return false
	}
	if resp.StatusCode < 300 || resp.StatusCode >= 400 {
		return false
	}
	loc := strings.TrimSpace(resp.Header.Get("Location"))
	if loc == "" {
		return false
	}
	// 不引 net/url：这里只要主机段，剥掉 scheme 再截到第一个 /?# 即可，
	// 少了 URL 解析的各种容错分支，判断更直白（伪造 Location 也骗不过证书自证）。
	if i := strings.Index(loc, "://"); i >= 0 {
		loc = loc[i+3:]
	}
	if i := strings.IndexAny(loc, "/?#"); i >= 0 {
		loc = loc[:i]
	}
	loc = hostOnly(loc)
	if loc == "" {
		return false
	}
	return !strings.EqualFold(loc, hostOnly(host))
}

// coreHost 判断是否「主域」并返回裸域名（去掉可能的 :port，Host 头里带端口时也要认得）。
// 这几族根路径本就该出 2xx/3xx，回 400/405 只可能是边缘不对，不是业务答案。
func coreHost(h string) (string, bool) {
	if x, _, err := net.SplitHostPort(h); err == nil {
		h = x
	}
	h = strings.ToLower(h)
	switch h {
	case "github.com", "api.github.com", "codeload.github.com", "uploads.github.com", "gist.github.com":
		return h, true
	}
	return "", false
}

// badEdgeStatus：协议级错误的响应码。404 不算（仓库/文件不存在是正常业务答案），
// 400/405/501 是「这条边缘不服务这个前端」的特征（实测 20.6.7.16 对 github.com 回 400）。
func badEdgeStatus(code int) bool {
	return code == http.StatusBadRequest || code == http.StatusMethodNotAllowed || code == http.StatusNotImplemented
}

// isBadEdge 统一判「这条边缘不能服务当前前端」：协议级错误码、严格主域根路径 4xx、
// 以及资源域回的 Pages 错误页指纹。命中即坏边缘，应降级 IP 并换源重放。
func isBadEdge(resp *http.Response, r *http.Request) bool {
	if badEdgeStatus(resp.StatusCode) {
		return true
	}
	if strictRoot(r) && resp.StatusCode >= 400 && resp.StatusCode < 500 {
		return true
	}
	if resp.StatusCode == http.StatusNotFound && isFastlyFamily(hostOnly(r.Host)) {
		return isNotFoundEdgePage(resp)
	}
	// 资产域的空壳边缘：前置层（实测 koreacentral 一类）会对任意路径回
	// `200` + `Content-Type: text/plain` + `Content-Length: 4`，正文就是两个字 `OK`。
	// 真资产的 200 是 application/octet-stream，302 重定向不进这段。命中即判坏、
	// 换边缘重放，否则前台点下载就跳到一个只有 OK 的空白页。
	if resp.StatusCode == http.StatusOK && isAssetHost(hostOnly(r.Host)) {
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if strings.Contains(ct, "text/plain") && resp.ContentLength >= 0 && resp.ContentLength <= 16 {
			log.Printf("资产域空壳应答：%s 回 200 text/plain %dB，判坏边缘换源", hostOnly(r.Host), resp.ContentLength)
			return true
		}
	}
	return false
}

// strictRoot 借 Yoolk233/FastGithubForAndroid 的严格域口径（Config.kt 的 isStrict）：
// github.com / api / gist 这类网页型主域，根路径本该出 2xx/3xx，回 4xx 就说明这条边缘不对。
// 只收紧根路径，非根路径（真不存在的仓库）仍按 404 正常业务答案放行。
func strictRoot(r *http.Request) bool {
	if r.URL.Path != "/" {
		return false
	}
	h, ok := coreHost(r.Host)
	if !ok {
		return false
	}
	switch h {
	case "github.com", "api.github.com", "gist.github.com":
		return true
	}
	return false
}

// hostOnly 取归一化后的裸域名（去端口、小写）。
func hostOnly(h string) string {
	if x, _, err := net.SplitHostPort(h); err == nil {
		h = x
	}
	return strings.ToLower(h)
}

// isNotFoundEdgePage 判定响应体是否 GitHub Pages「Site not found」错误页。
// 背景：Fastly 坏边缘 TLS 握手成功后并不服务目标前端，回这份固定错误页（约 9115B）；
// 它不是对象真 404，若当业务答案直通前台，头像/资产就整页缺图卡住。peek 到的字节
// 必须回填进 resp.Body，放行路径不能丢掉响应首段。
func isNotFoundEdgePage(resp *http.Response) bool {
	const peek = 2048
	head := make([]byte, peek)
	m, err := io.ReadFull(resp.Body, head)
	head = head[:m]
	resp.Body = io.NopCloser(io.MultiReader(bytes.NewReader(head), resp.Body))
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		// 读取出错不判坏边缘，原样放行，避免把传输问题误降级
		return false
	}
	return strings.Contains(string(head), "Site not found") &&
		strings.Contains(string(head), "GitHub Pages")
}

// emptyAckMax 是「空壳应答」的正文上限：状态 200、正文只有 OK 这类几个字节的占位。
const emptyAckMax = 64

// isAckOnlyEdge 判「这条边缘接住了请求但不服务本域」：资源族回 200，正文却是占位空壳。
// 与 isNotFoundEdgePage 是同一类判据的两种壳——一种给 HTML「Site not found」，
// 一种给 200 + "OK"。现场（2026-12-21）：GitHub 共享前置对 raw 的任意路径
// （含不存在的路径）都回 200 + 4 字节 "OK"，头里 x-github-request-id 齐全。
// 这条判据必须同时存在于扫描线与请求线：扫描偶发漏一次，用户这一枪就会拿到 4 字节
// OK —— 页面资源缺件的直接原因，不能等下一轮扫描。
// 只对小响应读正文：ContentLength 已知且大于上限的对象一律不读，正常资源零开销。
func isAckOnlyEdge(resp *http.Response) bool {
	if resp.StatusCode != http.StatusOK {
		return false
	}
	if resp.ContentLength > emptyAckMax {
		return false
	}
	head := make([]byte, emptyAckMax)
	m, err := io.ReadFull(resp.Body, head)
	head = head[:m]
	resp.Body = io.NopCloser(io.MultiReader(bytes.NewReader(head), resp.Body))
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		// 读取出错不判坏边缘，原样放行（与 isNotFoundEdgePage 同一口径）
		return false
	}
	return looksLikeEmptyAck(string(head))
}

// forwardResponse 把上游响应原样回写给前台：复制响应头、状态码并转发 body，返回已写字节数与错误。// 非蜂窝出口走这里（原 io.Copy 语义，WiFi/有线的既有行为一点都不动）。
// forwardResponse 是快链路下的直连回吐：照抄上游头、把 body 一次性读进内存
// （上限 cacheMaxObj）后同时写回与落盘；不可缓存的对象仍走 io.Copy 流式。
// 指纹资源/`/assets/` 的 Cache-Control 在这里统一提升为一年 immutable——
// 镜像那条路已经在 serveMirror 里改过，直连这条不能漏，否则同一页面
// 一半资源长缓存、一半 60 秒过期，照样会反复回源。
func (p *proxy) forwardResponse(w http.ResponseWriter, r *http.Request, host string, resp *http.Response) (int64, error) {
	defer resp.Body.Close()
	copyRespHeaders(w, resp)
	if strings.HasPrefix(r.URL.Path, "/assets/") || isFingerprinted(r.URL.Path) {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	w.WriteHeader(resp.StatusCode)
	if r.Method == http.MethodHead || !cacheable(r, resp.StatusCode, resp.Header) {
		return io.Copy(w, resp.Body)
	}
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, cacheMaxObj+1))
	if rerr == nil && int64(len(body)) <= cacheMaxObj {
		wn, werr := w.Write(body)
		if werr == nil {
			p.cachePut(host, r, resp.StatusCode, resp.Header, body)
		}
		return int64(wn), werr
	}
	n, err := io.Copy(w, io.MultiReader(bytes.NewReader(body), resp.Body))
	if err == nil && rerr != nil {
		err = rerr
	}
	return n, err
}

// copyRespHeaders 回写上游响应头；两条出口路径共用这一份，避免各写一遍。
func copyRespHeaders(w http.ResponseWriter, resp *http.Response) {
	for k, v := range resp.Header {
		for _, x := range v {
			w.Header().Add(k, x)
		}
	}
}

// ---- v5.8.6 慢链路适配（v5.9.5 起按实测档位触发，不按出口类型）----
//
// 现象（2026-12-20 手机实测，出口 100.124.218.26/rmnet_data2，32 条上游全在慢链路）：
//   raw.githubusercontent.com/module.prop 回 502 耗 27.4s；codeload 取到一个 301 要 18.2s；
//   avatars.githubusercontent.com 12s 超时（curl rc=28）。同一批域在 WiFi 上 0.1–0.6s 出 2xx。
// 根因：慢链路上运营商侧对长连接做静默丢包——响应体传到一半就再没有新字节，但 TCP 不发 RST，
//   io.Copy 的 Read 一直阻塞到浏览器自己超时，用户看到的是"整页转圈、打不开"。
// 修法：链路处于慢档时给响应体加"连续 8s 无新字节即判死"，并从已写字节处用 Range 续取
//   （只认 206；同一响应最多续 3 次）。停滞判据与续取是同一条传输路径的两段，不是兜底。
//
// 档位判定只看实测速率（noteLinkSpeed），出口类型（rmnet / wlan）只用于诊断与切网清样本，
// 不参与任何预算：运营商改策略后模块跟着实测走，不需要改代码。
const (
	bodyStallSlow = 15 * time.Second
	// bodyStallFirst 是「首块正文」的等待上限：响应头已经回来、正文第一块却迟迟不来，
	// 是蜂窝丢包重传的典型形态（实测 10KB 拖 12.7s）。此时一个字节都还没写给客户端，
	// 换边缘重放代价为零，所以首块只给 3.5s，超过就换，而不是陪着等 15s。
	bodyStallFirst = 3500 * time.Millisecond
	bodyResumeMax  = 3
	routeCacheTTL  = 60 * time.Second
	// 蜂窝上「小响应体」先整段读完再回写：静态资源（githubassets 的 js/css/svg）
	// 大多 3–200KB，读齐一次通常几十 ms，但一条劣化边缘会在传输中丢包重传，
	// 10KB 拖 12.7s。字节还没写给客户端之前换边缘重放是安全的——这就是把
	// 「转圈点不了」从体验里直接消掉的那一步，而不是等 15s 停滞再截断。
	bodyBufMax   = 256 << 10
	bodyStallBuf = 4 * time.Second
	// bpsSampleMax 是「这次传输的耗时够不够干净」的门槛：只有整段读完在这之内，
	// 才算没被同页并发挤占，才配当吞吐样本。超过它的只当作慢请求留痕，不参与排序，
	// 否则并发一高，好边缘会被自己人量成劣化（自伤式降级）。
	//
	// 缺陷记录（v5.8.10）：这条 1.5s 门槛是**按 WiFi 定的绝对耗时**，搬到蜂窝上就废了——
	// 蜂窝一条 278KB 的仓库页本来就要 6–11s，样本一律超门槛被丢，`edges[].bps` 永远是 0，
	// 排序退化成一味按握手耗时，于是反复选到「握手 200ms、传体 30KB/s」的边缘，
	// 现场就是主页 25.7s（等头 14.4s + 传体 11.3s）。门槛必须按链路分档，且按**速率**判，
	// 不能按绝对耗时判——慢链路本来就没有 1.5s 传完的大正文。
	bpsSampleMax     = 1500 * time.Millisecond
	bpsSampleMaxSlow = 20 * time.Second
	// linkSampleMinBytes 是「够格当链路档位样本」的正文下限：favicon 这类几百字节的
	// 响应由慢启动主导，量不出链路速率，只配当边缘样本、不配当链路样本。
	linkSampleMinBytes = 32 << 10
)

var (
	errBodyStall = errors.New("响应体停滞（慢档链路）")
	routeMu      sync.Mutex
	routeCache   = map[string]routeHit{}
)

type routeHit struct {
	mobile bool
	at     time.Time
}

// upConn 记录本次请求真正连上的上游 IP：transport 在别的 goroutine 里拨号，必须加锁。
type upConn struct {
	mu sync.Mutex
	ip string
}

func (c *upConn) set(ip string) {
	c.mu.Lock()
	c.ip = ip
	c.mu.Unlock()
}

func (c *upConn) get() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ip
}

// setMobile 记录出口类型，只用于日志与切网清样本；不参与任何预算分档（v5.9.5 起）。
func (p *proxy) setMobile(v bool) {
	var n int32
	if v {
		n = 1
	}
	// 链路一换，吞吐样本立刻作废：WiFi 下的 3MB/s 和蜂窝下的 40KB/s 不是同一条链路，
	// 混在一起排会按旧链路的结论排错。只在值真的变化时清，避免每请求都清。
	if atomic.SwapInt32(&p.mobile, n) != n {
		kind := "WiFi/有线"
		if v {
			kind = "流量（rmnet）"
		}
		log.Printf("出口类型变化：%s（档位仍由实测速率决定，不跟随出口类型）", kind)
		p.resetEdgeSpeed()
		// 链路一换，可达性结论同样作废，不只是吞吐样本：WiFi 下被 QoS 掉的边缘
		// 换到蜂窝可能是唯一活路，反之亦然。旧口径只清速率、不清失败表与租约，
		// 现场（2026-12-21 18:12）WiFi→流量→WiFi 之后，gist 在池子仍指向 185.199.x 的情况下
		// 连打六枪全 502——上一段链路记下的判死与租约还压在新链路上。
		// 只清「软失败」（超时/RST 这类证明不了边缘坏的记录，TTL 60s）与租约；
		// 证书错误、协议级错误是边缘自身的确定性事实，跨链路仍然成立，必须留着。
		p.purgeSoftEdges()
	}
}

// purgeSoftEdges 在链路切换时作废软失败与租约（硬判死保留）。
func (p *proxy) purgeSoftEdges() {
	var dropped int
	p.edgeMu.Lock()
	for k, st := range p.edges {
		if st == nil {
			delete(p.edges, k)
			continue
		}
		if !st.deadAt.IsZero() && st.ttl > 0 && st.ttl <= ipFailTTLSoft {
			delete(p.edges, k)
			dropped++
		}
	}
	p.pref = map[string]string{}
	p.lease = map[string]time.Time{}
	p.edgeMu.Unlock()
	// 候选缓存也是按旧链路算出来的结论，一并作废
	p.resMu.Lock()
	p.resCache = map[string]resEntry{}
	p.resMu.Unlock()
	if dropped > 0 {
		log.Printf("链路切换：作废 %d 条软失败记录与全部域级租约", dropped)
	}
}

// slowLink 读链路档位（1=慢档）。缺省快档，就是原本 WiFi 那一套参数。
func (p *proxy) slowLink() bool { return atomic.LoadInt32(&p.linkSlow) == 1 }

// slowConfirmed 报告慢档是否已被实测确认（linkStreak 已到 -2 及以下）。
// 切网后 resetLinkSample 把档位暂定成慢档、linkStreak = -1：预算先放宽（预算是上限，
// 放宽不花钱），但并发面不收窄——收窄要等真正确认了慢再收（见 raceUpstream 的 width）。
func (p *proxy) slowConfirmed() bool {
	p.linkMu.Lock()
	defer p.linkMu.Unlock()
	return p.linkStreak <= -2
}

// noteLinkSpeed 用一次「有实质字节」的传输样本更新链路档位。
//
// 为什么不再按出口类型分档（v5.9.5 根因）：闸门、预算、校验该不该放宽，取决于
// 「这条链路此刻有多快」，不取决于它是 wlan 还是 rmnet。出口类型是运营商随时会改的
// 外部事实：按它写死两套参数，运营商改了策略（提速、换路由、限速）模块还按旧标签跑，
// 用户看到的就是「WiFi 好好的，流量就又慢又怪」，而且改一次要改一堆常量。
// 改成实测后，WiFi 与流量跑同一套代码、同一套参数，快慢由样本自己分出来。
//
// 门槛用 bpsFastEnough（256KB/s，与排序的「够快」同一口径）；连续 2 次同向才翻档。
func (p *proxy) noteLinkSpeed(bps int64) {
	if bps <= 0 {
		return
	}
	p.linkMu.Lock()
	defer p.linkMu.Unlock()
	if bps >= bpsFastEnough {
		if p.linkStreak < 0 {
			p.linkStreak = 0
		}
		p.linkStreak++
		if p.linkStreak >= 2 {
			atomic.StoreInt32(&p.linkSlow, 0)
		}
		return
	}
	if p.linkStreak > 0 {
		p.linkStreak = 0
	}
	p.linkStreak--
	if p.linkStreak <= -2 {
		atomic.StoreInt32(&p.linkSlow, 1)
	}
}

// resetLinkSample 链路一换就清档位与计数：旧链路的样本不代表新链路。
//
// 为什么切网后落到慢档而不是快档（根因修复，2026-12-21 第 5 项现场）：
// 切网那一瞬对新链路一条样本都没有。旧实现这里写死 0（快档），等于拿上一张网
// （绝大多数时候是 WiFi）的预算去赌新链路——dialPerIP 3s、edgeVerifyTo 2s。
// 而蜂窝上分片 ClientHello 的握手常态就超 3s、首字节 4–6s（见 headerSlow 处的现场注释）。
// 后果：切网后 16 条候选两波全灭 → forget + 丢弃解析缓存 → 后台补扫 → 同一请求只能
// 等满 15s 超时或吐 502。而翻档要等一次 ≥32KB 的成功传输，成功又必须先过 3s 握手，
// 鸡生蛋。2026-12-21 19:31 / 19:33 两次实测：WiFi→蜂窝后三枪 15.0s / 14.9s / 15.0s
// 全废，直到靠一次 532KB 的重放成功才判成慢档。
//
// 两个方向的代价不对称：误判慢只是把预算放大（预算是上限，不是延迟——正常边缘
// 200–500ms 照样立刻出结果）；误判快就是整域 15 秒白屏加 502。所以无样本的缺省
// 必须取宽容的一侧。有两次实测快样本（bpsFastEnough × 2）就翻回快档，
// WiFi 首屏几百毫秒内自然纠正，不影响原本的快链路体验。
func (p *proxy) resetLinkSample() {
	p.linkMu.Lock()
	// 记一次慢向：noteLinkSpeed 要连续两次快样本（-1 → 0 → 1 → 2）才翻回快档，
	// 避免切网后第一条恰好快的样本就把预算收紧、第二条再撞慢。
	p.linkStreak = -1
	p.linkMu.Unlock()
	atomic.StoreInt32(&p.linkSlow, 1)
}

// linkSettleWindow：链路切换后视为「网络仍在换手」的时长。
// 依据：2026-12-21 17:22 与 17:26 两次现场——关 WiFi 后 1 秒发请求，接口还没拆完，
// 16 条候选在 t+11s 起陆续全不合格，18.2s 吐出 502；而同一域在 t+17s 起 1.2s 就拿 200。
// 换手期运营商侧会回插入页/RST，内核还留着默认路由，这不是边缘坏，是链路没好。
// 30 秒覆盖「接口拆除 → 蜂窝附着 → 首批握手可成功」的完整跨度。
const linkSettleWindow = 30 * time.Second

// linkSettling 报告当前是否处在切网稳定窗内。
func (p *proxy) linkSettling() bool {
	t := atomic.LoadInt64(&p.linkAt)
	if t == 0 {
		return false
	}
	return time.Since(time.Unix(0, t)) < linkSettleWindow
}

// watchLink 盯「本地网卡地址集合」的变化：WiFi↔蜂窝互切、换 AP、数据开关都算链路切换。
//
// 缺陷（v5.8.7 现场）：链路换了，记忆没换。上一张网里验活的边缘、选中的优边、解析缓存、
// 连接池里的 TCP（源地址已经变了），全都只对旧链路成立。切换后第一批请求先撞这批死记忆，
// 每次失败还被写进 10 分钟坏边缘表 —— 于是「切一次网要撕裂很久才上得去」。
// 2026-12-20 19:29 切网后日志成片 `已知好 IP … i/o timeout，立即竞速重选` 就是这个。
//
// 口径：链路一变就把跨网记忆全部清空、按新链路重新选路，不保留任何旧结论。
func (p *proxy) watchLink(domains []string, every time.Duration) {
	last := linkSig()
	for {
		time.Sleep(every)
		cur := linkSig()
		if cur == last {
			continue
		}
		// 先把 linkAt 置位：后续拨号据此进入换手期门控，等出口落定再建连。
		// 必须早于等待——门控的判据是「刚切换过」，不能等清完池才算切换开始。
		atomic.StoreInt64(&p.linkAt, time.Now().UnixNano())
		// 再等出口真正落定（见 waitEgressStable）。清池要清在「新出口已定」之后：
		// 早清只是把旧连接扔掉，紧接着的拨号又会建在旧出口上，等于没清。
		eg := p.waitEgressStable(3 * time.Second)
		log.Printf("链路切换：%s → %s，出口落定在 %s，清空连接池与选路记忆并重新选路", last, cur, eg)
		last = cur
		p.resetLinkState(domains)
		// 切网后 ciadpi 的分片参数还停在旧链路，立即撞一轮新链路参数（异步，见 warmLink）。
		go p.warmLink(domains)
		// 稳定窗从「出口落定」起算：换手期的宽容判断要覆盖的是落定之后那段。
		atomic.StoreInt64(&p.linkAt, time.Now().UnixNano())
	}
}

// warmLink 切网后撞参：ciadpi 的分片参数按「目标 IP」缓存在内存里（-u 3600），
// -y 那份表开机被截断、退出也不回写，所以它从来不知道「链路变了」这回事。
// 切网后旧链路学到的分片参数在新链路上失效（GFW 检测点/路径变了），TLS 握手被
// GFW 静默掐断，请求只能在首响应预算上挂死——验收第 5 项「切回 WiFi 15s/000、
// 二枪回不到 0.1s」的根因就是这一层，6.0.7 只修了「建连旧出口」，没修它。
//
// 修法：resetLinkState 清完选路记忆后，这里对走真实 GitHub 边缘的域并发做一轮
// 「只握手、不发请求」的轻量 TLS（dialUpstream 握手成功即关），把新链路的分片
// 参数先撞进 ciadpi 缓存。撞参同时触发竞速重选优边，所以切网后用户首枪就是
// 「热参数 + 热优边」，不用再替用户现场撞第一枪。
func (p *proxy) warmLink(domains []string) {
	// 切网抖动（WiFi 关→蜂窝→WiFi 连加 IPv6）会在几百 ms 内连触发多次 linkSig 变化，
	// 每次 resetLinkState 都全量撞参是浪费；稳定窗（30s）内只撞一次。
	warmLinkMu.Lock()
	if time.Since(warmLinkAt) < linkSettleWindow {
		warmLinkMu.Unlock()
		return
	}
	warmLinkAt = time.Now()
	warmLinkMu.Unlock()

	// 与 warmup.sh 的 ST_WARMUP_PARA 同口径：并发压在 ciadpi 连接上限之下，
	// 既不打满 ciadpi，也把「域数 × 单域耗时」摊成「域数 / 路数 × 单域耗时」。
	const para = 6
	sem := make(chan struct{}, para)
	var wg sync.WaitGroup
	for _, h := range domains {
		h := h
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			// 只握手、不读正文：撞参发生在 ClientHello 分片这一步，握手成功即已学下。
			// 6s 上限与 warmup.sh 的 -m 8 同量级；单域撞不出不判死，交给首枪竞速兜底。
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			c, ip, err := p.dialUpstream(ctx, h)
			if err == nil {
				log.Printf("切网撞参：%s → %s 已重学新链路分片参数", h, ip)
				c.Close()
			} else {
				log.Printf("切网撞参：%s 未完成（%v），不判死，交由首枪竞速", h, err)
			}
		}()
	}
	wg.Wait()
}

// linkSig 是链路指纹：所有 up 且非回环网卡的「名字=地址」，排序后拼起来。
// 直接读内核网卡表，不 spawn 进程、不依赖 netd 的内部状态。
func linkSig() string {
	ifs, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var parts []string
	for _, in := range ifs {
		if in.Flags&net.FlagLoopback != 0 || in.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := in.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.IsLinkLocalUnicast() || ipn.IP.IsLinkLocalMulticast() {
				continue
			}
			parts = append(parts, in.Name+"="+ipn.IP.String())
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

// resetLinkState 清空一切「只在上一张网上成立」的状态。
func (p *proxy) resetLinkState(domains []string) {
	// 1) 连接池：源地址变了，里面空闲的 TCP 都已经是死连接
	p.upMu.Lock()
	for _, tr := range p.ups {
		tr.CloseIdleConnections()
	}
	p.ups = map[string]*http.Transport{}
	p.upMu.Unlock()
	// 2) 选路记忆：边缘可用性、延迟、吞吐都是按张网测出来的
	p.edgeMu.Lock()
	p.edges = map[string]*edgeState{}
	p.pref = map[string]string{}
	p.verified = map[string]time.Time{}
	p.lease = map[string]time.Time{}
	p.edgeMu.Unlock()
	if p.edgePath != "" {
		os.Remove(p.edgePath) // 坏边缘表落盘也清，否则重启后旧网的记忆又回来
	}
	// 2.5) 扫描表不清。这是最容易做错的一处，必须写清为什么：
	// 表里存的是两样东西——「哪些 IP 通」与「谁最快」。
	//   通不通：跨链路高度相关，GitHub 官方边缘在 WiFi 与蜂窝上都可达；
	//           删名单只会让用户重新等一次全量扫描，而慢的原因不在这里。
	//   谁最快：只在上一张网上成立，换网后必须重测。
	// 所以这里只丢掉「选择缓存」（域 → 上次选中的 IP），名单与耗时保留，
	// 由第 4 步把耗时按新链路逐条复测，fastList 的排序随之纠正。
	// 上一轮实现在这里整表清空 + kickScan 全量扫，等于把刚验好的名单扔掉
	// 再花几十秒重建——用户直接指出这是挤牙膏，此处修正。
	p.scan.mu.Lock()
	p.scan.cache = map[string]string{}
	p.scan.mu.Unlock()
	// 3) 解析缓存、补扫防抖、出口判定的 60s 记忆
	p.resMu.Lock()
	p.resCache = map[string]resEntry{}
	p.resMu.Unlock()
	p.kickMu.Lock()
	p.kickAt = map[string]time.Time{}
	p.kickMu.Unlock()
	routeMu.Lock()
	routeCache = map[string]routeHit{}
	routeMu.Unlock()
	// 3.5) 链路档位：旧链路快慢不代表新链路，清零后按新样本重新分档
	p.resetLinkSample()
	// 4) 换链路后不主动复测，靠请求侧实测纠正排序。
	// 名单、耗时一律保留（通不通跨链路高度相关，删了只会让用户再等一次全量扫描）；
	// 第 2 步已清掉「域 → 上次选中的 IP」，所以新链路上第一个请求必然走并发竞速，
	// 由 noteEdgeOK 实测出当前链路真实耗时、由 dropPref + kickScan 淘汰劣化边缘，
	// 几百毫秒内就把 fastList 的排序拉回正确方向。
	// 不在换网瞬间批量复测，是因为一次切网就是一次完整的 TLS 风暴
	// （35 域 × 4 条 ≈ 0.84MB），而此刻用户很可能只是从 WiFi 走到楼下、
	// 并没有打开 GitHub——没被访问的域不需要新鲜度。
	_ = domains
}

// routeIsMobile 问内核「去往 ip 的路由落在哪个网卡」，dev rmnet* 即蜂窝。
func routeIsMobile(ip string) bool {
	routeMu.Lock()
	if h, ok := routeCache[ip]; ok && time.Since(h.at) < routeCacheTTL {
		routeMu.Unlock()
		return h.mobile
	}
	routeMu.Unlock()

	bin := "ip"
	if _, err := os.Stat("/system/bin/ip"); err == nil {
		bin = "/system/bin/ip"
	}
	out, err := exec.Command(bin, "route", "get", ip).Output()
	mobile := err == nil && strings.Contains(string(out), " dev rmnet")

	routeMu.Lock()
	routeCache[ip] = routeHit{mobile: mobile, at: time.Now()}
	routeMu.Unlock()
	return mobile
}

// forwardResponseMobile 慢档链路的回写：首块等太久就换边重放，其余交给 copyBodyResume。
// （名字保留历史叫法；触发条件是 slowLink，与出口是 wlan 还是 rmnet 无关。）
//
// 为什么要单独盯「首块」：蜂窝现场（2026-12-20）同一批 URL 时快时慢，慢的那条
// 是「响应头回来了、正文第一块十几秒才到」——15s 停滞阀值刚好卡在它之后，
// 用户看到的就是「白屏转圈，然后突然全出来」。此时我们还一个字节都没写给客户端，
// 换边缘重放是安全且免费的；一旦等下去，这十几秒就是纯损失。
// 正常响应首块就在一个 RTT 内到达，这一步不增加任何等待。
func (p *proxy) forwardResponseMobile(w http.ResponseWriter, out *http.Request, resp *http.Response, ip string, replay func() (*http.Response, error)) (int64, error) {
	host := hostOnly(out.Host)
	// 可缓存的静态资源不走下面那套「首块 + 断点续取」：
	// 那套逻辑是为慢链路上的大文件传给一半丢包设计的，而静态资源真正需要的是
	// 「第一次读完就落盘，之后这个 URL 再也不碰链路」。所以这里一次读完、写回、落盘。
	if cacheable(out, resp.StatusCode, resp.Header) {
		copyRespHeaders(w, resp)
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, cacheMaxObj+1))
		resp.Body.Close()
		if rerr != nil && len(body) == 0 && replay != nil {
			// 一个字节都没读到：按慢链路原有口径换一条边缘再试一次。
			log.Printf("首块 %s 在 %s 内没到（%v），换边缘重放", host, bodyStallFirst, rerr)
			p.markEdgeSlow(host, ip)
			if r2, e2 := replay(); e2 == nil {
				b2, e3 := io.ReadAll(io.LimitReader(r2.Body, cacheMaxObj+1))
				r2.Body.Close()
				if e3 == nil || len(b2) > 0 {
					resp = r2
					body, rerr = b2, e3
				}
			}
		}
		if len(body) == 0 {
			if rerr != nil {
				// 502 必须留一行：这条分支是「换边重放过、仍一个字节都没读到」，用户看到的
				// 就是坏页面。旧版这里直接写头返回、不写任何日志，事后无法指认是哪个域、
				// 走的哪条出口 IP、错在什么阶段。
				log.Printf("[req] 502 host=%s stage=firstbody ip=%s err=%v", host, ip, rerr)
				w.WriteHeader(http.StatusBadGateway)
				return 0, rerr
			}
			w.WriteHeader(resp.StatusCode)
			return 0, nil
		}
		w.WriteHeader(resp.StatusCode)
		wn, werr := w.Write(body)
		if werr == nil && int64(len(body)) <= cacheMaxObj {
			p.cachePut(host, out, resp.StatusCode, resp.Header, body)
		}
		return int64(wn), werr
	}
	var first []byte
	if resp.ContentLength != 0 {
		b, err := readChunk(resp.Body, bodyStallFirst)
		if err != nil && len(b) == 0 {
			resp.Body.Close()
			if replay != nil {
				log.Printf("首块 %s 在 %s 内没到（%v），换边缘重放", host, bodyStallFirst, err)
				p.markEdgeSlow(host, ip)
				if r2, e2 := replay(); e2 == nil {
					if b2, e3 := readChunk(r2.Body, bodyStallFirst); len(b2) > 0 {
						resp = r2
						first = b2
					} else {
						r2.Body.Close()
						log.Printf("换边缘首块仍未到（%s，%v）", host, e3)
					}
				}
			}
		} else {
			first = b
		}
	}
	copyRespHeaders(w, resp)
	w.WriteHeader(resp.StatusCode)
	var n int64
	if len(first) > 0 {
		wn, _ := w.Write(first)
		n += int64(wn)
	}
	m, err := p.copyBodyResumeFrom(w, out, resp, n)
	return n + m, err
}

// readChunk 读第一块正文，连续 stall 内没有新字节即返回（不读到 EOF，只求首块）。
func readChunk(src io.Reader, stall time.Duration) ([]byte, error) {
	type res struct {
		b   []byte
		err error
	}
	ch := make(chan res, 1)
	go func() {
		buf := make([]byte, 32*1024)
		n, err := src.Read(buf)
		if n > 0 {
			b := make([]byte, n)
			copy(b, buf[:n])
			ch <- res{b: b}
			return
		}
		ch <- res{err: err}
	}()
	t := time.NewTimer(stall)
	defer t.Stop()
	select {
	case r := <-ch:
		return r.b, r.err
	case <-t.C:
		return nil, errBodyStall
	}
}

// copyBodyStall 边读边写，连续 stall 秒没有新字节就返回 errBodyStall（已写字节数照常返回）。
func copyBodyStall(dst io.Writer, src io.Reader, stall time.Duration) (int64, error) {
	type chunk struct {
		b   []byte
		err error
	}
	ch := make(chan chunk, 4)
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				b := make([]byte, n)
				copy(b, buf[:n])
				ch <- chunk{b: b}
			}
			if err != nil {
				ch <- chunk{err: err}
				return
			}
		}
	}()
	var written int64
	timer := time.NewTimer(stall)
	defer timer.Stop()
	for {
		select {
		case c := <-ch:
			if len(c.b) > 0 {
				n, werr := dst.Write(c.b)
				written += int64(n)
				if werr != nil {
					return written, werr
				}
			}
			if c.err != nil {
				return written, c.err
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(stall)
		case <-timer.C:
			return written, errBodyStall
		}
	}
}

// resumable 判该响应能不能按字节续取：只有 200、声明 Accept-Ranges: bytes 且长度已知时才成立。
//
// 缺陷记录（v5.8.9）：Accept-Ranges 是**上游缓存层**声明的，不代表应用前端真的支持区间取。
// 实测（2026-12-20，纯蜂窝）：对 github.com 仓库页发 `Range: bytes=1000-`，边缘回
// `400 Bad Request` / 1440 B 的 GitHub 自家错误页；而 `Range: bytes=999999-`（越界）反而回 200
// 全文——说明这类 HTML 前端根本不解析区间，是缓存层在替它应答。
// 于是「蜂窝正文停滞 → 带 Range 续取 → 边缘回 400 → 错误页字节接在正文后面」就成了
// 「切网后仓库页/发布页报 400、主页转圈点不动」的成因：400 不是网络给的，是我们自己发的 Range 招来的。
// 应用页（HTML）与 GitHub Web 族一律不续取，改成掐断连接让浏览器干净重取。
func resumable(resp *http.Response, host string) bool {
	if resp.StatusCode != http.StatusOK || resp.ContentLength <= 0 {
		return false
	}
	if !strings.EqualFold(resp.Header.Get("Accept-Ranges"), "bytes") {
		return false
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type"))), "text/html") {
		return false
	}
	return !isGitHubWeb(host) && !strings.EqualFold(host, "gist.github.com")
}

// copyBodyResume 在蜂窝出口上回写响应体：停滞就关掉这条上游、带 Range 从已写位置续取。
// pre 是调用方已经写给客户端的字节数（首块），续取的起点必须把它算进去，否则会重复写。
func (p *proxy) copyBodyResumeFrom(w http.ResponseWriter, out *http.Request, resp *http.Response, pre int64) (int64, error) {
	host := hostOnly(out.Host)
	var written int64
	resumes := 0
	if !resumable(resp, host) || out.Method != http.MethodGet {
		defer resp.Body.Close()
		n, err := copyBodyStall(w, resp.Body, bodyStallSlow)
		written += n
		if errors.Is(err, errBodyStall) {
			// 不能续取的响应（GitHub 应用页 HTML 等）停滞在这里：正文已经写出去一半，
			// 再「安静地结束」等于把一个缺尾巴的页面交给浏览器——它既不报错也不重取，
			// 用户看到的就是半张页、按钮点不动。掐断客户端连接，让浏览器按正常失败重取。
			log.Printf("体停滞 %s：不可按字节续取，已写 %d B，掐断连接让前端重取", host, written)
			panic(http.ErrAbortHandler)
		}
		return written, err
	}
	for {
		n, err := copyBodyStall(w, resp.Body, bodyStallSlow)
		written += n
		resp.Body.Close()
		if !errors.Is(err, errBodyStall) {
			return written, err
		}
		if resumes >= bodyResumeMax {
			log.Printf("体停滞 %s：已续取 %d 次仍无新字节，掐断连接让前端重取（已写 %d B）", host, resumes, written)
			panic(http.ErrAbortHandler)
		}
		resumes++
		req := out.Clone(out.Context())
		req.Header.Set("Range", "bytes="+strconv.FormatInt(pre+written, 10)+"-")
		if et := resp.Header.Get("ETag"); et != "" {
			req.Header.Set("If-Range", et)
		}
		r2, err2 := p.transportFor(host, p.slowLink()).RoundTrip(req)
		if err2 != nil {
			log.Printf("体停滞续取失败 %s: %v，掐断连接让前端重取（已写 %d B）", host, err2, written)
			panic(http.ErrAbortHandler)
		}
		if r2.StatusCode != http.StatusPartialContent {
			r2.Body.Close()
			log.Printf("体停滞续取未获 206（%s 回 %d），掐断连接让前端重取（已写 %d B）", host, r2.StatusCode, written)
			panic(http.ErrAbortHandler)
		}
		log.Printf("体停滞续取 %s 第 %d 次：从 %d B 起", host, resumes, pre+written)
		resp = r2
	}
}

// slowReq 是慢请求打点门槛：低于它的请求不进日志，避免被正常流量刷屏。
const slowReq = 1500 * time.Millisecond

// logSlowReq 只对超过门槛的请求分段打点：「等上游就绪」= 进来到响应头回齐，
// 「传体」= 回写 body 耗时，「总」= 从进来到写完。前台转圈到底卡在握手/排队、等响应头、
// 还是传 body，靠这三段区分；快请求直接跳过。
func logSlowReq(host string, code int, t0, tReady time.Time, size int64) {
	tEnd := time.Now()
	total := tEnd.Sub(t0)
	if total < slowReq {
		return
	}
	log.Printf("慢请求 %s code=%d 就绪=%s 传体=%s 总=%s size=%d",
		host, code, tReady.Sub(t0).Round(time.Millisecond),
		tEnd.Sub(tReady).Round(time.Millisecond), total.Round(time.Millisecond), size)
}

// markBadEdge 把该域刚用过的那条边缘降级：撤掉选中位，并按 (域,IP) 判死。
// 只波及这一个域——同一条 IP 在别的域上可能正是好位（实测 8000::133 对 raw 可用、
// 对 avatars 恒 000），旧版在这里按 IP 全局拉黑，把 raw 一起拖死。
func (p *proxy) markBadEdge(host string) {
	ip := p.prefOf(host)
	if ip == "" {
		return
	}
	p.dropPref(host, ip)
	// 协议级错误是硬证据（这条边缘确实回了坏应答），按满额记。
	p.markEdgeDead(host, ip, 0)
	log.Printf("边缘降级 %s 对 %s 回过协议级错误，按域进失败表 %s", ip, host, ipFailTTL)
}

// replayOut 首跳网络失败后换边缘重放——**最多 1 次**，照 FastGithub 的口径：
// 它的 DNS 只回一条最快 IP，失败就等下一次查询，从不做请求期多次重放。
// 我们原来固定重放 3 次、每次吃 ResponseHeaderTimeout 5s，实测把资源域拉到
// 12.0s 打满浏览器超时（ghrp.log 里「换边缘重放失败（第 1/2/3 次）」连续三段）。
// 判死边缘交给 markBadEdge 落盘，下一次请求由扫描表换边，不在本次请求里连撞。
// 只在无请求体时调用：有体 POST 重放会重复提交，宁可原样返回。
func (p *proxy) replayOut(out *http.Request, r *http.Request) (*http.Response, error) {
	host := hostOnly(r.Host)
	// 请求方已经走了（context canceled）：重放没有落点，更不能拿它当「边缘回坏应答」
	// 的证据。判死表只接受真正的协议级/传输级失败，见 2026-12-24 隔夜现场注释。
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	p.markBadEdge(host)
	tr := p.transportFor(host, p.slowLink())
	tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(out.Clone(r.Context()))
	if err == nil {
		log.Printf("上游失败后换边缘重放成功（%s，1 次）", host)
		return resp, nil
	}
	log.Printf("换边缘重放失败（%s，1 次）: %v", host, err)
	return nil, err
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	t0 := time.Now()
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.URL.Scheme = "https"
	out.URL.Host = r.Host
	// 记下本次真正连上的上游 IP：蜂窝出口判据要拿它问内核路由（不写死任何地址）。
	// 放在 Clone 之后、RoundTrip 之前，replayOut 的 Clone 会继承同一个 ctx trace。
	var uc upConn
	out = out.WithContext(httptrace.WithClientTrace(out.Context(), &httptrace.ClientTrace{
		GotConn: func(ci httptrace.GotConnInfo) {
			if a, ok := ci.Conn.RemoteAddr().(*net.TCPAddr); ok {
				uc.set(a.IP.String())
			}
		},
	}))
	// 有体请求（POST 等）无法安全重放，原样返回首跳结果，不能重复提交。
	replayable := r.Body == nil || r.ContentLength == 0
	host := hostOnly(r.Host)
	// 本地缓存优先：命中就直接从磁盘回吐，不经镜像站、不占上游带宽、不看浏览器缓存脸色。
	// 这一层是「子页转圈」的正面解法——浏览器缓存会被编码分裂击穿、会被清、会被切链路打断，
	// 而模块自己的缓存不受这三件事影响。
	if cacheHostOK(host) {
		if cm, cf, ok := p.cacheGet(host, r); ok {
			serveCached(w, r, cm, cf)
			return
		}
	}
	// 镜像渠道分两档（真源在 config：RS_MIRROR_HARD 是硬档，RS_MIRROR 里的其余是软档）：
	//   硬档（isAssetHost：objects / release-assets）——这两族直连拿不到字节，镜像主路，
	//     没成就回落直连（serveMirror 串行）。
	//   软档（其余 githubusercontent 静态族 + githubassets）——镜像只是「多出来的一条渠道」，
	//     和直连同时起跑、谁先给合格响应头谁写回；镜像站寿终时这条域照旧走直连竞速。
	// 不能用 302：github.com 的 CSP 只认 github.githubassets.com，跳到镜像域会被浏览器拒绝执行，
	// 网络层全 200、页面却缺 JS/CSS（2026-12-20 现场定位）。所以资源 URL 必须留在原域。
	// 走不走镜像不由配置单方面决定：只有同一份池里「这一轮实测测通了该域镜像、且带回了站 IP」才放行。
	mStation := ""
	var mch chan raceRes
	if m := mirrorFor(host); m != "" {
		if ips := p.mirrorHitFor(host, m); len(ips) > 0 {
			mStation = m
			if isAssetHost(host) {
				if p.serveMirror(w, r, host, m, ips, out) {
					return
				}
				log.Printf("镜像这条路本次未成，回落直连 host=%s station=%s", host, m)
			} else if replayable {
				mch = make(chan raceRes, 1)
				go func(st string, sips []string) {
					rs, e := p.mirrorFetch(r, out, host, st, sips)
					mch <- raceRes{resp: rs, err: e}
				}(m, ips)
			}
		} else {
			log.Printf("镜像候选本轮未测通，走直连 host=%s station=%s", host, m)
		}
	}
	tr := p.transportFor(host, p.slowLink())

	// coldStart：该域在当前链路上还没有任何一条验证通过的 IP（刚开机或刚换链路）。
	// 这种情况下首轮竞速已经证明「排最前的几条都不通」，再重放一次只是把同一批
	// 死位再试一遍，白等一轮超时。此时应该立刻失败、把补扫交给后台，浏览器重试
	// 时用的已是新名单——比让用户盯着白屏十几秒强。
	coldStart := p.prefOf(host) == ""

	var resp *http.Response
	var err error
	if mch != nil {
		// 软镜像域并行竞速：直连与镜像同时起跑，先拿到合格响应头的那条上场写回。
		// mirrorFetch 只抢响应头、不碰 ResponseWriter，所以两条通道不会抢写。
		dctx, dcancel := context.WithCancel(out.Context())
		defer dcancel()
		dch := make(chan raceRes, 1)
		go func() {
			rr, ee := tr.RoundTrip(out.WithContext(dctx))
			dch <- raceRes{resp: rr, err: ee}
		}()
		select {
		case d := <-dch:
			resp, err = d.resp, d.err
			if err == nil {
				// 直连先到：直接用它，镜像那条异步收尾（关响应体，不让用户多等）。
				go drainRace(mch)
			} else {
				// 直连首枪失败：镜像若已拿到合格响应就立刻用它，不让用户白等一轮重试。
				// 旧版这里只等 400ms，而蜂窝出口上镜像要 1.6–2.0s 才回（见 mirrorHeadWait
				// 的现场注释），于是「镜像明明取到了 200 字节」的请求仍以 502 收场。
				// 直连已经失败，等镜像不存在额外代价：等到它自己给出结论，或等满
				// mirrorHeadWait（镜像站半死不活时不再无限拖住请求）。
				select {
				case mf := <-mch:
					if mf.err == nil {
						p.writeMirrorResp(w, r, host, mStation, mf.resp, t0)
						return
					}
				case <-time.After(mirrorHeadWait):
					go drainRace(mch)
				}
			}
		case mf := <-mch:
			if mf.err == nil {
				// 镜像先到：用它写回，直连那条取消掉（不再白连一次上游）。
				dcancel()
				go drainRace(dch)
				p.writeMirrorResp(w, r, host, mStation, mf.resp, t0)
				return
			}
			d := <-dch
			resp, err = d.resp, d.err
		}
	} else {
		resp, err = tr.RoundTrip(out)
	}
	// 开机窗口：本机网络还没起来（WiFi 关联 / 蜂窝附着都没完成）时，内核直接以
	// 「network is unreachable」把 connect 打回，16 个候选在 6ms 内全灭。
	// 这不是上游坏，是还没有网；把 502 立刻甩给用户，就是他开机第一眼看到的坏页面。
	// 这里等它，最多 netWaitTries × netWaitStep（约 25s），网络一通就继续原请求。
	// 判据用 replayable（无体可重放），不能用 out.Body == nil：net/http 给无体请求装的是
	// http.NoBody（非 nil），照 Body==nil 判就永远进不来——2026-12-21 01:26 开机实测
	// 仍 4ms 回 502 的原因就在这里。
	if err != nil && replayable && isNetDown(err) {
		// 开机窗口按 25s 等（首枪要等到第 11s 才有网），运行中切网按 8s 等：
		// 用户宁可早失败让浏览器重试，也不要白屏半分钟。
		_tries := netWaitTries
		// 三种情况按开机口径等满 25 秒，其余维持 8 秒：
		//   ① 进程启动 150s 内（开机窗口）；② 链路切换后 30s 内（换手期）；
		//   ③ 冷启动（本链路还没有一条验活的边缘）。
		// ③ 是 2026-12-21 17:26 那一枪 502 的落点：关 WiFi 后 1 秒发请求时接口还没拆完，
		// linkAt 尚未置位，此时只有 coldStart 能证明「没有可用边缘」而不是「边缘全坏」。
		if time.Since(procStart) < bootWindowInside || p.linkSettling() || coldStart {
			_tries = netWaitBootTries
		}
		for _t := 0; _t < _tries && err != nil && isLinkHandoverErr(err) && r.Context().Err() == nil; _t++ {
			log.Printf("上游 %s 暂不可达（本机网络未就绪，%v 后重试第 %d 次）", host, netWaitStep, _t+1)
			select {
			case <-r.Context().Done():
			case <-time.After(netWaitStep):
			}
			resp, err = tr.RoundTrip(out.Clone(r.Context()))
		}
	}
	if err != nil {
		log.Printf("上游失败 %s: %v（冷启动=%v）", r.URL, err, coldStart)
		// 客户端自己断了（关页面、切走、锁屏后系统断连、预取被取消）：这里的 err 是
		// context canceled，**不是边缘坏**。旧版照常走 replayOut → markBadEdge，
		// 把刚刚还是好位的 IP 按域判死 10 分钟，下一枪只能去试更差的边缘。
		// 2026-12-24 隔夜现场：206 条 context canceled、21 次边缘降级、45 个 502 里
		// 38 个是这类“请求方已走”的枪，随后整片慢（github.com 就绪 11.3s）。
		// 请求方都走了，既不需要重放，也不需要写 502，更不能据此改判死表。
		if r.Context().Err() != nil {
			log.Printf("[req] 客户端已断开，不重放、不降级边缘 host=%s url=%s wait=%dms",
				host, r.URL.Path, time.Since(t0).Milliseconds())
			return
		}
		// 冷启动的最后一里：网络刚回来、扫描还没验出任何 IP 时，首枪常以
		// 「timeout awaiting response headers」收场（2026-12-21 01:30:29 现场：
		// 等待结束后第一枪 14.3s 仍是 502，紧接着下一枪 0.79s 就 200）。
		// 这不是上游坏，是名单还没验出来；按 1.5s 间隔再放两枪，别再吐给用户一个坏页面。
		if replayable && coldStart {
			for _k := 0; _k < 2 && err != nil; _k++ {
				select {
				case <-r.Context().Done():
				case <-time.After(1500 * time.Millisecond):
				}
				resp, err = p.replayOut(out, r)
			}
			if err == nil {
				goto coldOK
			}
		}
		if replayable && !coldStart {
			resp, err = p.replayOut(out, r)
		}
	coldOK:
		if err != nil {
			// 上游彻底失败（含冷启动补枪、换边重放仍失败）：这是最常见的 502 来源。
			log.Printf("[req] 502 host=%s stage=upstream wait=%dms url=%s err=%v",
				host, time.Since(t0).Milliseconds(), r.URL.Path, err)
			p.kickScan(host)
			w.WriteHeader(http.StatusBadGateway)
			return
		}
	}
	tReady := time.Now() // 响应头回齐（握手 + 等上游就绪已结束）

	// GitHub 边缘偶尔对普通 GET 回自家 400 错误页（1440 B / `Bad request · GitHub`）。
	// 现场读数（2026-12-20 纯蜂窝、切网后几十秒内）：同一 URL 第 2 次 400、第 3 次就 200，
	// 说明请求本身没毛病，是「这条边缘不服务这个前端」——与下面 Fastly 的 Site not found 同类，
	// 只是壳不一样。GET 无体，换条边缘重放一次是安全的；重放仍失败才原样返回。
	if replayable && r.Method == http.MethodGet && resp.StatusCode == http.StatusBadRequest &&
		r.Header.Get("Range") == "" {
		log.Printf("上游 %s 回 400 错误页（非业务答案），换边缘重放一次", host)
		resp.Body.Close()
		resp2, err2 := p.replayOut(out, r)
		if err2 != nil {
			// 上游先回了 400 错误页、换边重放也失败：用户拿到 502。
			log.Printf("[req] 502 host=%s stage=replay400 wait=%dms url=%s err=%v",
				host, time.Since(t0).Milliseconds(), r.URL.Path, err2)
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		resp = resp2
		tReady = time.Now()
	}

	// FastGithub 的可用性只由扫描线改：请求路径从不因为某个响应码把 IP 判死
	// （它的 GithubContextCollection 只在 ScanResultAsync 里翻 Available）。
	// 我们原来在这里连撞 3 次，等于让「浏览器某一次 404/400」把一条活边缘从池里
	// 永久拔掉：raw 一族现场就是被自己的验证请求一点点判死、越用越慢。
	// 但有一类响应**不是业务答案**、必须当场换边：Fastly 坏边缘（实测 ::153 一族）
	// 不服务资源族前端，回 GitHub Pages「Site not found」页。这条判据与 FastGithub
	// HttpsScan 的 EnsureSuccessStatusCode 同源（它不建资源族表，所以扫描线不会误杀），
	// 放在请求期才对：它不是根路径口径，真对象请求照样能命中，且不会制造空池。
	if isFastlyFamily(host) && isNotFoundEdgePage(resp) {
		log.Printf("边缘不服务该前端（%s 回 Pages Site not found %d），换边缘重放", host, resp.StatusCode)
		resp.Body.Close()
		if replayable {
			resp2, err2 := p.replayOut(out, r) // replayOut 内部 markBadEdge → 按域降级该边缘
			if err2 != nil {
				// Fastly 坏边缘（回 Pages Site not found）换边重放也失败：用户拿到 502。
				log.Printf("[req] 502 host=%s stage=replayfastly wait=%dms url=%s err=%v",
					host, time.Since(t0).Milliseconds(), r.URL.Path, err2)
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			resp = resp2
			tReady = time.Now()
			// 重放后仍是同一份「不服务」页：只再降级一条，不再连撞（照 FastGithub 的 1 次口径）。
			if isNotFoundEdgePage(resp) {
				log.Printf("换边缘后仍是 Site not found（%s），再降级一条后原样返回", host)
				p.markBadEdge(host)
			}
		}
	}

	// 资源族回 200 但正文是「OK」这类占位空壳：这条边缘不服务本域（实测 GitHub 共享前置
	// 对 raw 任意路径都这样回）。它与上面 Site not found 是同一件事的另一种壳，
	// 处理也照同一口径：换一条边缘重放一次；重放仍是空壳就回 502 让浏览器重试，
	// 绝不把占位当内容交给前台——那正是页面缺件、看起来「白屏」的直接来源。
	if replayable && r.Method == http.MethodGet && isFastlyFamily(host) && isAckOnlyEdge(resp) {
		log.Printf("边缘对 %s 只回空壳 OK（不服务该前端），换边缘重放一次", host)
		resp.Body.Close()
		resp2, err2 := p.replayOut(out, r) // replayOut 内部 markBadEdge → 按域降级该边缘
		if err2 != nil {
			log.Printf("[req] 502 host=%s stage=replayack wait=%dms url=%s err=%v",
				host, time.Since(t0).Milliseconds(), r.URL.Path, err2)
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		resp = resp2
		tReady = time.Now()
		if isAckOnlyEdge(resp) {
			log.Printf("换边缘后仍是空壳 OK（%s），回 502 让浏览器重试，不把占位当内容", host)
			resp.Body.Close()
			w.WriteHeader(http.StatusBadGateway)
			return
		}
	}

	// 归档域被 3xx 弹到别的主机：这条边缘不服务归档（实测 20.x 共享前置对 codeload
	// 归档路径一律 301→github.com→404，而它握手更快、竞速会优先选它）。
	// 透传给前台等于把用户送进 404，所以换边重放一次；仍不服务就回 502 让浏览器重试。
	if replayable && r.Method == http.MethodGet && isArchiveMissEdge(resp, host, r.URL.Path) {
		log.Printf("边缘不服务归档（%s 把 %s 弹到 %s），换边缘重放一次",
			host, r.URL.Path, resp.Header.Get("Location"))
		resp.Body.Close()
		resp2, err2 := p.replayOut(out, r) // replayOut 内部 markBadEdge → 按域降级该边缘
		if err2 != nil {
			log.Printf("[req] 502 host=%s stage=replayarch wait=%dms url=%s err=%v",
				host, time.Since(t0).Milliseconds(), r.URL.Path, err2)
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		resp = resp2
		tReady = time.Now()
		if isArchiveMissEdge(resp, host, r.URL.Path) {
			log.Printf("换边缘后仍不服务归档（%s），回 502 让浏览器重试，不把 301 透传给前台", host)
			resp.Body.Close()
			w.WriteHeader(http.StatusBadGateway)
			return
		}
	}

	if isBadEdge(resp, r) {
		log.Printf("上游 %s 回了可疑响应 %d（只留痕，不判死边缘）", host, resp.StatusCode)
	}
	// 链路判据只用于诊断与链路切换清样本，不再参与预算分档（v5.9.5）。
	ui := uc.get()
	if ui != "" {
		p.setMobile(routeIsMobile(ui))
	}
	slow := p.slowLink()
	var n int64
	if slow {
		var replay func() (*http.Response, error)
		if replayable && r.Method == http.MethodGet {
			replay = func() (*http.Response, error) { return p.replayOut(out, r) }
		}
		n, _ = p.forwardResponseMobile(w, out, resp, ui, replay)
	} else {
		n, _ = p.forwardResponse(w, r, host, resp)
	}
	// 正文吞吐回写：in 是本次真正传完的字节数，用它给这条 (域,IP) 打吞吐分，
	// 下一次选路就能把「握手快但一传大文件就掉速」的边缘排到后面去。
	// 同样只采信「干净样本」：耗时超过门槛的传输可能只是被同页并发挤占，
	// 拿来当吞吐会把自己正在用的好边缘量成劣化，形成换边自伤。
	// 门槛按档位分：快档 1.5s（快链路的干净样本），慢档 20s（慢链路只有长传输才是真样本）。
	d := time.Since(tReady)
	sampleMax := bpsSampleMax
	if slow {
		sampleMax = bpsSampleMaxSlow
	}
	if d < sampleMax {
		p.noteEdgeSpeed(host, ui, n, d)
	}
	// 链路档位样本：只要传了实质字节就更新，不看边缘级门槛——
	// 否则慢链路的大正文一个都进不了样本，档位永远升不上去，回到按出口类型硬编码。
	if dms := d.Milliseconds(); n >= linkSampleMinBytes && dms >= 200 {
		p.noteLinkSpeed(n * 1000 / dms)
	}
	logSlowReq(host, resp.StatusCode, t0, tReady, n)
}

// ---------- 参数解析 ----------

func splitList(s string) []string {
	var out []string
	for _, v := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		if v = strings.ToLower(strings.TrimSpace(v)); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// parseHint 解析上游池。两种书写都认：
//   "域 ip1;域 ip2;"（hint_build 逐对写，老格式）
//   "域 ip1;ip2;ip3;"（purity.sh 清洗后的规范格式：一个域一行，候选以分号收尾）
//
// 为什么必须认第二种（v5.0.3 根因）：purity_reconcile 周期清洗会把逐对格式压成
// 「域 ip;ip;」，旧实现只吃 Fields==2 的记录，于是每域只留第一条候选、其余全被丢弃——
// 现场就是「池里每域只剩 1 个 IP」，那一条一抖整域 502，而日志还显示池是满的。
func parseHint(s string) map[string][]string {
	out := map[string][]string{}
	cur := ""
	add := func(host, spec string) {
		for _, ip := range strings.Split(spec, ",") {
			ip = strings.TrimSpace(ip)
			// 镜像候选不是地址（parseMirrorHint 收走），放进 dial 列表会让选路把它当 IP 去连，
			// 结果是每次都在镜像站名上握手失败，整域沉底。
			if ip == "" || mirrorToken(ip) != "" {
				continue
			}
			out[host] = append(out[host], ip)
		}
	}
	for _, rec := range strings.Split(s, ";") {
		fs := strings.Fields(rec)
		if len(fs) == 2 {
			cur = strings.ToLower(fs[0])
			add(cur, fs[1])
			continue
		}
		if len(fs) == 1 && cur != "" {
			add(cur, fs[0])
		}
	}
	return out
}

// parseMirrorHint 从同一份池里抽出镜像候选「域 mirror:站」，返回 域→站。
//
// 为什么和 parseHint 分开：两者虽在同一份文件里，语义完全不同——parseHint 的条目是
// 要去 dial 的地址，镜像条目是「这一轮该域该不该改道镜像站」。混在一张表里，
// 选路会把站名当 IP、镜像判定又拿不到站名，两边都错。
//
// 空池（不含镜像行）等价于「全部镜像域这一轮都没测通」：请求回落直连，不会把
// 一个没验过的镜像站当成可用上游。
func parseMirrorHint(s string) map[string]string {
	out := map[string]string{}
	cur := ""
	for _, rec := range strings.Split(s, ";") {
		fs := strings.Fields(rec)
		if len(fs) == 2 {
			cur = strings.ToLower(fs[0])
			if st := mirrorToken(fs[1]); st != "" {
				out[cur] = st
			}
			continue
		}
		if len(fs) == 1 && cur != "" {
			if st := mirrorToken(fs[0]); st != "" {
				out[cur] = st
			}
		}
	}
	return out
}

// mirrorToken 认出镜像条目并返回站名（小写）；不是镜像条目返回空。
// 只认带 mirror: 前缀的写法：池里普通条目是 IP/域名，不加前缀无法与地址区分。
func mirrorToken(s string) string {
	v, ok := strings.CutPrefix(strings.TrimSpace(s), "mirror:")
	if !ok {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(v))
}

func parseFront(s string) map[string]string {
	m := map[string]string{}
	for _, pair := range strings.Split(s, ",") {
		kv := strings.SplitN(pair, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		v := strings.ToLower(strings.TrimSpace(kv[1]))
		if k != "" && v != "" {
			m[k] = v
		}
	}
	return m
}

func frontFor(host string) string {
	if f, ok := frontMap[host]; ok && f != "" {
		return f
	}
	return host
}

// parseMirror 解析 -mirror（域=镜像站，逗号分隔）成「下载域 → 镜像站」映射。
// 命中的域由 serveMirror 代取，本进程要主动连镜像站：
// 镜像侧只做前缀拼装，本进程不连镜像站，因此这里不需要镜像站地址解析。
func parseMirror(s string) map[string]string {
	m := map[string]string{}
	for _, pair := range strings.Split(s, ",") {
		kv := strings.SplitN(pair, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		v := strings.ToLower(strings.TrimSpace(kv[1]))
		if k != "" && v != "" {
			m[k] = v
		}
	}
	return m
}

func mirrorFor(host string) string {
	if m, ok := mirrorMap[host]; ok && m != "" {
		return m
	}
	return ""
}

// fatal 打一条必留痕的致命错误再退出。
//
// 现役调用把 stdout/stderr 都丢进 /dev/null（ghrp_start 的 `>/dev/null 2>&1`），
// 只写 stderr 的致命错误在设备上等于无声消失，事后只能靠「pid= 空」反推。
// 所以这里必须同时落到 -log 打开的那份日志里，判据才可自证。
func fatal(f string, a ...any) {
	fmt.Fprintf(os.Stderr, f+"\n", a...)
	log.Printf("FATAL "+f, a...)
	os.Exit(1)
}

// loopback6Wait 是有界等待 lo 上 ::1 就绪的上界。
// Android 内核实现在启动早期才把 ::1 挂到 lo 上，而 service.sh 拉起 ghrp 的时刻可能更早；
// 实测这个窗口在数秒内关闭（2026-12-23 20:52 真重启：当时缺，20:53 复检已在）。
// 取 30s 与 lib/ghrp.sh 启动后等待 443 的窗口对齐——超出这个上界说明不是「还没挂上」
// 而是真的没有 IPv6 回环，那时必须失败而不是继续等。
const loopback6Wait = 30 * time.Second

// waitLoopback6 有界等待 ::1 可绑，就绪即返回；超上界返回最后一次失败原因。
// 用 :0 端口做探针，不占真实端口，也不会与后面的 443 绑定互相干扰。
func waitLoopback6() error {
	deadline := time.Now().Add(loopback6Wait)
	var lastErr error
	for {
		probe, err := net.Listen("tcp6", "[::1]:0")
		if err == nil {
			probe.Close()
			if lastErr != nil {
				log.Printf("IPv6 回环 ::1 已就绪（启动期曾暂缺：%v）", lastErr)
			}
			return nil
		}
		lastErr = err
		if !time.Now().Before(deadline) {
			return lastErr
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// demote 把进程从 root 降到 -uid 指定的非特权用户。
//
// 为什么要在二进制内部降权，而不是脚本里 su：现役进程实测 Uid/Gid=2000、CapEff=0，
// 而 ghrp_start 是 root 直调、没有 su 包裹，降权只能发生在这里。顺序不能反：
//
//	Setgroups 先清附加组，否则仍留着 root 的用户组，等于没降；
//	Setgid 必须在 Setuid 之前，倒过来就再也没权限改 gid；
//	最后核一遍 euid，没降下去就立即失败，不许带着 root 权限继续跑。
func demote(uid int) error {
	if uid <= 0 {
		return nil
	}
	if os.Geteuid() != 0 {
		// 已经是非 root（脚本改用 su 拉起时），无需再降，也不必报错。
		return nil
	}
	if err := syscall.Setgroups([]int{}); err != nil {
		return fmt.Errorf("setgroups: %w", err)
	}
	if err := syscall.Setgid(uid); err != nil {
		return fmt.Errorf("setgid %d: %w", uid, err)
	}
	if err := syscall.Setuid(uid); err != nil {
		return fmt.Errorf("setuid %d: %w", uid, err)
	}
	if got := os.Geteuid(); got != uid {
		return fmt.Errorf("降权未生效: euid=%d，期望 %d", got, uid)
	}
	return nil
}
