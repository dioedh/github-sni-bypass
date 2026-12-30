## 6 系最终预览版（versionCode 495，预览版）

- **换网后首枪不再卡 20 秒**：原来 `probeLive` 最多串行三圈（53 候选 → 官方网段 → 空 SNI），每圈各占一个 8 秒整圈窗口，外面还套两轮退避后完整重测，最坏约 75 秒，客户端 `--max-time 20` 就在 20 秒断开。改成整圈窗口 2 秒（单条地址 2 秒判死，一圈 16 路并发跑一波正好一圈）、首枪总预算 3 秒，退避重测整段删除：预算用尽当场判定本轮失败，不再等。实测 WiFi 换网首枪 20s 挂死 → 3.9s 返 200，WiFi→流量首枪 20s → 2.17s。
- **首枪用最快的、后台换成更稳的**：首枪仍按最早出结果的那条先上，同时后台对同域最多 2 条候选做「筛选 + 完整校验」两遍确认，只有候选比首枪更快才替换，替换时先测后换、旧地址到这一刻才停。省掉首枪白等整圈评优，流量代价约 144KB/域/次冷启动。
- **自检锁自愈**：原来 `selfcheck.sh` 用 `mkdir` 抢锁、`trap` 里 `rmdir`，遇到 kill -9 / 重启 / adb 断开时 trap 不执行，锁目录永久残留，之后每次开机自检都撞锁静默跳过，结论文件停在旧版本。改成锁里写 `pid`，抢不到锁时先判持有者是否存活、锁龄是否超过 300 秒，确认是死锁才清掉重抢；trap 改 `rm -rf`。真机验证：人为造一个无 pid、mtime 写 2026-01-01 的老年锁，开机后被自动清掉并正常跑完。
- **自检第三项「换网恢复」**：打一次换网等价标记（状态目录写 `refresh.now`），引擎消费后按换网处理重新取上游，标记被消费后 60 秒内必须重新取回成功；`features.md`、`verify.sh`、README 同步。
- **封版名校验口径**：`build.ps1` / `check.ps1` / `release-check.ps1` 三处封版名正则统一认 `<主> 系最终预览版`；`release-check.ps1` 补认封版包名不带 `v` 的形态（原注释与 `check.ps1` 第 27 段互相矛盾）。
- `dist/` 加入 `.gitignore`：安装包只在本地产出，不入库。

**发布记录（预览版）**

- 本次为用户明确指令的预览版上传，跳过了发布规范第三节第 0 条的三遍检测（用户 2026-12-31：「不用测，直接上传就行了，这是预览版」）。替代证据：同一份包装机后真重启，`accept.ps1` 9 项 0 失败，`run/selfcheck.txt` 三项全通过（20s），随后手动重跑三项仍全通过（26s）；`check.ps1` 0 失败、`release-check.ps1` 0 失败 1 项警告（`docs`/`system`/`zygisk` 三个目录为文档与占位，`build.ps1` 排除表已明确排除）。
- WARN 说明：`check.ps1` 的「已升 N 个版本未上传仓库」在本条发布后即失效。
- 平台侧落点：tag `v6-系最终预览版`（git 引用名不许空格，版本名里的空格用连字符替代），Release 标记为 prerelease。**GitHub 会把 Release 资产名强制归一化成 ASCII**：本地包名 `github-sni-bypass-6 系最终预览版 (495).zip` 上传后变成 `github-sni-bypass-6.495.zip`（中文与括号被剥掉、分隔符归成点），改名接口也不接受中文，属平台限制，不是打包问题。回读三项：下载 200、大小 3312953 B、SHA256 `ffa47cc1e313…63dd`，与本地一致；API 侧 `state=uploaded`、`digest=sha256:ffa47cc1e313…63dd` 同值。该包在对齐发布提交后重打一次：`build-info.txt` 的 `commit` 由打包装机时的 `e051286` 修正为 `fc2a3bd`，否则线上资产记的提交号指不到它自己的源码；资产已替换并回读通过，版本号与 `versionCode` 未变（同一版本返工不升号）。

**回滚计划**

- 触发条件：升级后开机 5 分钟仍无 `run/svc.start` 打点；或 `run/selfcheck.txt` 结论行是 FAIL；或浏览器打开 `github.com` 白屏 / 30 秒内未出内容；或 `127.0.0.1:443` 无监听。
- 回滚步骤：管理器卸载当前版本 → 装回上一版锚点 `dist/github-sni-bypass-6 系最终版 (494).zip`（再往前一档为 `github-sni-bypass-v6.9.8 (493).zip`）→ 真重启 → 读 `run/selfcheck.txt` 确认三项 OK；代码侧同步回退到本版之前那次提交，不在代码里删改动。
- 恢复时间目标：10 分钟内回到可用状态。

## 1.2.9

- **把旧模块 上一代版本 的下载域镜像（`RS_MIRROR_HARD`）搬进来，范围只留两个下载域**：`objects.githubusercontent.com`、`release-assets.githubusercontent.com`。命中这两个域的请求改写成 `https://gh-proxy.com/https://<原域><路径>`，由本进程取回后按原域回吐；`query` 签名参数原样保留，`Content-Disposition` 透传（release 资产的上游路径没有扩展名，文件名只在这个头里）。
- **不用 302**：上一代版本 在 2026-12-20 现场推翻过 302 形态——`github.com` 的 CSP 是 `script-src/style-src github.githubassets.com`，浏览器按最终 URL 校验，302 到镜像域脚本样式直接被拒绝执行（网络层 200、页面缺件）。唯一合规形态是资源 URL 留在原域、本进程代取。
- 实测（2026-12-29，PKR110，本机 adb shell）：镜像站 `gh-proxy.com` 小文件 `200 / 3304B / 1.20s`；release 资产 jq-linux-amd64 `200 / 2319424B / 4.98s / 465KB/s`。
- **镜像站只走 IPv4**：手机到 `gh-proxy.com` v4 `200 / 1.04s`，v6 `000 / 0.016s`（无路由立刻失败）。`mirrorIPs` 解析后过滤成 v4，不把必然失败的 v6 送进连接池；多个边缘并行竞速拨号，死地址只在本请求内淘汰。
- 出站固定 h1.1：镜像站挂在 Cloudflare 后面，h2 流控窗口在 200ms+ RTT 下把大文件吞吐压到约 280KB/s（上一代版本 实测同一 4MB 资产 h2 19s、h1.1 5s）。
- 失败即回落：镜像站不可达、3xx 指向站外，都落回原来的直连反代，不阻断；镜像回 4xx/5xx 直接透传（这两族直连拿不到字节，回落只会白等超时）。
- 配套：`conf/domains.conf` 补 `release-assets.githubusercontent.com`（此前缺失，下载域根本没进受管域）；`conf/config.conf` 增 `GHRP_MIRROR_HARD` / `GHRP_MIRROR_STATION`（空站名＝整体关闭）；`service.sh` 把这两项 export 给引擎。
- 新增 `action.sh`：Magisk 管理器点「操作」打印模块功能与实时状态（引擎进程、443 监听、受管域与 hosts 落地、镜像站配置、云端条目、最近日志），不留常驻进程、不改配置。hosts 行数按块内条目统计（原来数的是块标记，显示成 2 行）。

## 1.2.8

- **找到「照抄上游实现 却秒不开」的真因：DNS 只查 A 记录，永远选中那条不通的 IPv4**。上游实现取上游是 `Dns.GetHostAddressesAsync(url)?.First()`（`HttpProxyServiceImpl.cs:174-186`），系统 resolver 按 RFC 6724 返回 v4+v6 且 **IPv6 在前**，所以它第一条拿到 v6。我们 `queryDoh` 写死 `type=A` 且只收 `Type==1`，`dnsQueryA` 写死 QTYPE=0x0001 且只收 `typ==1`——两条路径都拿不到 AAAA，只能选中 IPv4。
- 实测对照（2026-12-29，同一份 224273B `primer-C66VCBzx.css`）：
  - 本机上游实现（`上游加速客户端` PID 29112）：连 `2606:50c0:8003::154`（IPv6），`200 / 1.9~2.3s`，连打三次全成功；`github.com/rust-lang/rust` `200 / 1.24s`。
  - 手机模块：连 `185.199.109.154`（IPv4），`dial tcp ... i/o timeout`，5 个 CSS 首轮全灭。
  - 手机直接用 `--resolve` 打两条：IPv6 `2606:50c0:8003::154` → `200 / 224273 / 1.54s`（145KB/s）；IPv4 `185.199.109.154` → `000 / 15s 超时`。手机有 4 个 global IPv6 地址。
- `githubdocs.rmbgame.net`（CNAME → `docs.github.com`）解析为 4 条 v6 + 4 条 v4，v6 全部可用、v4 全部不可用。
- 改法：`queryDoh` 拆成 `queryDohType`，先查 AAAA(28) 再查 A(1)，返回顺序 v6 在前；`udpLookupVia`/`dnsQueryA` 同样改成先 AAAA 再 A（`dnsQuery(server, host, qtype)`）。这与上游实现的 `.First()` 等价：拿到的第一条就是 v6。
- 不改超时、不改 SNI、不改连接池、不改字段优先级：只是把「取哪条地址」补成和它一样。

## 1.2.7

- **删掉本地清单里一枚表外域名 `collector.github.com`**（`conf/domains.conf`）。它不在云端 29 条的任何一组里（`Github 网站` 组只有 `github.com;pages.github.com;gist.github.com`），上游实现 从不为表外域名写 hosts；我们却在本地清单里手写了它，`lib/hosts.sh` 据此把它钉到 `127.0.0.1`，于是 Firefox 的遥测上报全部灌进引擎、被 `managed()` 的 `HasSuffix(".github.com")` 判成受管域、转给 `github.com` 上游（Host 对不上必然不回）、5 秒后 `http2: timeout awaiting response headers` 失败，Firefox 立刻重发。
- 实测证据（2026-12-29 11:28~11:41，设备侧 `ghfast.log`）：13 分钟 12493 行日志里 **12231 行**是同一个 URL `collector.github.com/github/collect`；`11:39` 一分钟 7883 条，其中 `11:39:27` 3186 条、`11:39:28` 3195 条、`11:39:29` 1459 条，即两三秒内 6000+ 并发涌进；同时刻到 `:443` 的连接数 **441 条**。
- 隔离实验：对 `api.github.com/zen` 打一次（Firefox 不会碰）→ `200 t=0.204s`、3 秒内新增日志 6 行且 5 行是后台 collector，证明引擎不会把一条请求放大（此前一次 curl 后 `diff=299` 是被后台 collector 污染，判定作废）。设备上就地删掉 hosts 里 collector 两行后 60 秒：**日志 0 新增、443 连接 441 → 13**，`/system/etc/hosts` 视角 collector 行 0，挂载源 inode 未变（`/adb/github-sni-bypass/hosts`）。
- 不改任何转发语义、超时、SNI、连接池：只把一枚不该在清单里的域名拿掉。collector 恢复直连，失败也只发生在 Firefox 自己那边，不再占引擎连接、不再写盘。

## 1.2.6

- **找到并修掉"改了十几版没变化"的真因**：仓库里没有任何脚本编译 Go。各版 `build.ps1`（模块的、骨架 `tools\` 的）都只把 `bin\` 打进 zip，全仓库搜不到一条 `go build`。`bin\ghfast` 一直是同一份 18:55 编译的旧二进制，之前每一版改的都是 `src\*.go` 源码，从未进包。本轮开始编译前显式执行 `GOOS=android GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o bin\ghfast`，包体从 3044.3KB 变 3179.8KB（bin 从 7.47MB 变 8.26MB），设备侧 `bin=8257830` 与本地一致。
- **h2 复用从未生效**：`transportForEndpoint` 用自定义 `DialTLSContext` 时，标准库 `Transport` 不按 ALPN 启用 h2，把连接当 h1.1 用，每个并发请求各建一条 TCP。实测 103 个 assets 并发建了 **48 条**（1.2.5）→ **75 条**（改用 DialContext 但仍是旧二进制）连接，全部指向 `185.199.108~111.154`，互相踩死到 25 秒超时。改成 `DialContext`（连 TCP，TLS 交给 Transport 自己握手）+ `TLSClientConfig{ServerName: 上游 SNI, InsecureSkipVerify, NextProtos: h2,h1.1}` 后实测：20 并发只维持 **4 条**上游连接（4 个端点各 1 条），h2 多路复用真正跑起来。
- **上游 SNI 语义按上游实现 逐条对齐**（`HttpProxyServiceImpl.cs:268-284`）：`item.ServerName` 非空 → ClientHello 的 `server_name` 扩展替换成它；为空 → **直接 `Extensions.Remove("server_name")`，一个字节都不发**。云端 `Github Assets`（`github.githubassets.com`）的 `sni` 字段为空，走的就是"删掉 SNI"。本模块 Director 把 `URL.Host` 写成 `ip:port`，`ServerName` 为空时 Go 对 IP 不发 SNI，与之等价。
- **端点缓存改成按云端条目**（`addr|port|sni`）而不是按域名：`Github UserContent` 一组 15 个域名共用一次解析，否则同组各域各解析、各取到一个 IP、各建一条池。
- **照抄上游实现的 IP 选择没有任何优选**：`IDnsAnalysisService.cs:101-104` 里 `AnalysisDomainIpByCustomDns` 无论传哪个 DNS 列表都退化成 `Dns.GetHostAddressesAsync(url)`，`GetReverseProxyIp` 再 `?.First()`；`HostsFileServiceImpl` 全文件无 Ping/测速/OrderBy。即"系统 DNS 解析、取第一条、不快、不测、不重试"，本模块 60 秒重解析等价于它的"动态"。
- **剩余不可解项（网络事实，非代码）**：`githubdocs.rmbgame.net` 经阿里 DoH 解析为 `185.199.108/109/110/111.154`（GitHub Pages 官方 IP）。设备串行单发 8 次：仅 #3、#5 成功（`tcp=0.112/0.120 total=7.13/6.55`），其余 6 次 `tcp=0.000` 直接 8 秒超时；`23.235.37.133`（`Github UserContent`，SNI=`Github`）串行 4 次仅 1 次成功。上游实现用同一个域名、同一条 DNS 路径、同一个"取第一条"，在这条线路上必然同一结果。

## 1.2.5

- 连接池粒度改回 Titanium 的口径：**按 UpStreamEndPoint（IP:Port）**，不再按域名。云端 `Github UserContent` 组把 15 个域名（`raw/avatars/avatars0-9/camo/cloud/objects/*.githubusercontent.com`）全部指向同一个 `23.235.37.133`；按域名分池时这 15 个域各建一条连接、各自对这个间歇不通的 IP 握手，把浏览器的并发槽位全占死。改成 Director 把 `URL.Host` 写成上游端点、`Host` 头保留原域名，`Transport` 按端点缓存共享——同端点所有域共用一条连接，h2 下多路复用整页资源。
- 域 → 端点结果缓存 60 秒（`endpointTTL`），到期重新解析，IP 变了自然换新端点，不把上游钉死。
- 纠正上一版一处判断：`accelerate.map` 里 `23.235.37.133` 出现 15 次不是"旧表污染"，而是该组本身就有 15 个域名；新旧云端表在这一组上完全一致。`syncCloud` 开机重试仍有价值（实测 `10:54:29 云端配置：已更新 29 条` + `开机重试成功`），因为首次拉取确实撞上「开机 8 秒网络未就绪」。
- 实测：`curl --resolve api.steampp.net:443:121.37.189.211` 返回 `code=200 tcp=0.0199` —— 引擎报的 `network is unreachable` 是开机早期无默认路由，不是该 IP 不可达。

## 1.2.4

- 修「开机一直用过期云端表」：`service.sh` 在开机 8 秒拉起引擎，此时网络还没就绪，`syncCloud` 报 `dial tcp 121.37.189.211:443: connect: network is unreachable`，之后要等 6 小时才重拉——整轮开机都用盘上旧表。改成首次拉取失败后有限次重试（10s / 30s / 2min / 5min，成功即停）。不无限重试、不改加速语义。
- 实测依据（2026-12-29 18:52，设备侧）：同一接口 `api.steampp.net/api/Accelerate/All` 在开机十几秒后 `code=200 tcp=0.041 total=0.124`；盘上旧表里失效 IP `23.235.37.133` 出现 **15 次**，刚从云端拉到的新表里只出现 **1 组**（`Github UserContent`：`raw/avatars/camo/cloud/*.githubusercontent.com`），其余域上游早已换掉。
- 死 IP 对首屏的真实影响（Firefox 实开仓库页，2026-12-29 18:51）：`avatars.githubusercontent.com → 23.235.37.133` 连续 `dial tcp ... i/o timeout`，紧接着 5 条 `反代失败 ... context canceled` —— 一页二十几个头像把 Firefox 的并发槽位占满，CSS/JS 只能排队，这才是「先无样式、几秒后正常」的机制。

## 1.2.3

- 真正搬成 `EnableConnectionPool`（`HttpProxyServiceImpl.cs:97`）：443 从 TLS 字节直通改成标准库 `httputil.ReverseProxy` + 每受管域一份 `http.Transport`。池化以前搬不了不是因为做不到，而是因为字节直通不理解 HTTP 请求边界；换成反代后 `Transport` 自带按 host 保活的连接池（`IdleConnTimeout` 90s、`MaxIdleConnsPerHost` 8），同域第二个请求直接复用池里的连接，上游支持 h2 时一条连接多路复用整页资源。
- 删掉三处自造机制（都不在上游实现的任何实现里，且实测有害）：
  - **预热**（`src/ghfast/prewarm.go`，已删）：开机 6 秒后对域名型上游逐个探测候选。2026-12-29 18:44:54~18:45:19 整段预热，正好占满用户 18:45 打开首个页面的时段，等于自己抢自己的带宽。
  - **按候选顺序试两条**：每个请求最多白付一个 3 秒握手预算才换下一条。改回上游实现 `Implementation_DnsAnalysisServiceImpl` 的 `?.First()`——解析结果按原顺序取第一条，不排序、不测速、不重试。
  - **`goodSet` / `preferGood`（"上次成功 IP 优先"）**：上游实现 没有跨请求的 IP 记忆，每次 OnRequest 都重新解析取第一条。
- 实测依据（设备侧，2026-12-29 18:46，103 个 assets 并发）：全部超时、`0 bytes received`；而单个资源 0.6~0.8s 成功、首页 `code=200 tcp=0.001172 tls=0.005751 total=0.156170`、仓库页 `code=200 total=0.843684`。上游 ALPN 全部 `h2`（此前 `github.githubassets.com` 掉 `http/1.1` 的病根随之消失）。
- 回退开关：`conf/config.conf` 的 `GHRP_MODE=relay` 可退回旧的字节直通。

## 1.2.2

- 实测定位到的真问题（2026-12-29 18:34，同一页面同一时刻）：`github.com`、`api.github.com` 本地与上游都是 `h2`，唯独 `github.githubassets.com` 掉到 `http/1.1`。h2 下整页资源共用一条连接只握手一次；h1.1 下每个 CSS/JS/图片各开一条连接、各握手一次，且每条都要先试一个失败候选（约 3 秒），表现为「先无样式、再逐个补上来」。日志原文：`就绪 github.githubassets.com 本地="http/1.1" 上游="http/1.1" 耗时=3212ms`、`耗时=3538ms`。
- 因此 1.2.1 的「上次成功 IP 优先」实测收益有限：`109.154` 第一次 1991ms 成功、4 秒后同样的 `109.154` 又慢到 3538ms，链路抖动使「上次好」不等于「这次快」，真正的变量是握手次数。
## 1.2.1

- 「上次成功的 IP」优选：照上游实现的 `EnableConnectionPool`（上游连接池）——它在同一域第二次请求时直接复用已建好的上游连接，不再重新选路。本模块是 TLS 字节直通、一条上游连接只能承载一个会话，池化搬不了，改用等效轻量做法：只记「本域上一次握手成功的那个 IP」（60 秒有效），下次解析完把它排到候选首位。只记成功、失败不记（不形成黑名单），解析本身照旧每次都做。
- 删掉失效的 `ipCache` 读写：`ipCacheTTL=0` 让 `lookupHost` 里那份「解析结果缓存」写入即过期，而 `markGood` 的排序也随同样式作废，等于一对空转的代码。
- 引擎「就绪」日志补三项客观依据：本地 ALPN、上游 ALPN、整条连接建立耗时。用来区分「浏览器不复用连接（本地不是 h2）」与「上游握手慢」这两种完全不同的卡顿成因。
- 实测背景（2026-12-29 18:29，Firefox 打开仓库页）：同一域 `github.githubassets.com` 在 8 秒内被连了 6 次，每次都从 `185.199.108.154` 重新试；`camo.githubusercontent.com → 23.235.37.133` 全程 `dial tcp i/o timeout`。
## 1.2.0

- 照 `ProxyService.cs:132-141` 把 hosts 写入补齐三项：① 只取条目 `HostsArray`（`[7]`），不再「`[7]` 空退 `[2]`」；② 同域名只留一条（上游实现用 `ToDictionaryIgnoreRepeat`，此前 `domains.conf` 与 `accelerate.map` 各写一次，`/system/etc/hosts` 里 `github.githubassets.com` 出现两行）；③ 支持 `Hosts` 项写成「IP 域名」的形式（`h[0]` 作 IP、`h[1]` 作域，该域直接指向该 IP、不走代理），`accelerate.map` 增第 5 列 hosts 指向。
- 上游握手补上 TLS 会话复用：上游实现本身连的上游是 Titanium/.NET `SslStream`，自带 client session cache；本模块 Go 侧 `tls.Config` 一直是空的，等于每个上游连接都做一次完整握手。Go 的 cache key 取 `ServerName`，而本模块照上游实现 经常把 SNI 删空（空 key 会让所有域共用、复用错），故按域名各给一份 `LRUClientSessionCache`。
- DoH 连接改为常驻复用：原来每次解析都新建 `http.Transport` 再 `defer CloseIdleConnections()`，等于每次解析重做 TCP+TLS；上游实现的 `DnsAnalysis` 走 `HttpClientFactory`（复用连接），现按端点常驻并给会话缓存。
- 上游单条预算按实测调整：`upTLSHandshake` 2s → 3s（实测握手 1.0～8.5s 抖动，卡 2s 会把 1.4/2.2s 能成的那次误判失败），候选上限 6 → 4。
- 未搬且有原因：`EnableConnectionPool`（上游连接复用）——本模块是 TLS 字节直通，一条上游连接只承载一个会话，池化要重写成 h2 多路复用代理，属架构级改动。
## 1.1.9

- 重启前数据对接重启后：新增 `$STATE/upstream.ips`，把上一次运行解析到的地址按域落盘（20 秒刷一次）。开机第一次解析空手而归时（实测开机日志反复出现「53 上没有监听者」「解析不到 api.steampp.net」「解析不到 githubdocs.rmbgame.net」）直接用这份落盘结果，证书一挂完、443 一起来就能连上游，不必等 DNS 就绪。
- 只在「跟随 53 / 内置 DoH / 内置 UDP 全都没答案」时兜一下，运行期仍按上游实现 每次 OnRequest 重新解析，不做运行期缓存。
## 1.1.8

- 补齐受管面：`managed()` 原来只认 `conf/domains.conf`，而 hosts 已把云端独有的域（`github.io`/`github.dev`/`pages.github.com`/`raw.github.com`/`avatars1…`/`user-images…`）钉到回环，引擎却回「未受管域名，拒绝服务」，等于把这些域打死。上游实现的受管面本来就来自云端条目的 Hosts（`ProxyService.cs` 按条目 `HostsArray` 匹配 Host），现改为 `domains.conf ∪ 云端条目`。
- 至此 GitHub 产品线的搬运项：云端配置与 `PortId`、上游地址/SNI 改写、上游证书不校验（`CheckCertificateRevocation = NoCheck`）、hosts 写入、443 TLS 终止 + 80 跳转 + SSH 22 / git 9418 中继、`EnableHttp2`（ALPN `h2,http/1.1`）、受管面。
- 未搬且有明确原因：`EnableConnectionPool = true`（上游连接复用）——本模块是 TLS 字节直通，一条上游连接只能承载一个会话，复用要改成 h2 多路复用重写请求，属架构级改动；SOCKS5 端点 / 系统代理 / 二级代理（`SocksProxyEndPoint`、`SetAsSystemProxy`、`UpStreamHttpsProxy`）属上游实现 整体代理功能，不是 GitHub 加速所需，按「只搬 GitHub 产品线」不搬。
## 1.1.7

- 补上一直被丢掉的 `[1] PortId`：照 `HttpProxyServiceImpl.cs:265 new IPEndPoint(ip, item.PortId)`，上游端口取云端配置（当前 Github 分组全为 443），`accelerate.map` 增第 4 列端口。
- 实测（重启后）：`github.com 200 tls=0.008 ttfb=0.58 total=1.31`；`githubassets`/`avatars`/`raw` 全在云端给的落地 IP 上 `i/o timeout`（`185.199.108/109/110/111.154`、`23.235.37.133`）。按既定口径不加快连不通的兜底，如实记录。
## 1.1.6

- ALPN 改回 Titanium（上游实现 反代内核）口径：`EnableHttp2 = true` 时服务端固定声明 `h2,http/1.1`，由握手自行协商，不再「照客户端 SupportedProtos 原样回」。并修掉上游侧 `NextProtos` 拿到空协议名导致的 `tls: invalid NextProtos value`（本地没谈成 ALPN 时按 `http/1.1` 连上游）。
- hosts 来源按上游实现 `ProxyService.cs:128-148` 补齐：除 `conf/domains.conf` 外，把云端 Github 分组条目的 `[7] Hosts` 域一并钉到回环（`accelerate.map` 第一列），实测云端独有域 `github.dev`/`github.io`/`pages.github.com`/`raw.github.com`/`avatars1.githubusercontent.com`/`user-images.githubusercontent.com` 已进 hosts。
- 云端条目的域名改取 `[7] Hosts`（`HostsArray`），为空才退回 `[2] DomainNames`，与上游实现 写 hosts 的来源一致。
## 1.1.5

- 撤掉我自己加的「跨请求 IP 缓存」（`ipCacheTTL` 10 分钟→0）：上游实现 `HttpProxyServiceImpl.cs:168-190 GetReverseProxyIp` 是每次 OnRequest 都重新解析、只取第一条，从不跨请求复用 IP。旧缓存把一次解析到的死 IP 锁住 10 分钟，实测是 `avatars`/`raw` 长时间 000 的直接原因；撤掉后同机实测 `avatars 200 1.23s`、`raw 200 1.17s`（此前均 000）。
- 撤掉「握手期预连」残留的死代码（`pending`/`pendUp`/`takePending`/`preconnBudget`），只保留 `OnRequest` 时连一次上游。
## 1.1.3

- 撤回上一版我自己加的两处「为能通而加重试/兜底」：云端拉取失败不再退避重试（照上游实现 启动拉一次、失败用盘上缓存）；云端上游不再「连不通再退回本域解析」（照上游实现 运行时无兜底，配置给什么就连什么）。
- 口径以上游实现 源码为准，模块不添加源码里没有的机制。
## 1.1.2

- 云端拉取改为可失败重试：开机早期网络未就绪时（实测启动那次 DoH 全失败）按 30s→60s→…→5min 退避重试，成功后回到 6 小时周期，避免「一次失败等六小时」。
- 云端上游加兜底：云端地址（`ForwardDomainIP` 或 `ForwardDomainName` 解析结果）排在前面，连不通时继续试「本域解析出的候选」。实测 `23.235.37.133`（云端给 raw/avatars/camo 的 IP）在这条线路上不通，`raw/avatars` 会 000，因此这层兜底必要；上游实现的配置由云端持续维护，模块把它显式化成 fallback。
- 实测 1.1.1（云端已生效）：`api.github.com 200 0.55s`（走 `githubapi.rmbgame.net`）、`gist.github.com 302 1.08s`（此前 000）、`github.com 200 1.19s`。
## 1.1.1

- 修云端拉取在真机上必然失败：Go 自带解析器按 `/etc/resolv.conf` 走 `::1:53`，真机那上面没人应答（开机日志原文 `lookup api.steampp.net on [::1]:53: read udp ...: connection refused`）。改为云端请求的 `DialContext` 走本模块解析主路径（跟随 53 / 内置 DoH），并在设备实测拉取成功：`云端配置：已更新 29 条`。
## 1.1.0

- **对接上游实现自己的云端**（不再本地拍 IP）：匿名明文接口 `GET https://api.steampp.net/api/Accelerate/All`，照 `AccelerateClient.cs`（`isAnonymous: true, isSecurity: false`）。开机拉一次、之后每 6 小时刷新，落盘 `$STATE/accelerate.map`（`域名<TAB>上游地址<TAB>ServerName`）。
- 解析严格按 `AccelerateProjectDTO.cs` 的 MessagePack 键：`[2] DomainNames`、`[3] ForwardDomainName`、`[4] ForwardDomainIP`、`[5] ServerName`、`[7] Hosts`；并按 `ForwardDomainIsNameOrIP = string.IsNullOrEmpty(ForwardDomainIP)` 决定上游用 IP 还是转发域名；`ServerName` 非空改写 SNI、为空则不发（`HttpProxyServiceImpl.cs:268-284`）。上游端点照 `:259-266` 懒设。
- 只取名字含 `Github` 的分组，并且只收 GitHub 自家域（`github.com`/`github.io`/`github.dev`/`githubapp.com`/`githubusercontent.com`/`githubassets.com` 及其子域），同组里混着的 Docker Hub、greasyfork（`http://pt.mossimo.net:41080/`）一律不收。
- 云端实测（2026-12-29）：`api/Accelerate/All` 200、20383 字节；解析出 29 条 GitHub 目标，例如 `github.com → 20.207.73.82`、`github.githubassets.com → githubdocs.rmbgame.net`、`raw/avatars/camo/objects.githubusercontent.com → 23.235.37.133`（SNI=`Github`）、`gist.github.com → 20.207.73.82`、`github.io → 185.199.110.153`。
- 拉不到时用盘上上一份；仍没有则退回原「跟随 53 解析」路径。`conf/config.conf` 的 `GHRP_CLOUD=1/0` 可整体开关（0＝完全回到旧行为）。
## 1.0.9

- 开机后「域名已指向回环、443 没人应答」的窗口：`service.sh` 原来先挂证书（146×2 张 + certack，几秒），引擎最后才起。现在 hosts 一钉定就后台拉起引擎，证书挂载并行做，末尾 `wait` 守护。依据 post-fs-data 已先写 hosts 的顺序。
- 上游单条预算 2s/2.5s → 1.5s/2s，减轻「一条死候选白等」。
- 实测确认协议层没退化：经 `adb forward` + Go 探针打真机 443，`github.com` / `github.githubassets.com` / `avatars.githubusercontent.com` 均 `ALPN="h2" version=TLS 1.3`。
- 三态对照（同一 IP × 无SNI / 真名SNI / 替代SNI）结论：`185.199.x`、`151.101.x` 这批 Fastly IP 是 TCP 层随机被掐，通不通与发不发 SNI 无关，故「默认不发 SNI」保持不动（上游实现 `ServerName` 为空即删）。
## 1.0.8

- 删掉自造的「握手期预连」：上游实现 只在 `OnRequest` 那一刻连上游，握手阶段不连。预连会把本地握手拖到最慢 2s（实测 `github.com` 首字节 `tls=2.03s` 正好等于预算），超预算还降级 h1 → 浏览器每个静态资源各开一条连接 → 页面先无样式。
- 改为本地握手按客户端 ALPN 原样回应（`h2`/`http/1.1`），握手完成后用刚谈成的协议连上游一次、字节直通。本地握手不再等上游。
## 1.0.7

- 撤掉自造的「候选并发赛跑」：上游实现的 `GetReverseProxyIp` 只按顺序取、只取 `?.First()`，不做并发、不做失败重排。恢复为顺序取用。
- 上游单条预算从 6 秒压到 `upConnTimeout=2s` + `upTLSHandshake=2.5s`。日志实测 `github.githubassets.com` / `camo` / `avatars` 都落在 `185.199.x` 段、多条 `i/o timeout`，一条死 IP 白等 6 秒就是「页面先无样式、5 秒后才正常」的直接原因。
- `conf/domains.conf` 增第三列上游 IP（`域名 [替代SNI] [IP,IP...]`），对应上游实现 配置项的 `ForwardDomainIP`：填了就直连不解析，不填照常跟随 53。上游实现 正是靠配置里预先挑好可用 IP 来规避被掐死的 IP，运行时不做兜底。
- 口径已核实（源码）：加速域名表不在源码里，而是 `ProxyService.cs:441-471` 读云端下发的 `AccelerateProjectGroupDTO`（`LOCAL_ACCELERATE.json`），条目含 `ForwardDomainName`/`ForwardDomainIP`/`ServerName`/`PortId`，`HttpProxyServiceImpl:259-266` 直接用。
## 1.0.6

- 恢复上游 h2（上游实现 `EnableHttp2 = true`，`HttpProxyServiceImpl.cs:96` 的等价实现），但改成「预连失败必须降级、绝不提前断连」：`configFor` 按客户端 ALPN 预连上游，谈判成功则本地回同一协议、字节直通；失败或超过 `preconnBudget=2s` 一律降级 `http/1.1`，请求阶段再补连。1.0.5 把预连整段删掉时连 h2 一起丢了，浏览器只能对每个静态资源各开一条 h1 连接，GitHub 首页几十个资源排队，实测首屏 3–4 秒并出现无样式页面（FOUC，半秒后样式到位）。
- 实测对照（设备侧 curl，整页 HTML）：`total=0.74/0.96/0.80s`，`dns≈0.002s conn≈0.002s tls≈0.011s ttfb≈0.29s`——引擎各段都不慢，慢在协议降级导致连接数暴涨。
## 1.0.5

- 删掉自造的「握手期预连上游」（`configFor` 里先连上游 + pending map + 回收 goroutine 全部删净）。上游实现 `HttpProxyServiceImpl` 是在 `OnRequest` 时才定 `UpStreamEndPoint`（:259-266），没有预连这一步；加了它之后上游一慢，本地就在握手阶段断连，Chrome 报 `net_error -101`（ERR_CONNECTION_RESET），被误判成证书问题。
- 补上上游实现 `OnRequest` 里真正绕阻断的那一步（:268-284）：连上游时改写 ClientHello 的 `server_name` 扩展——配置 `ServerName` 非空就替换，为空就整个删掉。本模块用 `conf/domains.conf` 第二列做替代 SNI，默认空＝不发 SNI；Go 侧 `ServerName` 为空即不写该扩展。此前一直带真实 SNI 直连上游，`20.205.243.166:443` 直接被掐（`dial tcp ...: i/o timeout`），这是 github.com 打不开的真根因。
- 上游证书照上游实现 `OnCertificateValidation`（:385-391）的 `e.IsValid = true` 放行：删了 SNI 后上游证书域名必然对不上目标域，不能再按域名校验。
- DoH 顺序改成 AliDNS 优先（`223.5.5.5`），对应上游实现 移动端非系统代理走 `AnalysisDomainIpByAliDns`；Dnspod、Google 顺次作备选。
- 修缓存缺陷：解析结果按 10 分钟 TTL 缓存，候选全失败时不清缓存，会把一次 DoH 抖动锁死成整段坏 IP。改为本条候选全失败即 `delete(ipCache, host)`，下个请求重新解析（上游实现 每请求都重取第一条，不跨请求缓存）。
- 证书挂载层（`lib/cacert.sh` / `lib/certack.sh` / `lib/fftrust.sh` / `bin/cert-helper.dex`）零改动，仍为旧模块逐字节原版。
## 1.0.4

- 修复 hosts 判据缺陷：原来按 `/proc/self/mountinfo` 的源路径字段判「是否已挂我们的 hosts」，部分机型该字段是挂载根内相对路径（实测 `/adb/github-sni-bypass/hosts`），永远判否，脚本 bind 成功后立刻自己 umount 回退，导致 GitHub 域名从未钉到本机、加速完全无效。改为按「目标文件里能读到本模块标记块」判。
- 证书有效期改为 100 年、自 2026-01-01 起算（CA 与叶证书同一窗口）。此前按 `time.Now()` 签，开机早期设备时钟仍在 1971 时签出的 CA 有效期是 1971–1981，客户端一律报「不认识的颁发机构」。
- 证书挂载实现恢复为旧版 `github-sni-bypass` 的 `lib/cacert.sh` / `lib/certack.sh` 原样（就地同步不换 inode、按目标里是否有我们的证书判达标、init 命名空间 bind），只做接线替换：二进制名 `ghrp`→`ghfast`、日志名、`GHRP_ENABLE` 默认开。证书内容仍由本模块引擎按当前口径生成。
## 1.0.3

- 照上游实现 `GithubSshReverseProxyHandler` / `GithubGitReverseProxyHandler` / `TcpReverseProxyHandler` 搬入 TCP 通道：本地 22 与 9418 纯字节中继到 `github.com` 同号端口（原码默认端口 `SshPort=22`、`GitPort=9418`），解析走同一套跟随 53。
- 照 `HttpReverseProxyMiddleware` 的 h2 转发配置（`http2` ForwarderRequestConfig）搬入 ALPN 一致透传：握手阶段按客户端 ALPN 预连上游，两侧谈成同一协议后字节直通，h2 不再降级成 1.1。（该「预连」实现属自造，已在 1.0.5 整段删除）
## 1.0.2

- 照上游实现 `HttpReverseProxyMiddleware.TryGetDomainConfig` 搬入「只服务受管域名」：不在 `conf/domains.conf` 内的 SNI 一律不签证书、不转发，本机 443 不再是开放代理。
- 照其 `unknownHost` 分支搬入 DNS 污染拦截：上游解析结果若全是回环/私网，判失败并记「DNS 污染」，不连回环。
- 更正前一条错误认知：上游实现 不重写 302 `Location`，跳转靠 `codeload`/`objects` 等域同在受管清单内回落本机，本模块同一机制，无需改写。
# GitHub 加速

## 1.0.1
- 上游解析改为「全局跟随设备 53 监听者」：谁接管 53 就跟随谁（系统的跟随系统、模块接管的跟随模块），
  直接向该监听地址发 DNS 查询，不读系统 hosts，避免解析回本机；53 无人应答时才用内置上游实现 DNS 列表备选
- 内置 DNS 列表照上游实现：DoH `doh.pub`/`120.53.53.53` → `dns.alidns.com` → `dns.google`，再退 UDP 三家
- DoH 客户端改用自装载根证书（Android 上 Go 的系统证书池为空，此前 DoH 一直静默失败）
- 上游出口改判「TLS 握手成功」才算选中，握手失败的 IP 依次后移，成功后记住该 IP
- 删除自造的段白名单与 conf/seeds.conf（规范 §3.4：不在下游接症状）
- README 增「参考来源」小节，登记上游实现 与 github-sni-bypass 的取用方式与口径不符点

## 1.0.0
- 首版：hosts 钉定 GitHub 域名到回环，443 按 SNI 现签叶证书并直连上游
- 证书挂载移植自 github-sni-bypass 的 lib/cacert.sh 与 lib/certack.sh
- 自签 CA 装配进 APEX 与 /system 两套系统证书库，就地同步不换目录
- 开机自检链七项，验收六项，判据统一走 lib/probe.sh



