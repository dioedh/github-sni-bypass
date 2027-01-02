# GitHub SNI Bypass

## 6 系最终版 (503)
- 版本号不升：本次只把内置段表换成当天现拉的官方快照，仍为 `6 系最终版 (503)` / `versionCode=503`，
  包与平台资产原地平替（规范「资产不能原地改」被用户指令覆盖，记此一笔）。
- 内置段表换成当天现拉的官方快照：`src/ghfast/resolve.go` 的 `builtinWeb` 从 2027-01 的 14 条 web 段
  换成 `api.github.com/meta` 现拉（2027-01-02，HTTP 200 / 181699 B）的 **IPv4 115 段**（web 键原始 117 条，剔除 2 条 IPv6）。
  用途不变：只界定 iptables 443 接管范围，只在读不到 `state/meta.json` 时用；选路与核验池仍只认 `meta.json`。
- 重拉命令（写进注释里，不新增脚本）：
  `curl -s https://api.github.com/meta | jq -r '.web[] | select(test("^[0-9.]+/[0-9]+$"))'`
  官方改段后拿输出覆盖 `builtinWeb` 即可。
- 编译参数与上一版一致：`GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w"`
  （`go version -m` 核对 GOARCH/GOOS/CGO/trimpath 全对）；`go vet` exit 0；`gofmt -l` 无输出。
- 二进制核对：新旧 sha256 不同、新二进制内含新增段（`57.155.223.240/28`、`135.235.149.144/28`、`74.161.79.192/28`），
  且不再含旧快照特有的 `20.205.243.160/28`。
- 出包口径：`build.ps1` 在模块目录内打包时按封版名分支自动 +1，502 → 503，
  实得 `version=6 系最终版 (503)` / `versionCode=503`，包名 `github-sni-bypass-6 系最终版 (503).zip`（6270681 B）。
- 上传记录：源码 push（`main` 提交 `1be263e`）、tag `v6-系最终版`、Release「6 系最终版 · 正式版」，
  资产 `github-sni-bypass-6.503.zip`（6270681 B，sha256 `caf731e6525ae5a97dafc7e41446a584706f0872b8bb6cf9129f078dcf1c3cb1`）与同名 `.sha256`；
  回读三项（200 / 大小 / SHA256）一致，上传基线记 503。仓库未建 `update.json`（规范只对已有该文件的模块同步）。
- 回滚计划（发布规范 §3.5，三件齐备）：
  - **触发条件**：刷入后模块不加载（目录被 disable 或 `module.prop` 缺失）；真重启后 5 分钟内 `/data/adb/github-sni-bypass/run/svc.pid` 无打点；
    `verify.sh` 九项任一 FAIL；GitHub 完全打不开且 AdGuard 侧同域解析同时异常。
  - **回滚步骤**：面具 / KernelSU 卸载 503 → 刷回 `dist/github-sni-bypass-6 系最终预览版 (502).zip`（`dist` 历史包全保留，不自动清理）→
    `adb reboot` 真重启一次 → `su -c 'sh /data/adb/modules/github-sni-bypass/verify.sh'` 跑九项，九项全 0 失败即回到可用。
  - **恢复时间目标**：10 分钟内（刷回 + 一次真重启约 3 分钟，九项验收约 2 分钟）。
## 6 系最终版 (502)
- 封版：`6 系最终预览版 (502)` → `6 系最终版 (502)`，`versionCode` 仍 502（括号值 = versionCode），
  包名 `github-sni-bypass-6 系最终版 (502).zip`（不带 v）；`build.ps1` 的封版名分支本来就认 `最终版`，代码不动。
- 开机即用：新增 `lib/early.sh`（`_early_dns` / `_early_engine` 两个幂等函数，不等任何就绪条件），
  `post-fs-data.sh` 在证书段之后直接拉起 dnscrypt-proxy（127.0.0.1:5353）与 `ghfast`，
  `service.sh` 原来「等 dnscrypt ready 最多 20s」整段 + 引擎拉起段改成 `source lib/early.sh` 后幂等补位。
  实测引擎从开机 28.3s 起提前到约 4s，`service.sh` 从 33s 缩到 8-9s（真重启后打点：pfd 3-4s、svc 8s/退出码 0）。
- AdGuard 共存：上游注入从 `service.sh` 前移到 `post-fs-data.sh`（`AGH_SELF_WAIT=10`），
  抢在 AdGuard 自己的 `service.sh`（开机 8s）之前把 6 条 `[/域/]127.0.0.1:15353` 写进 YAML，
  它启动时读到即生效——不 kill、不重启对方进程（§31 不做别人的运维动作）。
  没有 AdGuard 时按原判据自己 bind 53 独占；判据不靠「53 上有没有 listen」（AdGuard 形态下 53 上没人 listen，包在 nat 层就被改道）。
- 下载域探针判据：`verify.sh` 把 `torvalds/linux` 那个 229MB 的 tar.gz 换成 `octocat/Hello-World`
  小编译包，按「下载域只验对接、超大文件不计缺陷」的口径——镜像站对超大文件不回响应头
  （`http2: timeout awaiting response headers`），探针每轮空烧 20s 记 000，测出来的是镜像站对大文件的行为，不是对接状态。
  换后实测走镜像：`镜像代取 codeload.github.com/octocat/Hello-World/tar.gz/refs/heads/master via gh-proxy.com -> 200 1369 字节`，
  单轮检测从 23-34s 降到 3-14s。
- 验收（真机 PKR110 / Android 15 / arm64，9 项全 0 失败）：共存形态 WiFi 4/4/3s、流量 5/6/9s；
  独占 53 形态流量 9/7/3s、WiFi 4/3/4s。独占形态现场：`ghfast` 占 `127.0.0.1:53`（udp+tcp）、
  AdGuard 进程为空、`iptables -t nat -S ADGUARD` 无此链。

## 6 系最终预览版 (500)
- 版本号对齐平台 Releases：平台上最后一版是 `6 系最终预览版 (495) · 预览版`（tag `v6-系最终预览版`），
  按口头要求括号号 495 + 5 = 500，`version=6 系最终预览版 (500)` / `versionCode=500`，包名走封版名分支
  `github-sni-bypass-6 系最终预览版 (500).zip`（不带 v）。
- `name` 与平台 `GitHub SNI Bypass (ciadpi)` 一致；`description` 以平台那份原文为底，
  但镜像部分按本模块实际行为改写：平台原文写的是"release/objects 下载域**可切**镜像代取或官方 IP 直连"
  （对应 6 系那版「操作」页的 + / - 手动开关），本版早已删掉手动开关，`conf/config.conf` 的实际口径是
  "先镜像站代取，镜像腿失效自动落直连，直连再失败自动回镜像"，故改为
  "下载域先镜像代取，镜像失效自动回退直连，直连失败自动回镜像"（全文 115 字符，未超 120 上限）。
- 包内功能与代码与上一版 `1.1.5 (25)` 完全一致，仅改版本号与上架文案，不改机制。
- 「第二个 ghfast 实例」的拉起路径查清（不改代码，只留证）：常驻实例的唯一入口是 `service.sh:117`
  的 `setsid "$MODDIR/bin/ghfast"`；`lib/cacert.sh:200` 的 `"$BIN" -init -ca "$CA_DIR"` 是装 CA 时的
  同步短命调用，取完 `CA_HASH_NAME` 就退出，不监听端口。所以历史上那 3 次
  `bind: address already in use` 只能是锁 fd 被 GC 回收那段时间里 `service.sh` 被重拉导致，
  修掉 `lockFile` 包级持有后本开机实测 1 个实例（`pidof ghfast` = `run/svc.pid` = 16251）。
- 清掉 `run/` 下 56 个历史 `selfcheck.<boot_id>` 去重标记（每个 3 字节，内容是当次开机的 uptime 秒数），
  只保留当前 boot_id 的那一个：`run/` 268K → 44K。**不能整目录删**，删掉当前那个会让
  `boot-completed.sh` 重拉时自检再跑一遍，违背 `selfcheck.sh:49-53` 的同机去重设计。
- 补回 `tools\mark-uploaded.ps1`：`check.ps1:1041` 的 `$manualEntry` 早已登记这个名字，脚本本体却不存在，
  导致第 ⑧ 项永远报「没有上传基线…跑一次 tools\mark-uploaded.ps1」却跑无可跑。脚本按 check.ps1 的口径
  只读 `versionCode` 写一行纯数字（`'^\d+$'` 可匹配，不写 BOM），本次写入基线 500。
  `build.ps1` 的 `$excludeNames` 同步加上 `.upload-baseline`：它是仓库侧记账文件，设备侧无代码读它，
  不进包（此前不在排除名单里，会跟着 zip 上手机）。

## 1.1.5 (25)
- 明文上游打通：`GHFAST` 链首新增 `-m mark --mark 0x6768 -j ACCEPT`，排在 uid-0 `RETURN` 之前。
  此前那条 `--uid-owner 0 RETURN` 只是退出本链，包会继续落到 nat OUTPUT 的下一条 `ADGUARD`，
  被它 `-p udp --dport 53 -j REDIRECT --to-ports 32384` 改道回 AdGuardHome，AdGuardHome 再把受管域
  转给 `127.0.0.1:15353`（本进程），绕一圈拿到回环。2027-01-02 实测：`ADGUARD` 链 udp 53 已命中
  803 包 / 56887 字节，而解析日志只见 `来源 127.0.0.1:5353`——6 路上游只有 dnscrypt 1 路在答。
- `resolveSources()` 去掉按接管形态分支：不再只在 `dnsOwns53` 时才接三条明文上游，改为无条件接入。
  以前这个判据把「本机 53 有没有被 AdGuardHome 占」当成「能不能接上游」，AdGuardHome 常驻就等于
  明文源全部作废，内置 5～6 路配置形同虚设。
- DNS 查询 socket 打 SO_MARK（`markedDialer`，`SO_MARK=0x24`，值 `0x6768`），TCP/UDP 查询与探活都走它；
  只给 DNS socket 打，转发的业务连接不打，业务仍按段表进引擎。
- 明文上游加可用性探活（照搬 FastGithub 的 `DnsClient.IsDnsAvailableAsync`）：TCP 连 53、2 秒超时、
  结果缓存 5 分钟（`stateExpiration`），不通的源直接跳过。探活同样走 `markedDialer`——不打 mark 会被
  `ADGUARD` 改道到本机 AdGuardHome（32384 确实在听），探活恒判「可用」，缓存下来的是假判断。
  不探活则一条不通的源每轮吃满 TCP 3 秒 + UDP 2 秒，而 `dnsCandidates` 要等所有源，首访被拖到秒级。
- 删除「同族复用」（`familyPool` / `familyKey` / `familyAddrs` / `familyNote`）：FastGithub 没有这个机制，
  是上一版自造的。实测同族地址对 `gist.github.com` 无效——同一 IP、同一时刻，SNI 为 `github.com`
  返回 200，SNI 为 `gist.github.com` 直接 `connection reset by peer`。剔毒后只按本域下一轮重抽
  （空答案缓存 30 秒），不加跨域地址顶替。
- 同步 `refresh` 顶部注释：原文写「这里没有段表、投毒靠测速淘汰、不按网段过滤」，与候选入口已有的
  段池核验矛盾（§2 文档与代码不符）。

- 单实例锁缺陷：`lockInstance` 的文件描述符原来是局部变量，函数返回后 `*os.File` 无人引用，
  GC 触发 finalizer 关掉 fd，flock 随之释放——第一个进程还在跑，锁已经没了。2027-01-02 实机实测：
  17:54:49 正常启动，17:55:06 又来一个实例打满整段启动日志并报
  `listen udp 127.0.0.1:15353: bind: address already in use` / `listen tcp4 127.0.0.1:443: bind: address already in use`。
  改为包级 `lockFile` 持有该 fd。
- 上游探活判据改为与真实查询一致：原先只用 TCP 拨号 53 判定可用，这条线路 TCP 53 出站不通，
  3 条明文源全被判死，解析来源仍只有 `127.0.0.1:5353`——内置多路配置等于没用。现在先 TCP 拨号、
  不通再发一次真实 UDP 查询（`api.github.com` 的 A），任一通即判可用；探活结论变化时打一行日志
  （可用 / 不可用及具体原因），失败不再静默（§37）。
- 撤回 SO_MARK 方案：给 DNS socket 打 `fwmark 0x6768` 在 Android 上等于把包扔进黑洞——
  路由按 fwmark 选表，`ip rule` 末尾是 `32000: from all unreachable`，自定义 mark 不命中任何表。
  2027-01-02 17:57:49 实测三条明文源全是 `connect: network is unreachable`。删掉
  `dnsMark` / `soMarkOpt` / `markedDialer`，`dnsTCP` / `dnsUDP` / `dnsSrcProbe` 改回普通 `net.Dialer`，
  且探活失败日志现在能指出「tcp 拨号失败: … ；udp 查询无应答」。
- 改由 `GHFAST` 链对自己的 uid0+53 包直接 `ACCEPT`（udp、tcp 各一条，排在 `--uid-owner 0 RETURN` 之前），
  nat 表 ACCEPT 终止整表遍历，引擎的上游查询不再落到 `ADGUARD` 链被改道到 44328，
  按默认路由（mark=0 → `31000 lookup wlan0`）正常出网。

## 1.1.4 (24)
- 候选入口新增「官方地址核验」：DNS 解析出的每个地址必须落进 GitHub 官方 meta 段池才算真 IP，
  不在池里的一律不进候选。此前候选 100% 由 DNS 直接给，毒地址只靠 TCP 测速淘汰，那 5 秒预算就是
  「上不去」的窗口——2027-01-01 日志实证 `gist.github.com` 六次解析得到的 `46.82.174.68` /
  `59.24.3.173` / `8.7.198.45` / `159.106.121.75` / `243.185.187.39` 在 442 段合并池里零命中，
  而 `github.com` 的 `20.247.166.64` / `20.6.7.17` / `20.205.243.166` 全部命中（零误杀）。
- 核验池与接管段表拆成两个变量：`verifySegs` 取 meta 全部 12 个服务键合并去重（排除 `actions`
  的 5790 段——那是 Actions 出口机，不承载反代域），`webSegs` 保持只取 `web` 键做 iptables 接管。
  合成一个会误杀：`api.github.com` 的真地址 `20.205.243.168` 只在 `api` 键命中，`web` 键零命中。
- 淘汰判据从「测不通就丢」改成「测通留下，核验命中的也留下、只排到末尾」：段命中证明它是 GitHub
  自己的 IP，不证明这条链路当下通（`20.87.245.15` / `4.237.22.43` / `20.205.243.165` 都在官方段内
  且全部 timeout），所以通不通交给排序反映，由 `dialAll` 逐条换人承接，不在候选入口把整域判死。
- 解析缓存改成只存「通过核验的答案」：原来缓存原始答案，毒答案一进缓存，30 秒到 10 分钟内每次拿到的
  都是同一批假 IP；改后剔空即缓存空列表、TTL 走下限 30 秒，等于每 30 秒重抽一次。
- 新增同族已通地址复用：族键取域名末两段（`gist.github.com` → `github.com`，
  `raw.githubusercontent.com` → `githubusercontent.com`，两族不互通），把同族最近一次实测通过的地址
  并列进候选。毒域剔完一条不剩时仍有真地址可试，走的仍是同一轮测速判据，不是拿未验证值顶替。

## 1.1.3 (23)
- 候选解析从「单源」改成「多源累积」，对齐 FastGithub `DnsClient.ResolveAsync`：它把每一路
  来源的答案都并进候选（`HashSet` 去重后逐个 yield），再由测速环节用「连不连得上」淘汰，
  不是「第一台给出答案的服务器就定案」。此前只问模块自带 dnscrypt-proxy 一条链路，某家上游
  返回污染地址时没有第二来源补位，整个域会因为两条假地址彻底没有候选——2027-01-01 实测
  `gist.github.com`：`alidns` 返回 `46.82.174.68` / `2001::1`，两条都连不上 → 无可用上游 → 502。
- 接回 `GHRP_DNS_UPSTREAM`：该配置项此前只被读进 `conff.dnsUpstream` 打一行日志，全代码没有一处
  拿它解析（`main.go:69` 的字段注释却写着「候选解析用的上游 DNS」，属注释骗人）。新增
  `resolveSources()` 按接管形态给出解析来源；明文源只在「本机 53 没被 AdGuardHome 独占」时接入
  ——AdGuardHome 的 `ADGUARD` 链在 `nat OUTPUT` 里排在 `GHFAST` 之前、把 dport 53 全量改道，
  明文查询会被劫回本进程形成自环（2027-01-01 实测）。没装 AdGuardHome、模块自己接管 53 时，
  配置里三条明文一并参与解析。
- `dnscrypt-proxy.toml` 的 `[static]` 从 2 家加到 3 家：新增 `doh360`
  （`101.226.4.6` / `doh.360.cn`）。stamp 按 DoH 的 DNS Stamp 字节格式算出，先拿文件里现有的
  `alidns` stamp 反验算法逐字符一致才写入。原有 `dohpub` 在移动流量下 `119.29.29.29:443` 不可达
  （启动日志 `connect: network is unreachable`），实际只剩 `alidns` 一家在服务。
- 每路来源回了什么改成按来源落日志、只在明细变化时输出：
  `解析：<域> 来源 127.0.0.1:5353=[...] ...`。此前全败时只有「解析到 2 条 [地址]，全部测速失败」，
  分不清是没人给答案还是某一家给了假答案，只能靠 dnscrypt 自己的 `query.log` 反推。
- `config.conf` 的候选解析上游注释改成与真实行为一致（原写「按顺序试第一个给答案的」，实际是
  多源并行合并），并标明「留空填内置三条」属兜底语义、待处理。
- 只追加日志与来源明细的缓存（`dnsSrcLog`），不改判定：它只决定「这行日志要不要打」，
  不参与选路，符合「不改判定的缓存」口径。

## 1.1.2 (22)
- 解析改「自己接管」，不再跟随本机 53，并按「这一刻 53 上是谁在听」分两套形态。判据取进程
  而不是模块装没装：模块可能存在却被禁用/卸载一半，那时 53 上是系统 DNS，必须走自己接管。
  · 53 上是 AdGuardHome → 做它的上游，不抢端口（见下一条）；
  · 53 上是系统 DNS → 模块自己改道接管：`GHFAST` 链里加 `udp/tcp dport 53` REDIRECT 到本进程，
    受管域自己答，其余转发系统 DNS（就是接管前那条解析路径，单一来源；转发的包出自本进程，
    链首 `--uid-owner 0 RETURN` 放行，不会被自己再截一次）。
  两种形态共用一个 DNS 服务（`src/ghfast/dnsd.go`，同步 bind `127.0.0.1:15353` 的 UDP+TCP）：
  受管域 A 答 `127.0.0.1`、AAAA 答 `::1`（TTL 300，对齐 FastGithub `DnsInterceptor` 的 5 分钟），
  其余查询原样转发。语义照 `DnsInterceptor.cs`：只改自己管的域，别的域直接流过。查询处理加
  64 并发闸门——自己接管 53 时全机解析都从这里过，不设闸门一个域被轮询就能堆出上千 goroutine。
- 与 AdGuardHome 串行而不是抢 53：实测 `nat OUTPUT` 第一条 `ADGUARD` 链把 dport 53 全量
  REDIRECT 到它自己的端口且只放行 uid0+gid9000，模块在 `GHFAST` 里再挂 53 改道永远轮不到
  （包计数 0/0）。改为做它的上游：新增 `lib/agh.sh`，`service.sh` 在引擎拉起后检测
  `/data/adb/modules/AdGuardHome`，存在就往它的 `upstream_dns` 注入 6 条域名限定上游
  `[/github.com/]127.0.0.1:15353` 等（AdGuard 的 `[/域/]` 覆盖该域全部子域，已对文档核实），
  不动全局上游与 `upstream_mode`，其它域解析路径与注入前完全一致。没装 AdGuardHome 整段跳过。
- 注入是「写配置 + 重启 AdGuardHome 让它真读到」，不是写进文件就算数：重启走它自己的启动参数
  直起二进制，**不调它的 `service.sh`**（那个脚本会做 hosts 模块检测，检出就 `touch <module>/remove`
  把别人的模块标记移除，副作用不该由本模块触发）。写后校验条目数与 `upstream_dns` 段完整性，
  起不来就整份还原 `AdGuardHome.yaml.ghsni-orig` 再起一次——宁可 GitHub 解析退回系统值
  （模块仍有 443 段表腿兜住），也不能把整机 DNS 弄断。卸载时 `agh_upstream_rollback` 收回。
- 删除「跟随 53」的取址路径：`execResolve`/`execResolveBoth`/`resolveUid`/`curlSem` 整块移除。
  自己接管后本机 53 对受管域答的就是伪造回环，降权到 uid2000 去问只会取回 `127.0.0.1`、全被过滤，
  候选永远为空。镜像站解析（`resolveStation`）同步改走 dnscrypt，不再绕 AdGuard 一圈。
- 删除 `redirectResolvedHosts`（受管域解析补 `/32`）：它存在的前提是「解析交给 53 的监听者、
  给出的地址可能落在段表外」。现在受管域一律进环回，不存在段外漏出；留着反而会把本该进环回的
  流量按真实地址再圈一遍。
- DNS 转发上游只留 dnscrypt，不回落到系统 DNS：本模块已是 AdGuard 的上游，任何发往 53 的查询
  都会被 AdGuard 改道回本模块，自环。
- 接管段表改为真正去拉：`refreshMeta` 有定义、零调用，`state/meta.json` 从没生成过，一直吃包里
  内置的 14 段快照。现由 `metaLoop` 开机动一次、之后每 6 小时一次；拉到新段表立即重装 443 段规则
  （原实现只 `loadSegments()` 改内存，内核里还是旧段，内存与规则各说各话）。首次拉回 115 条 IPv4 段。
- 修启动时序：引擎比 dnscrypt 就绪早约 11 秒（实测 `16:23:49` 引擎起、`16:24:00` 才
  `dnscrypt-proxy is ready`），第一批解析必然空答案、meta 刷新直接跳过。`service.sh` 改为等本轮
  `dnscrypt.log` 出现 ready 行再起引擎（只认新增行，避免上一轮残留造成假就绪）。
- 修 IPv6 段带崩整链：官方 web 段 v4/v6 混排，`iptables` 装 `2a0a:a440::/29` 直接 exit 2，
  重装从中断，`GHFAST` 链只剩 5 条（比内置 14 段还少）。段表改为只收 IPv4 并记跳过条数；
  装规则失败时日志写明「第 N/M 步失败、链上只剩前 K 条」，不再只留一句失败。
- `raw.githubusercontent.com` 接镜像：实测该域 4 个 CDN 地址 3 个 TCP 连不上、1 个握上手却
  0 字节，反代必卡 25 秒；镜像站代取 `README.md` 200 / 2145 字节 / `text/plain`。加入
  `GHRP_MIRROR_HARD`，与另外三个下载域走同一条代取链路。
- 修响应编不出边界的 bug：镜像腿原用 `resp.Write`，它照抄上游 `Proto`，镜像站回 HTTP/2 就写出
  `HTTP/2.0 200 OK`；h2 靠帧自带边界、从不需要长度或分块标记，1.1 客户端于是既无
  `Content-Length` 也无 chunk 终止块，只能等连接关闭——转发连接是 keep-alive，结果「收得完、
  结不了束」（raw 的 README 拿到完整 2145 字节后又等满 25 秒）。改为 `writeUpstreamResp`：
  协议、长度、分块由本地按 1.1 重算（已知长度写 `Content-Length`，未知走 chunked 并补终止块），
  逐跳头不外抄；直连腿同步改用同一函数，两条腿只有一个响应编码。
- 修同域并发请求吃空候选的 bug：`candidates` 在另一条请求正在解析该域时直接返回空切片，
  首批 6 条并行请求里 repo 主页就这样 502 掉一次（`0.24s / 0B`），而 FastGithub 对同域的
  `GetAddressesAsync` 是复用同一个 Task。改为 `done` 通道：正在算就等它算完再取结果，
  不再给空。另给「无可用上游」这条 502 分支补日志——原先客户端只看到 502，日志一行没有。
- 修候选被失败自我续期的死锁：`noteFail` 在候选已空时又设 `stamp = time.Now()`、续 1 分钟失败窗，
  而每次 502 都会触发一次 noteFail——空候选状态被自己的失败没完没了地续期，域永久卡死在
  「无可用候选」。实测 `github.githubassets.com` 连续 10 次全 502（每次 0.01 秒、0 字节）、
  一分钟过去也不重算，页面 CSS/JS 全丢，表现就是「能打开但乱序」；
  `camo.githubusercontent.com` 整批 timeout 走的同一条路（头像/图片全无）。改为：没有具体地址
  可剔、或最后一条被剔掉时把 `stamp` 清零，让下一个请求立刻重解析；「解析/测速为空的 1 分钟
  窗口」只由 `refresh` 真算完之后自己设，不再由失败续期。修后同一域 10 次里 9 次 200，
  失败也在 5 秒内自愈。
- 反代机制全量对齐 FastGithub（逐条照源码，不自行设计）：
  · 候选不截断。原来每域只留延迟前 3 条，是误读了 `DomainResolver.MAX_IP_COUNT`——它只在
    `TestSpeedAsync` 里比较「前后 3 条变了没」打日志（`DomainResolver.cs:93-98`），
    `GetAddressesAsync` 返回的是全部可连地址。截断后 assets 解析 8 条只留 3 条，
    一条抖就整域重来。改为 `maxIPLogCount` 仅控制日志展示，候选全留。
  · 新增每秒后台测速循环（`speedLoop`/`speedRound`），对应 `DomainResolveHostedService`：
    每 `testPeriodTimeSpan`(1 秒) 按候选数升序把每个登记过的域重测一遍。FastGithub 全库没有
    网络变化监听（`GlobalListener` 只是端口可用性探测），换网收敛全靠这个循环，因此本模块
    也不加网变监听。
  · DNS 查询加 TTL 缓存（`dnsLookupCache`），对应 `DnsClient.dnsLookupCache`：按应答记录的
    TTL 缓存，夹在 `minTimeToLive`(30 秒)~`maxTimeToLive`(10 分钟)，空答案按 30 秒。没有这层，
    每秒循环会把每个域每秒真查一遍（2027-01-01 实测 raw 每秒 6 次、gist 每秒 20 次即崩）。
  · 时延缓存分层（`probeAndOrder`）：成功 `elapsedTTL`(5 分钟)、常规失败 5 分钟、本机网络问题
    （ENETDOWN/ENETUNREACH，对应 `IsLocalNetworkProblem`）1 分钟；缓存期内不重测。
  · 转发改顺序遍历（`dialAll`/`dialOne`），对应 `TcpReverseProxyHandler.CreateConnectionAsync`：
    按候选顺序逐条建连、失败换下一条、全败聚合报错，**不是并行竞速**。竞速会把整批地址的
    建连配额同时烧掉（同一目标 IP 只有第一次建连能过）。

## 1.1.1 (21)
- `mirror.go` 整体换成旧件（`_tmp_v624/src/ghrp/mirror.go`）的镜像对接链路：站级 Transport 按
  「站名+本轮 IP 列表」缓存、`ForceAttemptHTTP2`、同站多边缘并行竞速拨号、同站 3xx 最多 3 跳、
  跨站不跟、硬镜像域 4xx/5xx 直接透传、指纹资源 `Cache-Control` 提为一年、HEAD 只写头。
- 修 `serveMirror` 用清单规则名当 SNI 的 bug（镜像 URL 曾拼成
  `https://gh-proxy.com/https://*.github.com/...`），改为传真实 SNI。

## 1.0.19 (20)
- 机制对齐 FastGithub：新增 DNS 接管（`src/ghfast/dnssrv.go`）。这是接管完整性的根：
  以前靠段表把 IP 圈干净，段外的域（实测 `codeload.github.com → 20.247.166.65`）根本进不来。
  现在 iptables 把 53 改道到本进程，受管域 A/AAAA 一律回 `127.0.0.1`/`::1`（TTL 60），
  其余查询原样转发给「当前真在 53 上听着的人」（AdGuard 改道落点优先，其次系统 DNS）。
  链首既有的 `-d 127.0.0.0/8 -j RETURN` 与 `--uid-owner 0 -j RETURN` 同时是防环闸：
  本进程转发上游的查询不会被自己再截一次。
- 域清单改 FastGithub 的表达式口径：`*` 匹配除点外 0 到多个字符，命中按段数多的优先。
  10 条表达式覆盖了原先 25 条精确域（含 `*.githubusercontent.com` 覆盖 raw/objects/
  release-assets/avatars/pipelines）。字段扩展对齐 DomainConfig：`noSNI` / `ignoreName` /
  `timeout` / `dest` / `resp`。域集合仍是我们自己的，不搬 FastGithub 的第三方域。
- 修一个从未生效过的判据：`domains.conf` 第二列写 `-` 本意是「不发 SNI」，
  但 `loadDomains` 把它存成空串，`upstreamSNI` 见空串又回退成真实域名，
  等于「不发 SNI」这条路一直是死的。现改为独立 `noSNI` 布尔，`github.com` / `api.github.com`
  真正走不发 SNI（FastGithub 对这两个域就是 `TlsSni: false`）。
- 状态键与解析改用实际域名：通配清单下 `r.name` 是表达式，不能再拿去做 DNS 解析、候选缓存键
  和 `Host` 头。`candidates/refresh/noteGood/noteFail/dialUpstream/dialAll` 全部改为按 `host` 记账。
- 上游证书校验分三档（对齐 `TlsSni` / `TlsIgnoreNameMismatch`）：不发 SNI 或 `ignore-name` 时
  不校验域名但仍校验证书链（`VerifyConnection` + 系统根池）；有根池时按真名全量校验；读不到根池才退回不校验。
- 新增 `respond` 选项：配了就直回应答、不连上游，语义同 `ResponseConfig`。

## 1.0.18 (19)
- 证书链补齐：把重建时漏搬的三件旧件原样搬回（这是「浏览器报证书不安全」的缺口）——
  `lib/fftrust.sh`（21501 字节，md5 与旧件一致）、`bin/cert-helper.dex`（9268 字节，md5 一致）。
  火狐自带根库、不认系统库新增 CA，缺这两个文件时系统浏览器绿、火狐必报 unknown CA。
- `service.sh` 补回运行期两段（照旧件原样、接线同旧件）：`ca_install_all` + `certack_apply`
  与火狐层 `ff_trust`；`conf/config.conf` 补回 `GHRP_FF_PREF / FF_PKG / FF_PREFS_DIR / FF_PREF_KEY`。
- `verify.sh` 新增第 7 项「火狐信任」：两个 Conscrypt 用户库各一张与 `ca.der` 同内容的证书 +
  Fenix 开关库 + Gecko `user.js` 两处开关，缺一件即 FAIL；`features.md` 同名登记。
- `uninstall.sh` 补卸载对称：只删与 `ca.der` 内容相同的用户库证书，不动用户自己装的。
- 下载域入口覆盖（这才是「镜像站接不上」的最后一环）：接管只按段表 IP 圈流量，
  而三个下载域解析到的是段外地址（实测 `codeload.github.com → 20.247.166.65`，不在 14 段内），
  于是请求从引擎旁边直接过去，`mirrorHard` 从来没被调用过——引擎日志里一条「镜像：」都没有。
  现新增 `redirectDownloadHosts()`：把 `GHRP_MIRROR_HARD` 三个域当时的解析地址补进 GHFAST 链
  （幂等，已在链里的跳过），挂在既有 `warmUp` 上，不新增守护进程。受管域候选来源仍只有段表。
- 下载域镜像腿修机制（这是 codeload 回 000 的根因）：`mirror.go` 原来自己写死
  `223.5.5.5 / 119.29.29.29` 发裸 53 查询来解析镜像站，而本机 nat 把 dport 53 一律改道
  （ADGUARD REDIRECT 到本机端口；流量/ WiFi 另有 sla_*_dns_dnat 转发到运营商或网关 DNS），
  写死公共地址等于问不到任何人。引擎自己的日志实证：`release-assets…落直连（没有可用镜像站）`。
  现改为只跟随设备真正在用的解析者：先走系统解析器实测（与受管域同一入口 `execResolveBoth`，
  由 netd 决定问谁），拿不到再问「53 端口实际被谁接走」的本机端口（`dnsServers`）。
  整段自建公共 DNS 解析（`resolvePublic`）删除，不再有第二套解析实现。
- 镜像腿证书校验收回来：原 `dialStation` 用 `InsecureSkipVerify: true` 连镜像站，
  等于给中间人开门。现用模块自己的根池（`<state>/ca/store`，即模块装进系统库的那 146 张，
  含公共 CA）校验；根池为空时宁可直接回落直连，也不在无校验的情况下传字节。
- 火狐层判据改回原生事实：原来用「`ls /data/data/<pkg>` 失败」判断用户区未解锁，
  在 SDK35 上不成立（未解锁该目录照样列得出来），导致每次开机那一刻把「读不到」谎报成「没配置」，
  报 `fenix_pref_missing gecko_profile_absent` 并触发无谓补装——用户库被堆成
  `2a24c0c1.0/.1/.2/.3` 四份就是这么来的（设备实证：四份 md5 全同，prefs.js/user.js 从没被动过）。
  现改为只认 init 设的 `sys.user.0.ce_available`；火狐没装则整段不判。
- 火狐层执行时机改到 `boot-completed.sh`：`service.sh` 跑在 late_start，CE 必然未解锁，
  在那一刻登记等于白跑。boot-completed 由系统在 `sys.boot_completed=1` 后触发，CE 已可用。
  同一入口 `ff_trust` 幂等，audit 全过只记一行。
- 受管域清单按「有没有实际用途」收口：移出 `support.github.com`、`windows.github.com`、
  `github.io` 三条，清单由 28 条降为 25 条。依据（v1.0.17 双线路各跑完整清单）：
  · `support`/`windows` 两条线都稳定 400——段表地址抢赢、连到不认该 Host 的服务，
    而它们不是 GitHub 自有 CDN 段（support 走 Zendesk、windows 是老 GitHub for Windows 跳转页），
    段表对它们本来就没有意义；替代入口分别是 help.github.com 与 desktop.github.com（均在 / 可直达）。
  · `github.io` 是 Pages 裸域，本身不提供内容，真实目标为 `<用户名>.github.io`；
    系统解析器把它拦成 0.0.0.0，两条线实测均失败（000/14s、502/12s）。
- `gist.githubusercontent.com` 保留并列为待攻项：它是 Gist「Raw」的真实内容域，有实际用途。
- 并发仍为 12 路硬上限、候选缓存仍 2 分钟，本次不动机制，只改清单；两条线各跑完整实测见发布记录。
- 顺手修 `resolve.go` 头注释里写死的「28 个域」：数字属手抄副本（§7），改为不写数量。

## 1.0.17 (18)
- 建连预算按候选来源分开：该域自己的地址（已验证 + 系统解析）给 8 秒，
  段表兜底只给 2 秒。原因（2027-01-01 实测）：65 条候选 × 8 秒 = 最坏 48 秒，
  流量线路上一大片 12 秒超时、只过 8 个域；段表是兜底，快速失败把并发槽位让出来。
- 仍是单批全并行（不拆两阶段）：两阶段会让污染地址先吃掉整段预算。
## 1.0.16 (17)
- 拨号回退为「单阶段全并行」，撤销 1.0.15 的两阶段。原因（2027-01-01 实测）：
  两阶段实测掉到 11/28（前一版 22/28）——`github.com` 的系统解析给的是污染地址
  `57.155.223.240`，它先把整个阶段预算吃掉，段表那批还没开始就撞上客户端超时。
- 保留 8 秒建连预算与只读 `Trying` 行的取址方式：这两条让 `githubassets`、`raw`
  这类 CDN 域能拿到并使用自己的 IPv6，而不是错误的 140.82.x。
- 已知遗留：`api.github.com` 会被段表地址抢赢而返回 301（同证书不同服务），
  属取舍代价，不再用两阶段去换。
## 1.0.15 (16)
- 拨号改两阶段：先只打「该域自己的地址」（已验证 + 系统解析实测），全失败才退到段表。
  原因（2027-01-01 实测）：段表地址与解析地址并行时，段表更快会抢赢，而段表给的是
  「同证书不同服务」的机器——`api.github.com` 因此被 301 回 `github.com`
  （证书都是 `*.github.com`，证书校验拦不住这种错认）。
- 上游建连预算 5 秒 → 8 秒：直连实测 `github.githubassets.com` 要 8 秒才回 404，
  5 秒仍会把它判死，页面静态资源全丢。并行拨号下该值不叠加延迟。
- 修 githubassets/raw 类域只能靠段表的问题：取址已只读 `Trying` 行，
  这些域现在能拿到自己的 IPv6（2606:50c0:800x::）而不是错误的 140.82.x。

## 1.0.14 (15)
- 取址改为「只读 curl 的 `Trying <ip>:443`，不等建连成功」。
  原因（2027-01-01 同一时刻对照）：`github.githubassets.com` 直连能拿到 404（IPv6 通），
  经模块却是 000——因为上一版要求 curl 建连成功才收地址，而该域建连要 8 秒，
  4 秒超时后就被判「解析无答案」，退化到段表 140.82.112.1（错误的服务器）。
  现在解析毫秒级就能拿到地址，建连交给引擎并行做。
- 上游建连预算 2 秒 → 5 秒。并行拨号下这个值不叠加延迟（12 路同时进行），
  而 2 秒会把「8 秒才握手完」的 CDN 域永远判死，导致页面静态资源全丢。
- `connect-timeout` 只给 1 秒：只为拿解析结果，尽量少消耗该 IP 的建连配额。

## 1.0.13 (14)
- 失败地址不再做会话级永久拉黑，只在「本轮」内跳过；缓存到期重新给机会。
  原因（2027-01-01 实测）：本机 IPv6 出口会抖——同一个 `2606:50c0:8001::154`
  20 分钟内由 302/5s 变成连续三次 000/8s。永久拉黑等于一次抖动就把地址永久摘掉，
  表现成「第一次能开、之后整域 502」。
- 段表始终补一批做后备，不再只在「解析完全无答案」时才展开。
  实测解析（系统解析器）只给 1~2 条地址，单靠它一抖动整域就没有后备。
- 已有「已验证可用地址」时不再跑实测解析：省掉每次 4 秒的双栈实测，
  对应口径「用了这个 IP 就一直用它，直到用不了再重新枚举」。
- 已验证地址自己连不上时从 good 里摘掉；候选全坏才让缓存立刻过期、重新枚举。

## 1.0.12 (13)
- 候选改走系统解析器（netd）实测取址，不再由模块自己发 DNS 查询。
  依据（2027-01-01 本机实测）：nat OUTPUT 第一条 ADGUARD 把 dport 53 一律 REDIRECT 到
  `127.0.0.1:54100`，而 AdGuard 对模块的裸查询直接回 `rcode=5 REFUSED`（应答头
  `4242 8584`，ID 对得上）；直连 `223.5.5.5` 回 `rcode=4 NOTIMP`、`119.29.29.29` 超时。
  唯一给出真答案的通道是系统解析器，`curl` 正是走它，且返回的 `%{remote_ip}` 就是它
  真实 TLS 连上的地址——拿到即「已验证可用」，对应 FastGithub 的 OrderByConnectAny。
  同一轮实测证据：`api.github.com` 20.205.243.168 200/0.69s、
  `avatars.githubusercontent.com` 2606:50c0:8002::154 302/3.3s、
  `github.githubassets.com` 2606:50c0:8001::215 404/6.3s、`gist.github.io` 2606:50c0:8002::153 404/1.1s。
- 上游建连改并行：一次最多 12 条在途，谁先握手成功就用谁并立刻取消其余。
  此前串行 2 秒一条，候选一多就把首访拖到十几秒（github.com 首页实测 12 秒）。
  并发上限不动（12 是硬上限，32 路会被判成扫描）。
- 解析结果剔除 `0.0.0.0` 与回环：`github.io` 被拦时系统解析给的就是 0.0.0.0，
  拿它当候选等于把该域直接判死。
- 裸 53 查询保留为备路，只在系统解析器完全给不出答案时才走。

## 1.0.11 (12)
- DNS 只跟随「53 端口实际被谁接走」的那一个解析器，不再自拼公共 DNS 多源。
  依据：nat OUTPUT 第 1 条是 ADGUARD，把 dport 53 的 udp/tcp 一律 REDIRECT 到
  `127.0.0.1:48888`（`ss -lntup` 确认 AdGuardHome 在 48888 同听 udp+tcp，提供标准 DNS），
  只对 `uid 0 + gid 9000` 放行；引擎 uid0 但 gid 不是 9000，裸 53 全被改道，
  表现就是同一域上一分钟拿到 4 条答案、下一分钟「无答案」。现在从 `iptables -t nat -S`
  读出实际目标端口再问它，端口变了照样跟得上；无改道规则时才回落 127.0.0.1:53 与系统 DNS。
- 解析只回 CNAME 的域（`gist.github.io`、`github.io`、`github.githubassets.com`）跟随 CNAME
  再查一次，最多 2 跳。此前只看 A/AAAA，这类域被判「无答案」，只能落到段表 64 条 IPv4 上。
- 候选合并「本会话已验证可用地址」：`noteGood` 记录真建连成功的地址，缓存到期后仍排最前，
  直到它自己连不上才让位（对应 FastGithub 把「历史未过期 IP」与新解析合并）。
  此前缓存一到期就把唯一能用的地址丢掉，表现成整站时通时断。

## 1.0.10 (11)
- 候选同时查 A 与 AAAA。原因：2027-01-01 实测 WiFi 下 `185.199.x` 的 IPv4 整段不可达
  （`curl -4 avatars.githubusercontent.com` 8 秒 000、钉死 185.199.110.133 同样 000），
  同域 IPv6 是 302/1.2s；只查 A 记录等于把 avatars/raw/docs/pages/gist.io 全部判死。
  此语义与 FastGithub `GetAddressRecordsAsync`（A + AAAA 都取）一致。
- 解析器对 AAAA 记录（type 28）解析结果纳入候选，候选按地址族各自进池、不预设先后。
- 上游建连预算 6 秒 → 2 秒：一条地址不通立刻换下一条，坏协议族不再把首访拖到 12 秒。
- `managed` 收紧：只有清单里显式写 `*.` / `.` 前缀的条目才扩展子域，其余只做精确匹配。
  原因：`alive.github.com`、`collector.github.com` 不在清单（清单注释写明 collector 不接管），
  却被任意条目的 `.` 后缀规则接管，客户端不认自签 CA，日志成片「本地 TLS 握手失败 bad certificate」。

## 1.0.9 (10)
- 候选来源改为「解析答案全部」，段表只在解析一条都拿不到时才展开兜底。原因：2027-01-01 实测
  `avatars5/avatars6/pages.github.com/gist.github.io/github.io` 连测 4 批 256 条段表全部落空——
  这些域在 185.199.x 上，不在 GitHub 自有段内；每域再塞 64 条段表只会把首访拖到 10 秒超时。
- DNS 查询改 53 端口 TCP 优先、UDP 回退，并合并系统解析器与公共源的全部答案（不再截断 3 条）。
  原因：日志成片「解析：xxx 无 A 记录」，而同一时刻 curl 能正常解析——UDP 53 在丢包线路上整包被丢，
  表现为「该域没有答案」。此语义与 FastGithub `DnsClient`（53 端口用 `TcpRequestResolver`）一致。
- 段表补 `185.199.108.0/22`（GitHub Pages / raw / avatars / docs / gist.io 的真实段）；
  每 /24 采样点由 `.1/.3/.5/.7` 扩为含 `.133/.153/.199/.253`，高位地址不再漏采。
- 上游建连加证书校验（根证书取自设备 `/system/etc/security/cacerts` 与
  `/apex/com.android.conscrypt/cacerts`）。污染地址（57.155.223.240）与「TLS 通但 HTTP 403」
  的假命中在此被剔除；证书库读不到时退回不校验，不因此全灭。
- `meta` 段表刷新改用本模块 DNS 客户端解析 `api.github.com` 后直连取回，
  不再依赖指向 `[::1]:53` 的 Go 解析器（此前每次必然失败）。
- 修正日志文案：接管行原写「443 全量进引擎」，实际早已按段表 REDIRECT。

## 1.0.8 (9)
- 删掉预热预连与独立探测，候选只在真实请求时按顺序建连，第一个成功即承载本次请求。

## 1.0.7 (8)
- 接管改为按官方段表 REDIRECT（不再全量 443 重定向），候选改为解析优先 + 段表批。

## 1.0.5 (6)
- 恢复网段枚举，建连预算降到 2 秒档。

## 1.0.4 (5)
- 候选改为纯 DNS 答案（流量线路 UDP 53 被丢，实测全灭）。

## 1.0.2 (3)
- 搬回旧模块证书件（CA 与本机装载链）。

## 1.0.0 (1)
- 初始版本：证书挂载沿用旧模块，反代机制按 FastGithub 重写。
