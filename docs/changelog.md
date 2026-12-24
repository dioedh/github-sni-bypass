## 6.2.4（build 391）：族内互借改为「不足 HINT_CAND_MAX 就触发」，单候选不再固化

- **现象**：同一套建池逻辑下，`github.dev` 长期只有 1 条候选；`central / uploads / collector / education` 一度各只 1 条（重启后恢复到 8–10 条）。用户侧表现为「别的域都通，就这几个偶发整域不可用」。
- **证据**：`meta.tab` 族映射显示 `github.dev` 属 `solo` 族（族地址 0 条），`central/uploads/collector/education` 属 `core` 族（68 条）；`hint_sysdns` 只问系统 DNS 一路，`github.dev` 仅回 1 条 `51.137.3.17`，DoH 回 `20.99.227.183`，两条实测均 302/svr=0 可用；池里只留 1 条，说明入池后没有补足。
- **根因**：`lib/hint.sh` 的族内互借写的是 `[ -n "$_hb_line" ] || { … }`——**只要本域本轮有 1 条就不借**。于是「一次 DNS 抖动 → 当日只有 1 条 → 每轮沿用这 1 条 → 永远 1 条」被固化；`_hb_borrow` 的整行覆盖写法还会把本域当轮已验活地址冲掉。
- **修法**：触发条件改为「本域候选数 < HINT_CAND_MAX（4）」，并把借来的地址**合并去重**进现有行（不再整行覆盖）。借来的地址照样过 `hint_score` 双枪 + 证书自证，判据一条没放松，只补冗余。
- **影响面**：`lib/hint.sh`（+21/−3）。地址来源仍是官方 meta + 实时解析 + scan 活位，未引入第三方解析、未造地址。
- **实测（v6.2.4/391 装机热激活，单域重建）**：`central.github.com` 10→4、`uploads.github.com` 8→4（收敛到 HINT_CAND_MAX，仍在多候选冗余）；`github.dev` 仍 1 条（solo 族无同族可借，属上游单地址事实，记录不阻塞）；`release-assets` 1 条（`RS_MIRROR_HARD` 设计如此，直连拿不到字节）。36 域巡检口径（uid2000、`--resolve` 钉回本机、`-m 8`）**失败 0**，池 56 行 / 36 域，ghrp 未重启（pid 10720，池已热同步）。

## 6.1.3（build 380）：ciadpi 换上游 9109d63，-y 参数表开机真正 load，根治冷启动首枪慢

- **现象**：开机（冷启动）后第一次访问 GitHub 慢——`ciadpi.params` 开机即被截断为 0 字节，分片参数表为空，首枪要对每个目标 IP 现场重撞 TLS 分片（`-A t,r,s,n`），表现为「开机后首次点开 GitHub 先转半天」。
- **根因**：旧版 `bin/ciadpi` 的 `-y` 是半残废——二进制里搜不到任何 load 痕迹（无 `load_cache` / `cache ip count`），也搜不到信号处理（无 `on_cancel` / `on_hup` / `SIGHUP`）；实测开机把 `ciadpi.params` 截断为 0 字节、优雅退出也不回写。分片参数「关机不存、开机不读」，每次冷启动都从空表现场撞参。这正是 v6.1.2（warmLink 撞参）没覆盖的另一半：warmLink 只解决「切网后参数失效」，没解决「开机参数根本没存」。
- **修法**：按 §3.3 直接搬上游 `hufrea/byedpi` 的 `9109d63`，该版 `-y` 已是双向——启动 `fopen("r")`+`load_cache` 读回、退出 `fopen("w")`+`dump_cache` 写盘、`SIGHUP→on_hup→dump_cache` 运行中写盘；且 `-L <0-3>`、`-T timeout`、`-y cache-dump` 与旧版完全一致，service.sh 启动参数一行不改。NDK r27c API35 clang 交叉编译 ARM64（旧版静态链接 146408 B，新版动态链接 77352 B，功能等价、只补 load/dump）。模块侧在 `lib/sentinel.sh` tick（60s）每轮 `kill -HUP` 一次触发运行中 dump，崩溃/断电最多丢一个 tick 周期；正常关机仍走 SIGTERM 退出 dump 保全部。
- **影响面**：`bin/ciadpi`（替换）、`lib/sentinel.sh`（tick 内 +9 行）。service.sh 参数、nat 规则、证书链、镜像通道、竞速池未改。
- **实测（真重启，v6.1.3/380 装机运行）**：
  - **读回链路自证**：把 `ciadpi.params` 复制一份喂给一个新起的同参实例（`-p 18081 -y <副本>`），启动后 `kill -HUP` 落盘，副本 **9 行进 → 6 行出**（3 行被 TTL/无效行剔除），证明「启动即读 + 运行中 HUP 落盘」双向生效；不动在线服务，做完即清理，端口/文件零残留。
  - **自动落盘**：哨兵 tick（60s）自动 HUP 生效，`ciadpi.params` 时间戳连续推进 00:31:02 → 00:33:05 → 00:38:25，文件稳定 887 B / 19 行（新格式 `0 <IP> 443 <lu> <epoch> <d> <host>`）。
  - **重启时序**：00:34:07 下发 reboot → adb 上线 23.1 s → `sys.boot_completed=1` 31.5 s；00:34:42 `ciadpi started pid=21508` / `ghrp started pid=21660`，00:34:46 预热判定「快照可用 36/36，跳过建池，只撞分片参数表」，00:34:58 规则就位（网段 165、nat443 343、quic 287、mss 353）。距 reboot **36.9 s** 首次 GitHub 200（首枪 4.40 s；此前 00:34:37 一次 000/3 ms 是 ghrp 尚未监听，属开机窗口正常态）。
  - **五项终极检测**：① ciadpi/ghrp 在位、`-c 72`、443 监听 2、`uid-owner 2000` 分流 1、缺排除段规则 0、段规则 344；② 六入口 200/200/200/200/200/301（gist 根路径 301 属语义正常、raw LICENSE 18431 B 真下到字节）；③ 40 并发 40/40 全 200，ghrp fd 峰值 80（上限 130），静置 8 s established 回落到 25、无单调上涨；④ `-u 3600`、params 每 tick 刷新、hint 快照 3307 B 在位；⑤ 蜂窝 就绪 884/572/649 ms（body 2.9–3.3 s 为 532 KB @≈1.3 Mbps，属带宽非模块），回 WiFi 0.957 s → 0.091 s，全程规则 344 不掉、无 502。
  - **唯一 502**：`verify.ps1` 功能项 `codeload.github.com` 一次 502（开机后 1 分钟内 ghrp 尚在建快照/选路），当场连打 5 次全 200（0.29–0.88 s），属预热窗口非稳定态。
  - **两项非缺陷提示**：`verify.ps1` 第 3 项报「post-fs-data 本次未执行」是工具时间口径问题——`run/pfd.start`、`run/pfd.end` 均在，时间戳显示 1971 是因为该阶段跑在系统校时之前；开机日志「证书巡检缺项：fenix_pref_missing gecko_profile_absent」是火狐 profile 在 App 启动前不存在，随后巡检 900 s 周期复位。
- **参照**：§3.3 直接搬上游（`hufrea/byedpi` @ `9109d63`）；§30 分片参数是 ciadpi 传输层参数（对目标 IP 用哪种 TLS 切包），不是模块分流判定（哪些域走 ciadpi 反代仍是随包显式规则），缓存它≈DNS TTL 缓存、不改判定。

## 6.1.2（build 379）：切网后立即撞 ciadpi 新链路分片参数，根治「切回 WiFi 15s/000」

- **现象**：五项终极验收第 5 项 FAIL。v6.1.1/378 真机互切：蜂窝首枪 6.77s、二枪 4.72s；回 WiFi 首枪 15.0s、二枪 6.82s、三枪 000/15s 超时，第 4 枪才回到 0.11s。
- **证据**：ghrp.log 切网后「链路切换…清空连接池与选路记忆」确实触发，但随后「慢请求就绪=4.476s/5.521s/14.97s」「上游失败 timeout awaiting response headers」成片；`ciadpi.params` 时间戳停在 4.5 小时前（本次开机与切网都未更新）。对照 6.0.7（build 374）实测「回 WiFi 2.03s/0.208s/0.311s」——退化明显，且性质从「传体慢」变成「首响应慢」。
- **根因**：ciadpi 分片参数（`-A t,r,s,n` 对 TLS ClientHello 分片）按「目标 IP」缓存在内存（`-u 3600`），`-y` 参数表开机被截断、退出也不回写，它从不感知「链路（WiFi↔蜂窝）变了」。切网后旧链路参数在新链路失效（GFW 检测点/路径变了），TLS 握手被静默掐断，请求只能在首响应预算上挂死。6.0.7 只修了「建连旧出口」（egressIP/linkSettling），从没覆盖「分片参数跨链路失效」这一层；warmup.sh 的撞参只在开机触发，切网无人触发。以前 build 359 恰好竞速选出的 IP 参数能跨链路复用，后来权威 IP 池更新（20.x 共享前置增多），切网首选 IP 的参数必然失效，这个一直存在的缺口才暴露成 15s/000。
- **修法**：`src/ghrp/main.go` 新增 `warmLink`，`watchLink` 检测到切网、`resetLinkState` 清完选路记忆后，异步对走真实 GitHub 边缘的域（scanDoms）并发 6 路做一轮「只握手、不发请求」的轻量 TLS（`dialUpstream` 握手成功即关），把新链路分片参数撞进 ciadpi 缓存，同时触发竞速重选优边；稳定窗（30s）内只撞一次，避免切网抖动重复撞。
- **实测（v6.1.2/379 真重启）**：回 WiFi 首枪 0.866s（基线 4.33s）、二枪 0.208s、三枪 0.110s；就绪（`-r 0-0`）蜂窝 1.1s→0.71s→0.22s、回 WiFi 0.56s→0.10s→0.11s。就绪由修复前 4.5s/5.5s/14.97s 回到 0.4–1.4s。蜂窝完整 body 首枪 5.27s、二枪 7.64s 全在「传体」（532KB @ 90–130KB/s），与 6.0.7 口径一致，属蜂窝带宽非模块行为。切网撞参窗口内 4 个 `context canceled` 502（gist/raw/github.io），复测全部 301/302 恢复，非稳定态 502。
- **影响面**：只 `src/ghrp/main.go`（+54 行）与 `bin/ghrp`（重编）。ciadpi、shell 脚本、nat 规则、证书链、镜像通道一行未改。

## 6.0.8（build 375）：删掉「操作」按钮入口，模块只做全自动后台

- **现象**：模块包里还带着 `action.sh`（158 行）。在面具管理器点「操作」只会在终端刷一屏状态文本（版本、三进程、443 监听、规则条数、缓存、证书、最近日志），点完即退，不改变任何状态。
- **根因**：历史遗留。v1.4.7 之前它是 WebUI 页面入口（`page/` + `run.cgi` + httpd），那次改成纯函数回显后，入口本身被留下来当"排障窗口"。但本模块定位是全自动后台运行，正常状态不需要人点；真出问题时 adb 看日志比这更细。留着等于一个永远只有一个按钮、且点了不改任何东西的界面。
- **修法**：`git rm action.sh`；连带删除 `lib/meta.sh` 的 `meta_status()` —— 全仓库唯一调用者就是 `action.sh` 的状态行，按 §12「零引用即删」一并清掉；`tools/check.local.ps1` 那条判据原是无条件读该文件，删后会整脚本崩溃，改成「存在才校验、不存在视为成立」。
- **实测**：`sh -n lib/meta.sh` 通过（exit 0）；`tools/check.ps1` 0 项失败 / 2 项警告（套件漂移 + 未上传仓库，均为既有项）；删后全仓库 grep `meta_status` 命中 0。装机为整目录替换（`rm -rf $modDir; mv $stage $modDir`），设备上旧 `action.sh` 随之消失，不需单独清理。
- **影响面**：`action.sh`（删）、`lib/meta.sh`（删一个函数，其余未动）、`tools/check.local.ps1`（判据容错）。转发、竞速、证书链、nat 规则、双栈落地、单实例锁一行未改。
- **参照**：§12 零引用即删、规范 13.0 纯函数入口、骨架 `check.ps1` 第 11 项（只在有 `webroot/` 时才要求 `action.sh`，本模块无 `webroot/`，删除合规）。

## 6.0.7（build 374）：单实例改成内核 flock；切网不再往「即将拆除的出口」上建连

这一轮两条都是结构性缺陷，不是参数问题。

### 一、单实例改用内核 flock 互斥，不再靠脚本巡检

- **现象**：`pgrep -f ghrp` 曾数出 52 个「进程」，实际只有 1 个 `bin/ghrp`，其余 14 个是命令行里恰好含 `ghrp` 的 `sh`（`lib/ghrp-snap.sh` 等）、再加 magisk 与 app_process。按名字模糊匹配既会误报，也挡不住真的多实例。
- **根因**：原先靠「启动前探测 + 多于一个就杀」的巡检式判据，天生有窗口——多出来的那个在窗口内已经在服务、在拨号、在写状态文件。且判据只覆盖脚本实例，`bin/ghrp` 归 `--stop` 单独处理，两者口径容易漂移。
- **修法**：`ghrp` 在 `main` 里做任何事之前，对 `/data/local/tmp/ghrp.pid` 取 `flock(LOCK_EX|LOCK_NB)`。抢到才继续；抢不到说明已有实例持锁，读 pid、`SIGKILL` 结束它，最多等 5 秒拿锁接管。锁由内核维护，进程以任何方式消失（正常退出、`kill -9`、OOM、断电）都自动释放，不存在「锁残留」需要陈旧判定或回收脚本。
- **实测**：直接重放同一命令行起第二个实例 → `ghrp.log` 记录 `单实例：已在运行的 ghrp pid=17055 已结束，本进程接管运行权`，旧 pid 消失、`pidfile` 改写为新 pid，全程 `bin/ghrp` 数量恒为 1。
- **影响面**：只 ghrp。ciadpi 侧靠 1081 端口独占（第二个实例 bind 失败即退）与 `--stop` 的归属判据。

### 二、切网后不再往「即将被拆除的出口」上建连

- **现象**：蜂窝→WiFi 后头 1–2 枪必挂：第一轮 wifi2/wifi3 连续两次 `000/20s`，第二轮 wifi1 `000/15s`，随后 5.8s / 4.7s，第三枪才 0.5s。WiFi→蜂窝同形态（`cell_warm 15.0s`，打满 `--max-time`）。
- **根因**：清连接池是对的（`watchLink` 500ms 采样 + `resetLinkState`），但**清池扔不掉正在建的连接**。Android 切网不是原子的：`18:31:15` 开 WiFi 后 uid0 路由仍在 `rmnet_data2`，池里 14 条连接源地址全是 `100.246.177.211`；`18:31:16` 才出现一瞬 `Network is unreachable` 并翻到 `wlan0`。在这 1 秒里拨出去的连接绑在即将被拆的接口上，接口一拆每个报文都被策略路由丢弃、TCP 什么都不回，请求只能在首响应预算（慢档 10s）上挂死，再叠换手期「等 25s」重试 → 15–20s 白屏。
- **修法**：以出口地址为事实源。新增 `egressIP()`（UDP connect 只走路由查找、不发包，读回本地源地址）与 `waitEgressStable()`（连续两次采样到同一非空地址才算落定）。`dialUpstream` 在 `linkSettling()` 期间先等出口落定（上限 1.5s）再建连；`watchLink` 检测到链路指纹变化后，先置 `linkAt`、等出口落定、再 `resetLinkState`、再以落定时刻重算 30s 稳定窗。
- **实测**：`ghrp.log` 出现 `出口落定在 100.246.177.211` 与 `出口落定在 192.168.1.60`，池内连接随之处处换源；回 WiFi 由「15–20s 超时」变为 **2.03s / 0.208s / 0.311s**。蜂窝侧首字节 0.41–2.48s 正常，总耗时 5.3–6.7s 全在「传体」：532KB 用 2.2–5.8s ≈ 90–240KB/s，属出口带宽（同机 `ping 8.8.8.8` 193ms、网关 8.5ms），非模块行为。
- **影响面**：只本模块上游拨号路径，`linkSig` 判据未改。

**参照**：Go 官方 `http.Transport.CloseIdleConnections` 明确「does not interrupt any connections currently in use」（pkg.go.dev/net/http），所以清池这条路做不到给在途连接兜底；`flock` 随进程消失由内核释放，与 6.0.6 里 mkdir 无主锁的对照一致（kindatechnical / interviewstack）。

## 6.0.6（build 373）：uid 0 例外的锁把「没做成」当成功，规则缺了两天、日志还在报「已重建」

- **uid 0 例外每 60 秒假报「已重建」，规则实际从 2026-12-20 起一条都没有**
  - 现象：`log` 每 60 秒一条「优先级：uid 0 例外已重建为带 DNS(53) 放行的版本（原 0 条）」（18:02:16 / 18:03:16 / 18:04:17…），而 `iptables -t nat -S OUTPUT | grep -- '-j RETURN'` 为空、`--uid-owner 0 -j RETURN` 0 条；`log.1` 历史同类记录累计 1051 条。
  - 根因：`probe.sh` 的 `ipt_uid0_sync` 用「mkdir 目录锁 → 清光所有 uid 0 RETURN → 插回链首」维护一条本来幂等的规则。锁目录 `/data/local/tmp/ghsni-ipt.lock.d` 没有属主、没有 pid、没有陈旧判定，`kill -9` / 断电时 `rmdir` 不执行就永久残留；而拿不到锁的分支写的是 `return 0`（当成「对方在改，交给它」）。2026-12-20 20:00 那一把锁残留之后，每次调用都 `mkdir` 失败 → `return 0`，`prio_guard` 里 `ipt_uid0_sync && log "已重建"` 见返回 0 就打日志——规则永远不插，日志永远说成功。**两个错叠加：把并发冲突当成功（失败不可见）；无主锁永不自愈（一次中断永久卡死）。**
  - 修法：删掉整段锁与清空逻辑，改用 iptables 自己的幂等语义——`-C` 命中即存在、缺了才 `-I OUTPUT 1` 补一条、补不进去 `return 1` 交由调用方如实报错；同规格重复条修剪到一条（并发同时补插最多多一条等价规则，不影响匹配，下一轮自愈）。旧式无 `! --dport 53` 规格的残留先按精确规格清掉，否则与目标规格并存会让 `-D` 永远收敛不到一条。`sentinel.sh` 判据改为「正向且带 `! --dport 53`」计数（166 条 `! --uid-owner 0` 分流条不会被数进来），日志拆成成功与 `WARN 收敛失败` 两条，不再把失败写成成功。
  - 同源一处：`ipt_uid0_pos` / `redir_anchor` / `ipt_uid0_ensure` 原来的 `/owner UID match 0/` 会命中 `!owner UID match 0`（166 条负向分流条的显示形式），取到的是分流条行号；改成精确排除 `!owner UID match`（不能写 `/!/{next}`——例外规则自身带 `! --dport 53`，显示为 `dpt:!53`）。
  - 同源第二处：`sentinel.sh` 的 `hintfull.lk` 也是「mkdir + 后台子 shell 末尾 rmdir」，`kill -9` 后永久残留会让**周期全量刷新永远不再执行且无声**。按 `lib/hint.sh` 的 `hint.refresh.lk` 同口径补 30 分钟陈旧回收（`stat` 取不到时不判过期，避免误删活锁）。
  - 实测：删残留锁后连调 `ipt_uid0_sync` 三次，`rc=0/0/0`、`ipt_uid0_cnt=1/1/1`（幂等）；`-L` 第 1 行为 `RETURN … tcp dpt:!53 owner UID match 0`，`ipt_uid0_pos=1`、`redir_anchor=2`、判据 `_un=1`；热重启后观察 130 秒（两个周期）「uid 0 例外」日志增量 **0**，规则稳定 1 条。
  - 影响面：只本模块。`uninstall.sh` 增补回收 `/data/local/tmp/ghsni-ipt.lock.d`（`clean.sh` 的 `ghsni-*` 通配已覆盖）。
  - 参照：`iptables -C` 幂等判存的序列见 macmyths「scripts can use it to avoid blindly adding duplicates」、simplified.guide 的 `--check` → `--insert` 两步；文件锁随进程死亡由内核释放、`mkdir` 锁 `kill -9` 必留残骸见 kindatechnical / interviewstack 的对照（本项目内正确范式早已存在于 `fallback.sh` 的 pid 判活 + 陈旧回收，`ipt_uid0_sync` 当年没跟上）。

## 6.0.5（build 372）：四处只在热重启/长跑下才暴露的缺陷

这一轮全部是「功能其实没坏、但运维动作和长时运行会撞上」的缺陷，逐条从根因改，不加兜底。

- **脚本没有执行位（运维动作直接死）**
  - 现象：`./service.sh --stop` 报 `can't execute: Permission denied`，热重启链路整条走不通。
  - 根因：出包用 PowerShell `Compress-Archive`，zip 不记录 Unix 权限位；`customize.sh` 只给 `bin/` 设了权限，根目录与 `lib/` 下 28 个 `.sh` 全落成 0644。开机由 Magisk 以 `sh xxx.sh` 调用，所以日常使用完全正常，只有手动执行才暴露。
  - 修法：`customize.sh` 的 `set_permissions` 里按目录派发 `0755`（`*.sh` 与 `lib/*.sh`），新增脚本自动带上，不再依赖打包工具是否保留权限。

- **uid 0 例外每 60 秒删光重插一次**
  - 现象：日志持续刷「规则链序：uid 0 例外被顶到重定向之后，已拉回链首」，单文件累计 324 条，每轮白抢一次 xtables 锁。
  - 根因：`probe.sh` 的 `ipt_uid0_ensure` 用 `$2=="REDIRECT"` 取第一条 REDIRECT 当越位基准，命中的永远是本模块自己的 `--uid-owner 2000 --dport 443 -j REDIRECT --to-ports 1081` 分流条。那条必须占链首，于是 `uid0 所在行 < 分流条行` 恒不成立 → 每轮判越位。uid 0 与 uid 2000 互不匹配，顺序本来无冲突。
  - 修法：判据改为「会拦 uid 0 的重定向」= 不带 `--uid-owner 2000` 的 REDIRECT，并统一到 `-S` 行号口径；`ipt_order_guard` 的 `_first` 同口径修正（否则外部跳转压在本模块规则上时永远报不出来）。实测 70 秒内计数零增长。

- **ghrp-snap.sh 同 argv 双实例**
  - 现象：`verify [5] 单实例` 判 FAIL，两个根进程（pid 5992 / 8117）互不为祖先。
  - 根因：快照重建一轮要跑几分钟，热重启时上一轮没退、`service.sh` 又起一份，两份并发写同一个池。
  - 修法：pid 文件判活互斥。只认「文件里的 pid 还在 `/proc` 里」，pid 已死就接管 —— `kill -9` 不执行任何 trap，靠 trap 清锁必然留下永久死锁。实测：活 pid 被拒（文件不被覆盖）、死 pid 被接管后正常执行并自清。

- **objects / release-assets 整域 502（最长 16 秒）**
  - 现象：`objects.githubusercontent.com` 返回 502/16.02s，ghrp 日志「上游全部候选失败（16 个）」「换边缘重放失败」。
  - 根因两条，都在镜像通道上：
    1. `hint_sysdns` 返回的是「空格分隔的一行」，而 `hint_mirror_fill` 用 `awk 'NF'` 按行处理，整行只有一个 `$1` → 镜像行恒定只写第一个地址。该站当时 4 个边缘全通，池里只有一个，抖掉就整域无路。
    2. `mirrorTransport` 的缓存 key 只有 `mirror|站名`，transport 里捕获的是创建那一刻的 IP 切片 → 池刷新拿到新地址也永远命中旧 transport，继续往旧 IP 上 dial。
  - 修法：① `hint_sysdns` 在结果为空或仅 1 条时再问一次并合并（DNS 缓存空、上游按轮询只回单个 A 是最常见情形，第二次一般就是全集；不内置任何地址、不跨轮累积）；② `hint_mirror_fill` 先 `tr ' ' '\n'` 再取，最多 4 条逗号拼接；③ `mirrorTransport` 的 key 带上本轮 IP 列表，同站换表时关掉并摘除旧条目。
  - 实测：镜像行 4 IP（`104.18.40.152,172.64.154.60,104.18.33.196,104.18.42.163`），objects `405/0.63s–2.81s`（根路径 405 为该域正常语义）、release-assets `404/1.20s`，502 与 12 秒超时均消失。

## 6.0.4（build 371）：开机清场 hint 工作目录，强杀残留不再躺一天

- **现象**：6.0.3 真重启后，`state` 目录里留着 `.hb.1960`（3.4KB，17:12 生成，内含 `cand` / `ipl.api.github.com`），是上一轮热重启打断建池留下的工作目录。
- **根因**：`hint_build` 末尾本来就有 `rm -rf "$_hb_dir"`，但被 kill -9 / 热重启打断时走不到那一行；原实现只剩 `find … -mmin +1440` 等一天再扫，等于让一次强杀在存储里躺满 24 小时。
- **修法**：`service.sh` 拿到单实例锁、清掉残留脚本实例之后，立刻 `rm -rf "$STATE_DIR"/.hb.*`。这一刻服务还没起、没有任何 hint 在跑，删除是确定性的，不存在误删在途工作。`hint_build` 末尾的自删与 mmin 扫描都保留：前者管正常路径，后者管「开机之后又被强杀」的极端情形。
- **实测**：见 v6.0.3 同轮终极检测（重启后 `.hb.*` 计数 0、`page-hb` / `.hmf.*` 计数 0）。

## 6.0.3（build 370）：service.sh 的工作子壳拆成独立脚本，杜绝「孤儿 service.sh 冒充第二实例」

- **现象**：真重启后的终极检测 `[5] 单实例` FAIL——ps 里同时有 4 份 `sh …/service.sh`（pid 11821 / 11869 / 11883 / 11915），四者互不为祖先，被判 4 份独立实例。
- **根因（子壳继承 argv，主进程退出后成孤儿）**：`lib/ghrp.sh` 里「快照后台重建」与「冷启首撞预热」两段写成 `( … ) &` 内联子壳。子壳 fork 自 service.sh 就继承同一个 argv；主进程启动完成即退出，这些还在跑的子壳被 init 收养成 PPID=1 孤儿，在 ps 里与主进程同命令行、又互不为祖先 → 判据（互不为祖先才算独立实例）当场判 4 份。这正是 `lib/warmup.sh` / `lib/fftrust.sh` 注释里记过的老形态，当年只拆了那两处，这两段漏了。
- **修法一（拆文件，不改语义）**：新增 `lib/ghrp-snap.sh`（快照重建）与 `lib/ghrp-warm.sh`（冷启首撞预热），逻辑原样搬出；`lib/ghrp.sh` 只剩 `sh "$MODDIR/lib/ghrp-snap.sh" "$_gp_live" &` 和 `sh "$MODDIR/lib/ghrp-warm.sh" &` 两行。argv 从此是各自脚本名，成孤儿也不冒充服务主进程。
- **修法二（预热内部并发不再同 argv）**：预热每 6 路一批的并发从 `( curl … ) &` 改成 `sh -c '…' _ <模块目录> <域> <失败标记>`——域名进了命令行，每条命令行都不同，兄弟进程不会落进同一分组；argv 里也不含 `service.sh`。
- **判据跟随实现**：`check.local.ps1` 第 32 条的 `$ok32pre` 改为「`ghrp.sh` 或 `ghrp-warm.sh` 任一处必须按逗号切分 `GHRP_DOMAINS`」——预热实现搬家后，原判据只认 `ghrp.sh` 会误报「纳管面缺项」。
- **实测**：清场后 `service.sh --stop` → 重新拉起，`ps | grep service.sh | grep github-sni` 为空（无孤儿）、`ghrp-warm` / `ghrp-snap` 跑完即退（进程数 0）、核心 3 进程在位；`verify.ps1` 9 项 **0 失败 1 提示**，`[5] 单实例` 转 PASS。

## 6.0.2（build 369）：镜像渠道分两档——只有两个下载域走镜像主路，其余 17 域镜像降为并行候选

- **现象**：19 个静态域被镜像**串行替代**（`fa4744e` 把静态族一刀切扩到 20 域），镜像站一死这 19 个域同时归零；用户口径是「只有 objects / release-assets 这两个下载域该走镜像主路，其余域上的镜像应该像多一个 IP 节点那样参与竞速」。
- **根因（配置里有 = 完全替代）**：`hint_skip_mirror` 只认 `RS_MIRROR`，凡在名单里的域一律跳过 IP 探测（`hint_build` 649 / `hint_fast` 1082 / `hint_mirror_direct_patch` 1215）；ghrp 侧 `serveMirror` 又是镜像串行优先、失败才回落。两层叠起来，名单就等于「这条域不走 IP 竞速」。
- **修法一（配置分档）**：`config.conf` 新增 `RS_MIRROR_HARD="objects.githubusercontent.com release-assets.githubusercontent.com"`，`RS_MIRROR` 恢复 19 域名单。硬档理由仍是那两条：Fastly `185.199.x.133` 在本网络不可用、系统 DNS 只给 20.x 共享前置且对对象路径统一 301/400/405，镜像站是唯一可用上游。
- **修法二（脚本侧）**：`hint_skip_mirror` 改为只认 `RS_MIRROR_HARD`；新增 `hint_in_mirror`（认 `RS_MIRROR` 等号左边，硬软都算）供 `hint_mirror_fill` 写镜像行。软镜像域从此既写 IP 候选行、也写镜像行，两者同池同 TTL 下发。
- **修法三（ghrp 侧并行竞速）**：`mirror.go` 把原 `serveMirror` 拆成 `mirrorFetch`（改道 + 同站 3xx 跟随 + ≥400 判定，只抢响应头、不碰 `ResponseWriter`）与 `writeMirrorResp`（独占写回 + 指纹长缓存 + 可缓存对象落盘）。`ServeHTTP` 按域分档：`isAssetHost`（两个下载域）仍走 `serveMirror` 串行主路；其余软镜像域把镜像与直连**同时起跑**，先拿到合格响应头的那条上场，另一条 `drainRace` 关体收尾。镜像 3xx 出站 / 取回失败 / ≥400 只作废自己这一路，直连照常竞速——镜像站寿终不再带走这些域。
- **不做的事**：没有把 19 个域从 `RS_MIRROR` 里删掉（那等于不接受镜像这条渠道），也没有给镜像加「按时间降级/兜底」之类的补丁——分档本身就是结构解。
- **实测（PKR110，USB，6.0.2/369 热切）**：池 55 行、镜像域 **19/19** 在池、软档域同时有 IP 行与 `mirror:` 行；`avatars.githubusercontent.com/u/9919?s=40` 由镜像胜出 **200 / 1005B 真 PNG（40×40）**，`favicons` 镜像回 404 后立刻回落直连（200/4B，GitHub 对该路径本就是空响应）；`verify.ps1` 9 项 **0 失败 1 提示**（提示为 post-fs-data 本次未执行）；五项终极验收第 1、2、3、4 项全过（`-c 72` / `-u 3600` / 双栈 LISTEN 2 / 段规则 166 条 / 六入口 200 / 40 并发 40×200 / fd 30 线程 11 不涨 / 缓存二次命中 3.7ms），第 5 项蜂窝方向按要求跳过（tun 代理在役，测不到纯净蜂窝）。

## 6.0.1（build 368）：面板整条删除改纯函数入口，临时件不再落持久目录，配置收成单一真源

- **现象一（面板与「全自动」冲突）**：模块「操作」按钮会起本机回环 httpd（`page/cgi-bin/run.cgi`），页面关掉后靠心跳断自毁。用户口径：模块是全自动的，装上去就不该再有人去点页面。核对 `run.cgi` 的 5 个 op（`ping` / `state` / `tables` / `probe` / `fb`）后确认没有一个独占能力：`probe` 等价 `verify.sh`、`fb` 等价 `fallback.sh`、其余三个只是拼接状态文件。页面不是功能必需。
- **修法一**：`git rm -r page/`（`index.html` 16,031B + `run.cgi` 6,406B）；`action.sh` 从 215 行重写成 143 行纯函数，删掉 `page_detach()` / `page_open()` 与「点操作开页面」分支，只保留把状态回显到管理器终端；`customize.sh` 去掉 page 权限段；`tools/deploy.ps1` 去掉对 `page/cgi-bin/*.cgi` 的 chmod；`lib/cacert.sh` 注释里的 `run.cgi` 改 `action.sh`。
- **现象二（`.hmf.<pid>` 残留）**：设备上 `state` 目录留着 `.hmf.30236`（312B，12-21 01:27）、`.hmf.4694`（1,295B，12-21 00:46），内容是镜像站探测行 `域 mirror:站@ip`。
- **根因二（不是「没人清」，是落错了地方）**：`hint_mirror_fill` 把并发子进程的结果先追加进 `$STATE_DIR/.hmf.$$`、末尾 `cat` 完再 `rm`。文件本身是纯临时件，生命周期却挂在一个「主进程走到最后一行」上；进程被 SIGKILL（sentinel 超时、`service.sh` 被杀）就接管不到，文件留成永久垃圾。放持久目录，等于让一次强杀在存储里刻一道痕。
- **修法二（删掉这个文件，不是补清理）**：该函数两处调用（`hint_mirror_fill | awk`、`_hg_fill=$(hint_mirror_fill)`）消费的都是 stdout，中间文件多余。改为并发子 shell 直接 `printf` 到函数 stdout，删掉创建、追加、`cat`、`rm` 四处。没有临时件 → 强杀也不可能留渣，结构上不会复发。不做「按时间扫一遍清理」那种兜底。
- **现象三（配置自相矛盾）**：`service.sh` 兜底 `${ST_ARG_AUTO_T:-5}` / `${ST_ARG_AUTO_CACHE:-604800}`，`config.conf` 给的是 `1` / `3600`；注释又写「跨重启保留」，而 `-u` 只管内存 TTL，跨重启靠的是 `-y` 落的 `ciadpi.params`。同一件事两处定义、两种说法。
- **修法三**：`service.sh` 直接引用 `$ST_ARG_AUTO_SPEC/MODE/T/CACHE`，不再各留一份默认值；`config.conf` 写明「`-u` 是内存 TTL、跨重启靠 `-y` 文件，四项为唯一真源」。缺配置时就在拼参数处断掉、ciadpi 起不来、`service.sh` 记 ERROR，不再悄悄切一套残缺参数继续跑。
- **现象四（5 个已无引用的配置项）**：`GHLOG_MAX`、`SVC_BUSY_MAX`、`ST_FB_EVERY`、`DOM_ASSET`、`DOM_STATIC` 全仓无运行期引用。`GHLOG_MAX` 尤其误导——`features.md` 说「`ghrp.log` 8MB（`GHLOG_MAX`）」，实际 `src/ghrp/main.go` 硬编码 `newRotLog(*logFile, 8<<20)`，改这个配置不会影响任何行为。
- **修法四**：`config.conf` 删掉四项（327→313 行），`GHLOG_MAX` 连注释一起删；`DOM_ASSET`/`DOM_STATIC` 的两组说明与值一并删（`config.conf:215` 自己写着「只供面板分组展示与验收区分，不参与路由」，面板删了它们就没有存在理由），分组只留 `DOM_CORE` 控制面 13 域。`features.md:31` 改为「由 ghrp 自身轮转，写死不可配」。
- **判据同步（不回退、不再自判失败）**：`check.local.ps1` 第 7 条从「三组并集 == 受管清单」改为「分组是受管清单的子集」（否则 36 域里 23 个资源域永远报缺漏）；第 32 条的 `$ok32cfg` 去掉 `$n32cfg -eq $gAll.Count`（分组已不是全量域的另一种写法），只守下限 18；`check.ps1` 删掉「`DOM_STATIC` 缺 opengraph」那条（变量已不存在，留着会恒 FAIL）。
- **新增判据 40**：`config.conf` 必须有 `ST_ARG_AUTO_SPEC/MODE/T/CACHE` 且非空，`service.sh` 不许再出现 `${ST_ARG_AUTO_*:-…}` 兜底形态。两处任一违规直接 FAIL，防止「单一真源」被改回去。
- **实测**：`tools/check.ps1 -Root .` → **0 项失败、1 项警告**（警告为既有套件漂移：套件号 44 相同但 `check.ps1` 与骨架内容不同，基线本就如此）。`sh -n` 28 个脚本全过，210 个函数定义零悬空，`shell 方言`扫描无 bashism，面板鉴权判据因无 httpd 自动跳过。
- **影响面**：`action.sh`、`page/`（删）、`customize.sh`、`tools/deploy.ps1`、`lib/hint.sh`、`lib/cacert.sh`、`service.sh`、`config.conf`、`sentinel.sh`（仅注释）、`features.md`、`README.md`、`README.txt`、`tools/check.ps1`、`tools/check.local.ps1`。转发、竞速、证书链、nat 规则、双栈落地一行未改。
## 5 系最终版（build 366）：证书有效期与设备时钟解耦，白屏时间窗消除

- **现象（用户报的就是这一条）**：打开站内搜索页（`github.com/search?q=三国杀&type=repositories`）页面是白的，但内容其实已经加载出来；刷新几次就正常。
- **根因（本机可复验）**：自签 CA 与叶子证书的 `NotBefore` 都写 `time.Now().Add(-time.Hour)`，即「生效时间 = 生成那一刻的设备时间」。开机早期 NTP 未同步，系统时间停在 1971；时钟正常时生成的证书 `NotBefore` 则落在 2026。设备一旦重启、时钟回退，浏览器对叶子做链验证判 `certificate is not yet valid`，TLS 握手失败 —— HTML 到了、CSS/JS 全挂，就是白屏；NTP 把时间拉回来，刷新几次即恢复。
- **实测证据**：本次开机现场生成并装进系统库的 `ca/ca.crt`，`NotBefore = 1971-07-06 03:06:21 UTC`、`NotAfter = 2071-07-06`，与「时钟未同步时生成」完全吻合；同一次开机日志里 `ghrp` 首轮因证书时间校验失败退出（`ERROR ghrp 未监听 443（pid=）`），第二轮时钟回正才起来。
- **修法**：新增 `certEpochBegin = 1970-01-01 UTC`、`certEpochEnd = 2100-01-01 UTC`，CA 与叶子统一用这个固定窗口，不再取 `time.Now()`。自签根只服务本机，不需要「现在才生效」的语义；窗口覆盖任何可能的设备时钟（含未同步的 1971），白屏时间窗被消除。校验逻辑一处未放宽。
- **不动的东西**：已有 `ca/ca.crt` 若已存在则照旧复用（当前这张 1971→2071 本身就覆盖全区间），不强制重签、不动系统信任库，避免证书重装带来的额外风险。


- **现象一（封锁过去后仍白等十分钟）**：2026-12-21 21:46:16–21:48:51 链路对 GitHub 443 集中封锁，16 条候选在 2 分 35 秒内被逐条判死、每条记满 10 分钟（日志 `按域进失败表 10m0s` 连打六条，随后 `上游 github.com 全部候选失败（16 个）`）；封锁第 3 分钟就结束，而判死表还压着全部候选，之后每一枪依旧「全部候选失败」→ 整站 502，直到有从没进过表的 IP 出现。用户侧话术正是「上不了 GitHub，过一阵自己好了」。
- **根因一（判死结论被当成永久结论）**：`raceUpstream` 走到「本域所有候选都试过且全失败」时只做了 `forget(host)`（丢解析缓存）+ `kickScan`，**没有撤判死表**。整域归零这件事本身就说明「单条 IP 此刻不可信」（封锁会把整段同时挂住），继续留着只是自锁。修法：新增 `clearEdgeFailHost`，在此处整片撤掉该域的判死记录并同步重写落盘文件（只保留其它域、已过期条目顺手清掉），日志改为 `撤掉该域 N 条判死记录，下一枪重新试`。单条 IP 的判死判据与时长一分未动，只撤「整域已无路可走」这一种情形。
- **根因二（开机后二十几秒点不开）**：`/data/local/tmp/bootprobe.log` 记的是 `up=3s…up=24s` 全 `000`、`up=25s` 才第一个 200；`ciadpi.params`（`-y` 自动学习表）在启动时被截断为 0 字节，36 个域靠 `lib/warmup.sh` **串行**逐域试参，等待逐份叠加。*补记（build 366 复核）*：优雅 `TERM` 停掉后该文件仍是 0 字节、mtime 不变，说明这份表连正常退出也不回写，`service.sh` 原注释「只在正常退出时写盘」不成立；同时 `bootprobe` 早先的 `000` 有一部分是 root 身份被别家模块 DNAT 链劫走造成的假阴性，已在 build 366 把探针改成 uid 2000 复核。修法：预热改 6 路并发（`ST_WARMUP_PARA`，夹在 1–12），等待从「域数 × 单域耗时」降到「域数 / 路数 × 单域耗时」；并发上限压在 `ST_CIADPI_MAXCONN` 之下，不打满 ciadpi；`sleep 6` 降为 `ST_WARMUP_DELAY`（默认 3s），ghrp 就绪实测 2–3s。
- **边界（不做的事）**：不改 `-A`/`-T`/`-u` 任何自适应参数，不放宽任何探针阈值，不引入兜底与备选路径；`ciadpi.params` 的「启动截断、退出回写」是 ciadpi 自身行为，模块侧不伪造这份表。


- **现象**：五项终极验收里 `gist.githubusercontent.com` 连打 5 枪全 502，日志每枪都是「边缘对…只回空壳 OK，换边缘重放一次」→「换边缘后仍是空壳 OK」。
- **根因一（租约盖住失败表）**：`markEdgeDead` 只写失败表，没撤域级租约；一条已被证死的边缘仍在 `edgeLease` 期内被「租约内直连」继续使用——现场 `52.140.63.241` 被判坏并写进 10 分钟失败表后，紧接着三枪仍打它。修法：`markEdgeDead` 内补 `dropPref(host, ip)`。
- **根因二（快的坏边缘挤掉慢的好边缘）**：`poolFor` 对 Fastly 族是「内置段族起头、hint 后置」，而内置族里大量 Azure 共享前置对资源域回 `200 + 4B "OK"`，握手 200ms 比真边缘快一个量级，竞速必然把首波给它们。修法：Fastly 族有实测池时只返实测池（与归档域同一来源口径；池空时才留内置兜底）。
- **根因三（验收判据自己错了）**：`codeload` 归档路径判据用了「体积 ≥500B」，而 `octocat/Hello-World` 的真 tar.gz 只有 258B、真 gzip 魔数 `1f8b`——把唯一正确路径判成 FAIL。修法：改判「gzip 魔数 + ≥100B」。
- **实测**：`codeload` 200 + 真 gzip；36 域全域连通 OK（退出码 0）；并列 72 枪全 200、ghrp/ciadpi 各 1 进程、RSS 19MB、fd 35/48；`Cache-Control` 原样透传（主页 `max-age=0`、raw `max-age=60`）；WiFi→移动网络→WiFi 双向切换主站 200，`codeload` 200。
- **gist 的客观边界（不留假绿）**：`185.199.108/109/110/111.133` 与 `2606:50c0::154` 系边缘在本地链路上实测 1.1–4.6s、其中两个直接超时（`000`）——这是 Fastly 边缘在国内被丢包，模块侧已做到「只用实测过的真边缘、判坏即撤租约、换手重放」，最终出 301，不再把空壳当内容。
- **用户页面实测**：`github.com/search?q=三国杀&type=repositories` 200 / 218,756B，首枪 1.37s、命中存储后 0.06s；`github.githubassets.com` 与 `avatars.githubusercontent.com` 200，3–5ms。
## 5 系最终预览版（build 363 修订四，版本号不变）：资源字节落存储，opengraph 进清单并按同族候选验活

- **现象一（存储）**：`/data/local/tmp/ghsni/http` 里堆着 JS/CSS/头像；系统一清、重启一过全没，页面该白还是白。用户原话：「为什么是缓存呢？我记得我之前让你弄过一个存储目录」。
- **根因一**：`cache.go` 的 `cacheDir()` 不是独立配置，而是按 `-scanstate` 的父目录推导；而 `scanstate` 在 `/data/local/tmp/ghsni/scan` —— 整层资源被顺带放进了**缓存盘**。
- **根因二（搬进存储时撞到的硬墙）**：`/data/adb` 是 `0700 root`，ghrp 在 `loadCA` 之后 `Setuid 2000`，连 `stat` 都是 EACCES，进程当场 fatal：`资源存储目录不存在…stat /data/adb/github-sni-bypass/http: permission denied`。
- **修法一**：新增 `-cache`（**必填**，缺省即 fatal，不许静默回落 tmp）+ `checkStoreDir()` 开机自证可写；真身落 `/data/adb/github-sni-bypass/http`，另在 `/data/local/ghsni-store` bind 一个入口给降权进程写（字节仍落在 `/data/adb`）；卸载先摘挂再删真身（§32 对称）。
- **实测一**：同一 URL 首请求 `0.316s`（上游），二次命中 `0.003s`（存储），快 100 倍；`2.1M` 资源已在 `/data/adb/github-sni-bypass/http`；旧 tmp 缓存已清。
- **现象二（opengraph）**：`github.com` 每页都请求 `opengraph.githubassets.com`（og:image），该域 502/十几秒。
- **根因三**：该域**不在** `GHRP_DOMAINS`（35 域里 githubassets 只有 `github.githubassets.com` 一条），从未为它解析、扫描过；系统解析在 Android 上又给不出结果。实测它的 DNS 只给 v4 `185.199.10x.154`（8s 超时 / 一条 `ssl=1` 证书失败），而真正能跑通的 `2606:50c0::215` 只存在于兄弟域的实测活位里。
- **修法二（与其他域同一套机制，不单独造车）**：① 把它补进 `GHRP_DOMAINS` 与 `DOM_STATIC`（**现 36 域**，hosts 72 行）；② `isFastlyFamily` 由逐域名点名改为按 `*.githubassets.com` 后缀判族；③ `familyCandidates()` —— 资源族（`*.githubassets.com` / `*.githubusercontent.com`，证书为通配）里兄弟域的实测活位只作**本域待测候选**，必须由扫描线用本域 SNI/证书真握手通过才进可用集；`github.com` 系（单域证书）不在此列（2026-12-21 00:34 已证伪跨 host 借用）。
- **实测二**：扫描表得到 `2606:50c0:8003::215 936ms`、`::8000::215 1283ms`、`::8001::215 1651ms`、`::8002::215 2062ms`；请求三次 `200 / 71128 B`，`0.89s / 0.96s / 1.10s`（改前 12–17s，或直接 502）。日志同时留下判死证据：`判死样例 opengraph.githubassets.com 185.199.110.154: 握手:EOF`。
- **防回退闸**：`check.ps1` 第 33 项（存储口径：`-cache` 必填并指向 `/data/adb`、必须 bind、必须交出属主，任一缺失 FAIL）；第 32 项新增同族候选三条判据（存在、限定通配证书族、只接在 `poolFor` 候选面而不是拨号直连）。三项均已自证：改回 tmp / 删掉 bind / 把同族候选接错位置，都会 FAIL。
- **影响面**：`src/ghrp/{main.go,cache.go,scanner.go}`、`lib/ghrp.sh`、`uninstall.sh`、`config.conf`、`tools/check.ps1`。转发、竞速宽度、令牌闸、证书链、ciadpi 参数、nat 规则一行未改；版本号仍 363。

## 5 系最终预览版（build 363 修订二，版本号不变）：选路改域级租约，搜索页不再白屏

- **现象**：打开 GitHub 站内搜索页（`github.com/search?q=…`）先白屏，刷新几次就正常；页面本身是加载出来的，只是内容区空着。同期日志：`14:34:15` 一秒内 `github.com` 上 **15 条并发请求**全部 502（`url=/search`、`/search/count` ×9、`/notifications/indicator`、`/github-copilot/chat`），`wait` 都在 **3.2s** 左右、`err=context canceled`；`/search/warm_blackbird_caches` 8.6s `context deadline exceeded`。就绪耗时连成 2.6s → 8.6s 的斜坡。
- **根因（按连接重算可用性）**：同一条 IP 相隔两秒，前一条 114ms 建连成功，后一条被判死——
  `14:34:10 已知好 IP 20.27.177.113 在 github.com 上 801ms 未建好：context deadline exceeded`
  `14:34:11 上游 20.27.177.113:443 建连（github.com，竞速 4 条取最快 114ms）`
  `14:34:12 已知好 IP 20.27.177.113 在 github.com 上 800ms 未建好：context deadline exceeded`
  说明「这条边缘此刻能不能用」被按**每条新连接**重算：浏览器一页十几条连接就是十几次握手，全挤在 `dialMax=12` 的令牌闸排队；排过 `fastProbeMs` 就判「未建好」，接着 `dropPref + kickScan`，下一条连接又从零探一遍。判死的不是网络，是这套口径。
- **第二推手（超时被当成故障）**：预试超预算只是「这次没赶上」，旧实现却当成「边缘坏了」，撤偏好 + 拉起重扫；并发高峰里每条连接触发一次，自己把自己打成雪崩。
- **第三处（清单外域直接 502）**：`opengraph.githubassets.com` 这类资源子域不在 `-domains`，扫描永远不会给边缘，于是每次请求先空等冷启动 10s、再连同重试一共 24–33s 才 502，白占连接与拨号令牌。
- **修法（一处口径，三面同时收敛）**：
  1. **域级租约** `edgeLease = 15s`：`(域,IP)` 握手成功即记租约，租约期内该域所有新连接**直接拨、不预试**。一次成功供整页并发共用，令牌闸不再被 N 倍握手塞满。
  2. **预试只在租约过期后的第一次做**，且超预算不再判死、不撤偏好、不触发重扫（真失败照旧 `markEdgeDead` + 撤偏好 + 重扫）；租约内拨不通才算硬失败。
  3. **清单外域走系统解析**：`dnsEdges()` 用 `net.DefaultResolver` 取真实地址（过滤回环/未指定），照常经真实拨号验证，不再直接 502。
- **防回退闸**：`tools/check.ps1` 第 32 项——缺 `edgeLease`/`leaseFresh`/`dnsEdges`、快速通道没先查租约、预试超时没有「不判死」分支、清单外域仍报无边缘，任一命中即 FAIL。自证已做：删掉「不判死」分支 → `FAIL 选路口径回退了：预试超时没有「不判死、保留偏好」的分支`；还原 → OK。
- **影响面**：只动选路的「判活口径」与清单外域解析；转发、竞速宽度、排序（`rankEdges`）、令牌闸容量、证书、并发池 72、nat 规则一行未改。

## 5 系最终预览版（build 363 修订，版本号不变）：缓存复用恢复，5 分钟一条边缘

- **现象**：每次上 GitHub 都要重新竞速。设备日志统计：`已知好 IP … 直取成功` **0 条**、`偏慢` **0 条**、`未建好` **1319 条**，其中 **1318 条耗时 0ms**；同一时段竞速 **4298 次**。缓存里刚验过的 IP 一次都没被复用。
- **根因**：`src/ghrp/main.go` 的 `fastProbeMs = 800` 写在 `const` 块里是**无类型整数**，传给 `context.WithTimeout` 时被隐式转成 `time.Duration(800)` —— 也就是 **800 纳秒**。于是「已知好 IP 直取」的预试一进去就已过期，`DialContext` 立刻返回 `dial tcp …: i/o timeout` 且耗时 0ms，判死、丢偏好、重新竞速，每条新连接都走这一遍。竞速用的是另一套 ctx，所以竞速能成功，把缺陷掩盖成了「网络慢」。
- **修法**：`fastProbeMs = 800 * time.Millisecond`。一行，纯粹的单位修正，不动任何判断逻辑。
- **同批清理**：`latSlowMs = 1000` 全包零引用（§12），删除；它原本想表达的「握手超过 1s 降一档」已由 `bpsFastEnough` 与实测 `ms` 排序承担。
- **缓存周期 2 分钟 → 5 分钟**：`HINT_CACHE_TTL` 120→300、`TTL_MIN` 120→300（`config.conf` 与 `lib/hint.sh` 三处默认值同步，`lib/ghrp.sh` 注释同步）。口径：验一次用 5 分钟，5 分钟内不再重测；**IP 真死由判死表即时处理，不等缓存过期**。
- **动态失效（保留且已生效）**：预试失败 → `markEdgeDead`（硬失败记 10 分钟、软失败 60 秒）→ 撤偏好 → `kickScan` → 本轮立刻竞速换边；整域候选全灭走冷启动等待 + 补扫。所以「其中一条死了」不会等 5 分钟，「全体死了」当场重测。
- **防回退闸**：`tools/check.ps1` 新增第 31 项——扫描 `src\ghrp\*.go` 里所有「裸数字常量」，只要其中一个被喂给 `context.WithTimeout/WithDeadline/time.Sleep/time.After/NewTicker/NewTimer` 即 FAIL。自证已做：把 `fastProbeMs` 改回 `800` → `FAIL main.go:1721 fastProbeMs`；改回带单位 → OK。
- **影响面**：只动预试预算的单位、一个死常量、缓存周期与判据；转发、选路排序、竞速宽度、令牌闸、证书、并发池 72 一行未改。

## 5 系最终预览版（build 363）：动态规则回收真正生效，ciadpi 参数表不再归零

- **现象一（nat 表膨胀）**：`iptables -t nat -S OUTPUT | grep -- '--comment ghsni-dyn'` = **1874 行**，`sort -u` 后只剩 **174** 条；单条 `-d 20.85.130.105/32 …` 重复 **459 份**、`20.27.177.121` 459 份、`20.99.227.183` 287 份。每 60 秒涨一层，越跑越卡。
- **证据一**：看进程栈时发现 nat 表被挂住的调用占着 xtables 锁——`iptables -t nat -N AE_OUT` 这类调用有 20 多个挂在父进程已退成 1 的孤儿态、最久 26 分钟，`iptables -S` 读一次几十秒，`iptables-restore` 排队 2 分 39 秒拿不到锁。表本身接近 2200 行时，每次写入都要重写整表。
- **根因一**：`hosts-conf.sh` 的 `dyn_flush()` 先 `IFS='<换行>'` 再 `for _r in $_rules; do iptables -t nat $_r`——同一份 IFS 让整行规格**不再按空格分词**，iptables 收到的是一个首尾连在一起的巨型单参数，每条 `-D` 都失败、又被 `2>/dev/null` 吞掉，回收恒报 0 条。于是每轮 tick「删 0 条、再插 174 条」，重复一层层堆。最小复现：3 行变量循环删除 0/3 成功；默认 IFS 下手工单条 `-D` rc=0；`while read -r spec` 管道形态可行。
- **修法一**：`dyn_flush()` 改 `while read -r _r` 读行 → `set -- $_r` 按空格拆参数 → `iptables -w 5 -t nat "$@"`，规格清单落 `$GHSD/.dyn_flush.$$` 临时文件；`dyn_apply` 里原来 `dyn_flush >/dev/null` 把「一条也没删掉」一起吞了，改为**取返回值 + 复核剩余数**，`_fleft > 0` 时写 `log_h` 告警并放弃本轮重建（宁可不加，也不再叠一层）。
- **现象二（参数表归零）**：`/data/adb/github-sni-bypass/ciadpi.params` 变 0 字节（mtime 04:03），旁边 1871 字节的 `.bak` 也没了；表现是每个站第一次访问又要转半天。
- **根因二**：ciadpi 的 `-y` 参数表**只在正常退出时写盘**。`service.sh --stop` 与重启段早就是 TERM + 等待，但 `fallback.sh:88`、`uninstall.sh:23/26` 仍是 `kill -9`，一旦走到这两条路径，一个字节都不落盘。
- **修法二**：`lib/proc.sh` 新增唯一实现 `ciadpi_stop()`（TERM → 15×0.2s → 仍活才 KILL）；`service.sh` 两处、`fallback.sh` 的 `fb_stop_all`、`uninstall.sh` 全部改调它，`fallback.sh` / `uninstall.sh` 各补 `. lib/proc.sh`。**停 ciadpi 只许有一个实现。**
- **现场验证（改后实测，不是推断）**：
  - `dyn_flush` 手动自证：改前回显恒 `0`，改后回显 `6`（真删掉了 6 条）。
  - 清表：`iptables-save` → 过滤 `--comment ghsni-dyn` → `iptables-restore`，nat 表从 2224 行回到 **193 条**、动态规则 **0** 条。注意整表恢复会因别的模块 `-A bw_costly_rmnet_data2 -m quota2 ! --name …`（`! --name` 反转写法）在 `*filter` 段第 501 行报 `quota2: option "--name" cannot be inverted`，必须只取 `*nat` 段恢复。
  - 重启后连测两轮哨兵：动态规则 **总数 6 / 唯一 6**，不再增长。
  - 停止路径：`sh service.sh --stop` 后 `ciadpi.params` 立刻回到 **1965 字节 / 38 行**，首行样例 `4.225.11.199 443 0 1797822766 uploads.github.com`。
  - 连通性：`api.github.com` 200 / 0.22s，`raw.githubusercontent.com` 200 / 0.22s，443 监听 v4=1 / v6=1。
- **影响面**：只动动态规则回收、动态规则重建的失败保护、以及 ciadpi 的停止方式；转发、选路、竞速、令牌闸、证书、并发池 72 一行未改。

## 5 系最终预览版（build 362）：502 有据可查，日志换代不再抹证据

- **现象**：模块日志 `/data/adb/github-sni-bypass/log` 里含 `502` **0 行**、含 `code=` **0 行**、含 `上游失败` **0 行**；`ghrp.log` 18213 行里 `code=` 1114 行全部来自慢请求记录，`ip=` **0 行**。也就是说：用户看到坏页面（502）时，日志里没有任何一行能说出「哪个域、哪一步、等了多久、什么错」。
- **证据**：`src/ghrp/main.go` 的四处 `StatusBadGateway`（首块空、上游失败、400 错误页重放失败、Fastly 坏边缘重放失败）前后没有一行 `log.Printf`；`rotLog.rotateLocked()` 是 `f.Truncate(0)`，`hosts-conf.sh` 的 `pb_log_cap_open` 又是对同一个文件 `: >`——两处都在原地清零，界线无标记。
- **根因**：记录层只写了「慢请求」一条路径，失败分支全部静默返回；轮转用原地截断，只保住可写 fd、丢掉了全部历史，换代的时刻对外不可见（外部增量读数跨这一下必然跳变，或拿总量冒充增量）。
- **修法**：
  - 四处 502 各加一行结构化记录：`[req] 502 host=… stage=firstbody|upstream|replay400|replayfastly wait=…ms url=… err=…`。只在失败分支多一次 write，任何判断、阈值、返回值不变。
  - `rotLog.rotateLocked()` 改为**改名轮转**：关闭当前 fd → `rename(ghrp.log → ghrp.log.1)` → 重开新文件；换代界线就是新文件第一行，旧内容留在 `.1`（最多两份，上限 8MB 时最坏 16MB）。
  - 删掉 `hosts-conf.sh` 的 `pb_log_cap_open`（含 `GHLOG_MAX`），`log_rotate` 只再管模块自己的 `log`：**一个文件只许一个轮转者**，避免两处抢同一个文件。`Write()` 补 `r.f` 空值重开，改名失败写 stderr 后继续追加，不许静默停写。
- **权限前提（实测，不是推断）**：日志在 `/data/local/tmp`（`drwxrwx--x shell shell`，shell 即 uid 2000），ghrp 以 `-uid 2000` 运行、就是目录属主；`su 2000 -c "touch … && mv …"` 实测 `rename-ok`，`ghsni/` 下建文件 `write-ok`。历史上「改名必然失败」是因为当年日志落在 `/data/adb`（0700 root），已随落点迁移失效。
- **影响面**：只动记录层与轮转策略；转发、选路、竞速、令牌闸、iptables、证书、并发池 72 一行未改。`go vet` 通过，`bin/ghrp` 重编为 7405728 字节（sha256 `bd5b5145…`）。

## 5 系最终预览版（build 361）：缓存与存储物理分层，存储写入改原子替换

- **定性**：模块里此前被叫「缓存」的东西分两类，物理上不该混。存储 = `/data/adb/github-sni-bypass/`，root 独占、重启不丢、重装模块不丢、丢了就是真丢；缓存 = `/data/local/tmp/ghsni/`，派生可重建，被系统清掉或重测几分钟就能长回来。
- **存储侧**（唯一真源）：`meta.cidrs`、`meta.raw.json`、`meta.src`、`meta.stamp`、`hint-all`、`dyn`、`meta.tab`、`hint.ttl`、`hint.carry`、`hint.borrow`、**新增 `ciadpi.params`**。
- **缓存侧**（派生）：`hint`（`hint-all` 的热副本，降权 ghrp 只能读这个）、`meta.json`、`edgefail`、`scan`、`http`、`hook`。
- **新增 `store_put`（`lib/state.sh`）**：写临时文件 → 确认含实字符 → `mv -f` 原子替换。以前 6 处直接 `> 目标`，会先把真源截成 0 字节再写，中间任何读取都拿到空内容（正是"名单空掉"的形态）。顺序统一为**新的先到位，旧的才让位**。
- **只判非空不够**：空串会写进一个换行，1 字节同样 `-s` 为真，仍会把原文件清成空行——实测踩到，改为 `grep -q '[^[:space:]]'` 判实字符。传空 / 纯空白 / stdin 空一律 `return 1`，原文件一字不动。
- **接入点**：`lib/ghrp.sh` 2 处（`hint-all`）、`lib/hint.sh` 3 处（`hint.ttl` / `hint.carry` / `hint.borrow`）、`lib/meta.sh` 4 处（`META_STAMP` / `META_SRC_FILE` / `META_FAIL`）、`service.sh` 的 `ciadpi -y` 落点。
- **`ciadpi.params` 从 tmp 迁进存储**：ciadpi 以 root 起，写得进 `/data/adb`；这份是每条 IP 实测出来的分片参数，重建要逐 IP 重试，用户侧就是"每个站第一次又转半天"。设备实测现场是 **0 字节 + 旁边一个 1871 字节的 `.bak`**：上一轮以 `kill -9` 收场，`-y` 没落盘，缓存归零。
- **防回退闸**：`tools/check.ps1` 新增第 30 项——`lib/state.sh` 必须提供 `store_put`；任何脚本出现 `> "$STATE_DIR…"` / `> "$META_…"` 截断写即 FAIL；`ciadpi -y` 必须指向 `STATE_DIR`。
- **设备实测**：`store_put` 写新 → `rc=0` 内容替换；传空串 / stdin 空 / 纯空白 → `rc=1` 且原文件不变；无临时文件残留；四个改动脚本 `sh -n` 全过。

## 5 系最终版（build 360）：把五项验收固化为唯一判据，写进介绍与源码

- **动机**：五项（规则就位 / 多域连通 / 并发泄漏 / 缓存时效 / 双向切换）覆盖了这个模块的全部核心点，是真正的交付标准。此前只活在对话里，出包时不跑、不同步就会漂。
- **源码侧**：新增根目录 `验收.md`，五项逐条写清命令、读数与判据，并附 build 359 实测基线；`verify.sh` 头部加五项清单注释，标明该脚本是 `验收.md` 的可执行部分。
- **介绍侧**：`README.txt`（模块平台介绍）与 `README.md` 均新增「五项终极验收（唯一判据）」章节，一眼能看到这五条；`module.prop` 的 description 指向 `验收.md`。
- **防丢闸**：`tools/check.ps1` 新增第 29 项——`验收.md` 必须存在且五项锚点齐全，`README.txt` / `README.md` 必须含「五项终极验收」章节，任一缺失直接 FAIL，出包中断。
- **不改行为**：本轮只加判据与文档，不动任何运行逻辑；规则、选路、缓存、证书一行未改。

## 5 系最终版（build 359）：修复启动瞬间 163 条段规则被当成旧分流条删光

- **现象**：热重启后日志记 `iptables: 网段=163 nat443=1 quic=163 mss=164`，443 静态覆盖瞬间清零；每 2 秒采样曲线 `164→133→28→6→90→169`，先删光再靠 dns 钩子慢慢补回，空窗期 8 秒左右。
- **真根因**：`lib/cover.sh` 的 `ghrp_out_sync` / `ghrp_out_purge` 回收旧分流条用 `grep -- "--uid-owner 2000 "`，而 build 358 把静态规则改成双排除 `-m owner ! --uid-owner 2000`——`! --uid-owner 2000` 里**含** `--uid-owner 2000` 这串，于是 163 条段规则被逐条当成旧分流条删除。旧规格（仅 `! --uid-owner 0`）不含该串，所以 358 之前不会触发。**这是 358 双排除改造引入的回归。**
- **修法**：两处判据加 `-m owner` 前缀（`-m owner --uid-owner 2000`），只命中真正的分流条，不会命中 `-m owner ! --uid-owner 2000`。
- **同批修的三个隐患**：
  - `cover_rules_sync` / `cover_rule_purge` 内所有裸 `iptables` 换为 `_ipt() { iptables -w 5 "$@"; }`。启动时 service / sentinel / dns 钩子 / resolve 并发改 nat 表，不带 `-w` 撞 xtables 锁即失败，错误被 `2>/dev/null` 吞掉。`probe.sh` 的 `ipt_uid0_sync` 早已全部带 `-w 2`，唯独这里漏了。
  - `cover_within` 支持调用方预置段集 `_CW_LIST`，`cover_rules_sync` 在算完 `_crs_exp` 后 export 它；`lib/env.sh` 补 `export GH_COVER GH_V6_COVER`。原实现在 `iptables -S | while read` 子 shell 里调 `$(cover_expected)`，未 export 时读到空集，判据恒假，实测把 169 条判成「不在覆盖内」删到 36 条。
  - 插入后加硬闸：新规格条数 `< want` 则 `return 1`，**一条都不清理**；清理后再复核 `< want` 则 `return 2`。`want=0`（段集为空）也直接 `return 1`。`service.sh` 两处调用检查 rc 并写 WARN 日志，不再静默。
- **验收**：热重启采样 `164→164→164→169`，全程无下跌；新规格 168 / 总 169 / 分流条 1；github 200/0.08s、api 200/0.08s、codeload 301/0.25s、raw 200/0.82s；WARN 计数 0。

## 5 系最终版（build 358）：修复 ghrp 出站被自身 443 规则改写形成自环导致的整站 502

- **现象**：`github.com` 主页 / 仓库页 / 子页间歇 502，浏览器显示 "Something went wrong. Try refreshing the page."，几十秒后自愈，反复出现。
- **真根因**：dyn 与静态覆盖的 443 REDIRECT 规则只排除 root（`! --uid-owner 0`），而 `ghrp` 自 **v4.3.4** 起以 `su 2000` 运行（`service.sh:50` 有明写），出站不被排除。**v5.7.1** ghrp 接管本机 443（回环反代）后，它的上游包被自己的规则改写成「拨 127.0.0.1:443」，形成自环：连接槽被自己占满，上游全部候选失败。
- **推翻 build 357 的结论**：357 判定「开机预热冲满 512 连接上限」并扩到 4096 —— 判断错误。那个 512 是受控压测（`su 2000` 起 520 条 `nc`）压出来的，不是线上现场；实测正常峰值 24 条，收尾回 8 条，静置不涨不落，无泄漏。
- **铁证**：`ss -tn` 显示同一本地端口同时挂着 `127.0.0.1:443` 与 `140.82.113.26:443`；`iptables -t nat -L OUTPUT -n -v` 显示 `uid 2000 → 1081` 那条 `pkts=0`，而 `ghsni-dyn` 规则有 12/13/27 的包计数；临时清空全部 `ghsni-dyn` 后同一发包 `pkts` 从 0 变 1，GitHub 立即恢复 200。
- **修法**：
  - `hosts-conf.sh` / `sentinel.sh` / `lib/cover.sh` 的 443 规则统一改为双 `-m owner` 排除：`-m owner ! --uid-owner 0 -m owner ! --uid-owner "${GHRP_UID:-2000}"`。iptables 不允许一条规则写两个 `--uid-owner`（实测报 `option "--uid-owner" can only be used once`），必须两个 `-m owner` 实例。
  - `hosts-conf.sh` 删除侧补一条旧格式（仅 `! --uid-owner 0`）回收循环，清掉 v5.7.1 之前插入的历史残留，否则旧规则会继续自环。
  - `lib/cover.sh` 清理判据由 `--uid-owner 2000` 改为 `-m owner --uid-owner 2000`：新规则含 `! --uid-owner 2000`，旧判据会把它们误认成 ghrp 出站规则而跳过回收。
  - `service.sh:314` 的错误注释「ghrp 出站是 uid0」更正为 uid 2000 及其两条出网路径（第二条 `! -d 127.0.0.0/8 + uid 2000 + 443 → 1081` 交给 ciadpi 分片）。这条错注释是本轮前三次误判的直接来源。
  - `-c` 回退：`ST_CIADPI_MAXCONN` 4096 → **72**。实测峰值 24，72 约为 1.5 倍余量，覆盖 3–4 标签 + 后台同步；池子过大的真正害处不是占 fd，而是规则漏改时静默堆积成白屏而非几秒失败。
  - `tools/check-all.ps1` 连接上限判据：36–144 判 OK，>144 判「池子过大」，<36 判「多标签会排队」。
- **实测（一加 PKR110，热重启）**：`-c 72` 生效（pid 7872）；主页 200/0.44s、仓库页 200/0.50s、子页 200/0.51s；`127.0.0.1:443` 自环连接 0；1081 上 18 条连接；20 并发 40 请求全 200。

## 5 系最终版（build 357）：修开机预热冲满 ciadpi 连接上限导致整站 502

- **现象**：手机上 `github.com` 502 / 7.63s；日志 `上游 github.com 全部候选失败（16 个）`；`ghrp`、`ciadpi` 进程都在，443 监听也在。
- **证据**：root 直连 `20.27.177.113` → 200/0.43s；uid 2000 直连同一 IP → 200/0.40s；经透明链路 → 200/0.40s（IP、身份、分片全部排除）。受控建 520 条连接，到 1081 的连接数**硬顶 512**（`fd=1030=512×2` 不再增长）。日志 02:22 每分钟 82 条建连（每条 4 路竞速），02:25 建连归零；重启 `ciadpi` 后立刻 200/0.11s。上游 ByeDPI README：`-c/--max-conn` 默认 512。
- **根因**：`service.sh` 组装 `ARGS` 时没给 `-c`，走了上游默认 512。开机预热「每域 4 路竞速 + 全站镜像代取」在 2-3 分钟内把 512 个连接槽冲满，满了以后 `ciadpi` 对每个新连接 accept 即关（实测 0.4ms），`ghrp` 每次上游 dial 都拿到断连，整站 502。
- **修法**：`config.conf` 新增 `ST_CIADPI_MAXCONN=4096`（唯一真源）；`service.sh` 的 `ARGS` 引用该值；`tools/check-all.ps1` 新增运行时判据——命令行缺 `-c` 或小于 2048 直接 FAIL。
- **骨架同步**：`模块基线/tools/check.ps1` 的 dist 命名判据放行「主 系最终版.zip」，与 version 封版名规则对齐（原先两条规则自相矛盾，封版包一出就 FAIL）。

## 5 系最终版（build 356）：封版归档，后续从 6.0.0 起步

- **版本命名**：不再用 `5.9.x` 递增号。`module.prop` 的 version 直接写作「5 系最终版」，versionCode 仍 356，二进制与 5.9.5 同源。
- **本版唯一改动（相对 5.9.5）：切网等待口径重做**
  - `netWaitStep` 500ms → **200ms**：网络恢复后不再白等半轮轮询。
  - 运行中切网最长等待 25s → **8s**：宁可早失败让浏览器重试，也不白屏半分钟。
  - 开机窗口（进程启动 150s 内）仍保留 **25s**：实测开机首枪要等到第 11s，8s 窗口会把 502 甩给用户开机第一眼。
- **实测（一加 PKR110，5G + WiFi）**：WiFi 稳态 6 页 200（0.098–0.106s）；纯流量 6 页 200（0.126–0.145s，277,999 字节完整）；WiFi→蜂窝首屏 0.81s；蜂窝→WiFi 关联 1s + 首屏 1.14s，共 3s；开机零 502、挂载 11s 就位。
- **封版说明**：5 系不再合入功能变更；6.0.0 起按新基线重做。
## v5.9.5 (356)：参数分档改由实测速率决定，删除「按出口类型（rmnet）分档」

- **追加修复（同一版本内，2026-12-21 凌晨二）：上游证书根池剔除模块自签 CA（纯净 IP 筛选）**
  - **现象**：用户「页面出现 OK 啊、崩溃这种都属于」——页面显示 "OK" 空白、或整页崩掉。
  - **证据**：`/data/adb/github-sni-bypass/ca/ca.crt` 与 `ca/store/1d4dddea.0` 的 sha256 **完全相同**（`5b3074f2b55e16d08cc78fef26ab2b5e90c0899d3d0816981229e6fa277c180f`），583 字节、日期同为 `1971-07-06 12:06`；store 共 146 张证书，其中这 1 张是模块自己的。
  - **根因**：`ca/store` 一个目录背了两个相反角色——① 被 bind 挂到系统证书库，让「浏览器 → 本模块」信任模块 CA（`lib/cacert.sh:91` 的 `cp -f "$CA_PEM" "$STORE_NEW/$HASH"`）；② 被 `loadRoots` 读成「本模块 → GitHub 上游」的信任根。模块 CA 私钥就在本机 `ca.key`，任何持有它的人都能签出「看起来是 GitHub」的证书，上游校验因此对伪造证书敞开——这就是 "OK" 页与崩溃的机制级来源。
  - **修法**：`loadRoots` 改为逐块解析 PEM/DER，用 **DER 字节比对**跳过与 `ca.crt` 相同的证书（不靠文件名，`subject_hash_old` 随系统变）；新增 `readSelfCA` / `appendRootPool`。系统根证书全部保留，GitHub 真边缘（DigiCert）不受影响；`-ffront` 未启用，SNI 即真实域名，`tls.Config` 的默认链校验 + 主机名校验因此覆盖到真实域名。
  - **影响面**：持有模块 CA 的中间设备/劫持节点在建连阶段即被拒，无法再进入候选池；第四类问题（"OK" 页、崩溃）从机制上关闭，而非靠内容判断去猜。


- **追加修复（同一版本内，2026-12-21 凌晨）：模块自建静态资源缓存，不再看浏览器缓存脸色**
  - **现象**：用户"这个浏览器的缓存我们能不能不用管它了呢？就是我们在我们的模块里面直接自己设置一个缓存不就行了吗？"——同一资源在页面周期内被完整拉 15 次、字节数忽大忽小（424KB 压缩态 / 1.5MB 未压缩态），浏览器缓存按编码分裂、编码一变即击穿，子页就转圈。
  - **根因**：缓存层放在浏览器侧，编码（`Vary: Accept-Encoding`）与清缓存/切链路都会让同一份字节重下一遍；模块每层都在替浏览器重取，自己却没有一份可以复用的字节。
  - **修法**（新增 `src/ghrp/cache.go`，接入三处出口）：
    - `ServeHTTP` 入口先查本地缓存，命中直接回文件（`serveCached`），不经镜像、不占上游。
    - 三个回吐出口全部落盘：快链路 `forwardResponse`、慢链路 `forwardResponseMobile`、镜像代取 `serveMirror`。
    - **按域放开**：GitHub 家族域（`.github.com` / `.githubusercontent.com` / `.githubassets.com`）都进候选，`api / collector / uploads / alive` 与会话页排除；`github.com` 本体只认 `/assets/` 与指纹路径。这样 Firefox、Chrome、GitHub Desktop、IDE 插件命中的是同一份字节，换客户端不必重下。
    - **按上游声明裁决**：`no-store / no-cache / private` 一律不存；`immutable` 或 `max-age` 按其 TTL（上限一年）；只有 `ETag/Last-Modified` 的给 24 小时保守值。过期即删。
    - **编码只升不降**：`encRank` 保证 br/zstd > gzip > identity，未压缩版不会覆盖压缩版（否则命中反而多传三倍字节）。
    - **三重上限**：总量 128MB（超了按 mtime 淘汰）、单对象 8MB、只收 200 且无 `Range`/`Cookie`/`Authorization` 的 GET。
  - **验证**（PKR110，副实例 127.0.0.1:18443）：`index-plbD5oZY.js` 首次 18.03s → 第二次 **4.3ms**；再发 identity 请求 33.6s，落盘对象仍是 368291 字节 br 版（编码保护生效）；`github.com` 的 HTML 返回 301 未进缓存；缓存对象总数 1，未污染。
  - **影响面**：子页二次打开从秒级降到毫秒级；首次进新页面仍要下载（链路带宽决定），属不可避免的冷启动。


- **追加修复（同一版本内，2026-12-20 深夜三）：周期探测改为 1 小时轻体检**
  - **现象**：用户"我们还是要定时进行一个测试，只不过这个定时的时间稍微长一点，大概半个小时到一个小时就行了"；此前则明确"不要加兜底啊？"。
  - **结论**：不加高频定时，但仍需一条低频线兜住「某域长期没人访问、名单悄悄全坏、第一次打开先撞一次超时」这个空窗。
  - **修法**：
    - 新增 `scanProbeEvery = 1 * time.Hour`、`scanResultLoop`、`scanResults`、`topPerDomain`。
    - 体检**只测每域实测最快的那一组**（`scanGroupSize = 4` 条），不碰备份组：14 域 × 4 条 × 约 6KB ≈ **336KB/小时 ≈ 8MB/天**，比原「每分钟一组」的 50MB/小时低 150 倍，也远低于「全量 16 条」的单次 0.84MB。
    - 任一条测死（端口不通或 TLS/首响应不合格）即 `kickScan` 该域整域候选面重扫——备份组没有体检，它们的新鲜度由这条路补。
    - 体检成功即 `markDone`，否则 `scanStateTTL(24h)` 到期会把整域再全扫一遍。
    - 定期探测**没有恢复**：`scanAllLoop`（2h 全量）仍已删除，全量扫描唯一入口是「盘上没有名单」。
  - **验证**（PKR110，副实例 127.0.0.1:18443，独立 scanstate）：`载入上一轮扫描结果 52 条 / 15 域` + `全量扫描完成：0 域（另有 2 域沿用上一轮结果，未重扫）`，同一秒完成；首次请求 `code=200 t=0.877270s`；空转 20 秒零探测日志（1 小时周期未到）、CPU `00:00:00`。
  - **影响面**：后台流量 50MB/小时 → 8MB/天；代价是「长期不访问的域」最坏会有约 1 小时的陈旧窗口，第一次打开若撞上正好劣化，最多慢一次（竞速吸收）后即被 `kickScan` 纠正。


- **追加修复（同一版本内，2026-12-20 深夜二）：周期探测归零，改成「操作时才探测」**
  - **现象**：用户"每分钟测一组实在太短了吧……我们不能每分钟测，那一直测又耗电又耗流量"；随后给出方向"能不能完全不设这个机制……或者十几分钟、半个小时、一个小时才自动探一次，但是我们有一个机制——我们在实时操作 GitHub 的时候就瞬时探测"。
  - **证据**：`scanOne` 每条探测走 ① 443 端口连通 ② TLS 握手 + 首响应两段，TLS 证书链 4–6KB，单条实测约 6KB。`scanResultEvery = 1min`、每域 `scanGroupSize = 4`、`scanDoms` 14 域 → 每组 **140 条 ≈ 0.84MB/分钟 ≈ 50MB/小时**，纯后台。这也是"流量下打开仓库主页也变慢"的一部分：后台复扫与前台首屏抢同一条上行。
  - **根因**：把 FastGithub 的 `GithubResultScanHostedService`（1min）与 `GithubFullScanHostedService`（2h）两条常驻循环原样搬了过来。它是一个常驻服务的设计前提——机器一直在跑、流量不是成本；落到手机上是后台定时握手，用户不打开 GitHub 时也在烧流量和电量。而"名单是否还准"其实只在**真要访问那一刻**才有意义。
  - **修法**（四处闭环，净删代码）：
    - 删 `scanResultLoop`、`scanAllLoop`、`scanResults`、`scanResultEvery`、`scanAllEvery`、`probeAt`/`nextProbeGroup`/`groupPerDomain`、`availCount`，周期探测彻底归零。
    - 启动只跑一次 `scanAll`；`scanFresh` 命中即整域跳过 → 等价于**只有第一次装模块才全量扫**。
    - 换链路（`resetLinkState`）不再批量复测，只清"域 → 上次选中 IP"缓存；首个请求必走竞速、由 `noteEdgeOK` 实测当前链路耗时并纠正 `fastList` 排序。
    - `dialUpstreamRace` 里"已知好 IP 偏慢（> `fastMaxMs`）"与"超时未建好"两处新增 `kickScan(host)` —— 这就是「操作 GitHub 时才瞬时探测」的落点，不访问不测。
    - `kickScan` 防抖 30s → 10min（一次补扫约 16 条 ≈ 100KB，10 分钟一档每域最多 600KB/小时）。
    - `scanAll` 抽出 `scanHost`，**前 2 域（主站 `github.com` + `api.github.com`）先独占那 16 个探测位扫完**，其余域照常并发——首次装模块时不再让主站和十几个后台域抢并发额度。域内仍逐条流式写入（`scanOne` 一返回就 `addOrUpdate`），第一条可用边缘一验出，`fastList`/竞速立刻能用。
  - **验证**（PKR110，副实例 127.0.0.1:18443，`-mirror ""`、独立 `-scanstate`，不碰现役）：
    - 有上一轮名单：`载入上一轮扫描结果 49 条 / 14 域` + `全量扫描完成：0 域（另有 2 域沿用上一轮结果，未重扫）`，两者**同一秒**完成。
    - 首次请求 `https://github.com/dioedh/github-sni-bypass` → `code=200 t=0.951308s`。
    - 空转 45 秒：日志零新增扫描行、零"复测第 N 组"，`ps` 显示 CPU 时间 `00:00:00`（45 秒内累计不足 1 秒）。
    - 静态检查三遍：`0 项失败, 0 项警告`。
  - **影响面**：后台不再有任何定时 TLS 握手，后台流量从约 50MB/小时降到 0；代价是"名单耗时"只在使用时才刷新——若某域长期不访问、期间边缘劣化，第一次访问会先慢一次（由竞速吸收，最快那条仍会在 `fastMaxMs` 内返回），随后 `kickScan` 把它测准。


- **追加修复（同一版本内，2026-12-20 深夜）：重启不该重扫——扫描结果落盘复用**
  - **现象**：用户"不是总怎么总是有开机后有几十秒的扫描呢？我早就跟你说过了，你直接保留开机前的数据不就行了吗？我说到底我只是进行了一个重启的一个操作而已，你的名单就不应该删除啊，最多也就是第一次装模块的时候会进行一个全量扫描"。
  - **证据**：`scanner.go` 的 `newScanIndex()` 把 `set`/`cache`/`done`/`last` 四个 map 全建成空表，`scanAllLoop` 每次进程启动都 `ensureMeta` 再 `scanAll` 全量扫；扫描结果**只存在于内存**，没有任何落盘。设备日志 `23:12:21` 起算到 `23:13:43 预热完成` 共 82 秒，全部耗在这一轮冷启全量扫描上。
  - **根因**：扫描层从 FastGithub 移植时只搬了内存集合（`GithubContextCollection`），没有搬持久化。重启是重启、不是换网——链路、运营商、基站都没变，上一轮验活的边缘照样可用，却每次都被当成"第一次见到"重新扫一遍，把用户开机后的几十秒链路占满。
  - **修法**：
    - `scanIndex` 的结果新增落盘：`saveScanState()` 把 `avail=true` 的条目连同耗时与该域最近扫完时刻写 `/data/local/tmp/ghsni.scan`（临时文件 + rename，避免半个文件）；`loadScanState()` 在降权前读回。
    - `scanFresh(host)` 判断某域是否已有「新鲜且非空」的结论；`scanAll` 逐域先问一遍，命中即跳过，不占任何带宽。
    - 保存点覆盖三条产出路径：`scanAll` 收尾、`scanResults`（每分钟复扫）收尾、`kickScan`（现场补扫）收尾——不复扫不落盘就会出现"读回来的是旧结论、新鲜度白白流失"。
    - 新增 `-scanstate` 参数；`lib/ghrp.sh` 传 `/data/local/tmp/ghsni.scan`（刻意避开 `ghsni-` 通配，否则 `state.sh` 的旧布局迁移会把它删掉，重启又退回全量扫描）。
  - **验证**（PKR110，副实例 127.0.0.1:18443，独立 scanstate，不碰现役）：
    - 有上一轮名单 → `载入上一轮扫描结果 2 条 / 1 域（过期丢弃 0 条）` + `全量扫描完成：0 域（另有 1 域沿用上一轮结果，未重扫）`，**零扫描**。
    - 盘上无文件 → `无历史扫描结果（首次装模块或已被清除），本轮走全量扫描` + `全量扫描完成：1 域`（2 秒），随后落盘 4 条。
    - 25 小时前的旧名单 → `过期丢弃 1 条` + 重新全量扫描。
  - **影响面**：只改「要不要扫」的判断，不改扫描口径、不改候选面、不改选路。`scanStateTTL = 24h`，且 `scanResults` 每分钟复扫已可用集合会持续刷新时间戳，正常使用下人不会撞到过期。切网时 `resetLinkState` 不清扫描表（沿用现状），靠后台补扫按新链路自然覆盖。
  - **边界**：首次装模块、或名单过期满 24 小时，仍会有一次全量扫描；这是扫描本身的成本，不是缺陷。

- **追加修复（同一版本内，2026-12-20 深夜）：切网后扫描表没作废，旧网的耗时顺序被当最优解**
  - **现象**：用户"这个版本的话 WiFi 还是正常的，但是流量的话，打开仓库主页也开始变慢了，当然子域虽然没有 WiFi 那么快，但是加载确实也没有十几秒那么慢了，但是还是要五六秒"。
  - **证据**：`resetLinkState` 逐项清了连接池（`p.ups`）、`p.edges`、`p.pref`、`p.verified`、`p.resCache`、`p.kickAt`、`routeCache`、`linkSample`，**唯独 `p.scan` 一行没动**；上一版 changelog 里自己写的就是"切网时 `resetLinkState` 不清扫描表（沿用现状）"。
  - **根因**：扫描表存两样东西——「哪些 IP 通」与「哪个 IP 最快」。前者与链路无关，后者完全由链路决定。`resolve` 把 `fastList(host,3)` 放在候选最前排（`live` 段），而 `rankEdges` 只读 `p.edges`（已清）、不读扫描表，于是这 3 条**不参与任何耗时比较**直接占住前排；竞速口径是"首个成功者胜出"而不是"取最快"，WiFi 下最快的那条只要在蜂窝上能通（哪怕慢），就会抢在别的候选之前赢下。表现为：主页先按旧序撞一遍，每次耗到超时或慢速返回；子页的重复下载已在上版修掉，剩下这 5~6 秒正是旧排序在拖。
  - **修法**：`resetLinkState` 增加第 2.5 步，原地清空 `p.scan` 的 `set`/`cache`/`done`/`last` 四个 map 并删除 `p.scanPath`。清空后 `fastList` 为空，`resolve` 只剩 `poolFor`（hint 直连 → 内置段族 → seed → 系统解析），落到系统 DNS 顺序、与当前链路匹配；`scanFresh` 因 `last` 为空返回 false，随后的 `kickScan` 按新链路全量重建名单。
  - **为什么原地清 map、不换指针**：`scanResults` 等后台协程可能正持有 `*scanIndex`，换指针会让它们继续操作旧表，清空等于没清。
  - **为什么只清不保留**：保留历史条目会让旧耗时继续参与 `fastList` 排序，等于没改；「通不通」的信息在蜂窝上本来就不可信（同一 IP 可能直接不可达），留着只增加盲试面而不带来收益。
  - **影响面**：只在 `watchLink` 检测到链路指纹变化时触发，WiFi 内不重连、重启不换网都不受影响；切网瞬间请求回落 hint 直连（两条链路都通），不再走旧网的劣化边缘。

- **修正（同一版本内，2026-12-20 深夜）：上一段的「切网清表 + 全量重扫」是错的，改为「名单不删、耗时重测」**
  - **用户指出**："你能不能不要再遗留问题了？所有问题都给我处理干净好不好？每一次我他妈重启手机的时候都有这个问题、那个问题……非要给我跟挤牙膏一样？"
  - **上一段的两个错**：① 只覆盖"运行中切网"，对"关机前 WiFi、开机后蜂窝"无效——`watchLink` 的基线取的是启动时指纹，认不出换过链路；② 清表 + `kickScan` 全量扫，等于把名单扔掉再花几十秒重建，正是用户反复反对的行为。
  - **更根本的认识**：名单存两样东西。「哪些 IP 通」跨链路高度相关（GitHub 官方边缘在 WiFi 与蜂窝上都可达），删掉只有损失；「谁最快」只在上一张网上成立，必须重测。所以正确做法是**名单一条不删，只把耗时按当前链路重测**。
  - **修法**：
    - `resetLinkState` 第 2.5 步改为只清 `p.scan.cache`（域 → 上次选中 IP）；`set` / `done` / `last` 全部保留，`scanPath` 不删。
    - `resetLinkState` 第 4 步由 `kickScan` 逐域全量扫改为 `go p.scanResults(...)`：只复测已加载条目，不扩候选面。
    - 启动路径在 `scanAllLoop` / `scanResultLoop` 之后立刻跑一次 `scanResults`，使开机那一刻 `fastList` 的排序就是当前链路的实测值。
    - 新增 `scanIndex.availCount()`，仅用于日志观测复测结果。
  - **为什么不按链路指纹判断**：开机早期 WiFi 常还没连上，指纹会短暂显示成蜂窝；按指纹判断会把好名单误清、把用户又推回几十秒全量扫描。改为「启动总复测」后不存在误判，代价只是几十条后台 TLS。
  - **验证**（PKR110，副实例 127.0.0.1:18443，独立 scanstate）：`载入上一轮扫描结果 2 条` → `全量扫描完成：0 域（另有 1 域沿用上一轮结果，未重扫）` → `启动复测完成：可用 2 条边缘的耗时已按当前链路刷新`，全程 1 秒；落盘耗时由 `120/200` 刷新为 `120/608`，证明是实测重测而非照抄。
  - **影响面**：名单不会因换链路被删；只有 `scanStateTTL`（24h）过期才重扫，那是 IP 轮换的客观需要。切网与重启都只多一轮轻量复测，不占几十秒、不扩候选面。

- **修正（同一版本内，2026-12-20 深夜）：删掉「满 24 小时全量重扫」这条线**
  - **用户质疑**："什么叫 24 小时会全量扫描？我们的模块不是定时去拉取权威 IP 吗？"
  - **质疑成立的两个理由**：① 候选面（有哪些 IP）来自 GitHub 权威段（meta）+ hint + 系统 DNS，扫描只回答「哪个快」；名单过期最多让快慢不准，不会让候选面消失，因此不需要拿全量扫描兜底。② `markDone` 只在 `scanAll` / `kickScan` 里调用，**每分钟的 `scanResults` 从不刷 `done`**，所以 24 小时一到 `scanFresh` 必然返回 false，`scanAll` 必定把整域重扫一遍——而同一批条目每分钟本来就在复测，那次全扫是纯重复劳动。
  - **修法**：
    - `loadScanState` 不再按时间丢弃条目，全部读回；各域 `done` 一律记为「刚接受」，避免第一轮 `scanAll` 把它们当陈旧数据重扫。
    - `scanResults` 每次复测成功后 `markDone(n.domain)`，把「该域结论刚被刷新」如实反映到时间戳上。
    - `scanStateTTL` 保留，但降级为安全阀：只有 `done` 因故长时间未被刷新（复扫线异常）才会触发补扫，正常运行时永不命中。
  - **验证**（PKR110，副实例，名单时间戳故意写成 30 天前）：`载入上一轮扫描结果 2 条` → `全量扫描完成：0 域（另有 1 域沿用上一轮结果，未重扫）` → `启动复测完成：可用 2 条`；落盘时间戳由 `1795189344`（30 天前）刷新为 `1797781345`（当前），耗时由 `200` 实测为 `536`。
  - **现在的唯一全扫入口**：盘上没有 `ghsni.scan`（第一次装模块）。其余任何情况——重启、换链路、名单很旧——都只复测。

- **机制（同一版本内，2026-12-20 深夜）：可用边缘按实测耗时「4 条一组」分组、逐组降级，组数不设上限**
  - **用户提议**："每域保留几条，不按保留几条，就是测试完了之后，每 4 个 IP 为一组，一组一组排下去……如果最后 IP 没有组的话，就把他们单独弄一组就行。"
  - **旧实现的缺陷**：`scanKeepPerHost = 4` 且 `scanAll` 扫到 4 条可用就 `stopped = true`，`prune` 再把结果裁到 4 条——第 5 条起即使实测能用也被丢掉。换链路或边缘劣化时没有任何备份组，只能回落到未实测过的池子盲试。
  - **修法**：
    - `scanKeepPerHost = scanCandPerHost`（16）：测过能用的地址一条都不丢，上限只由候选面决定。
    - `scanGroupSize = 4`：分组粒度。
    - `raceN = scanGroupSize`：组内 4 条并发握手；`raceWaves = scanCandPerHost / scanGroupSize`（4）：组数上限由候选面推导，不预设；实际组数由该域可用条数决定，不足 4 条的尾组照常参与。
    - `resolve` 前排改为 `fastList(host, scanKeepPerHost)`：全部实测可用地址进前排，竞速按组串行推进，第 1 组全败换第 2 组、再败第 3 组。
    - `scanResults` 改用新增的 `topPerDomain(scanGroupSize)`：每分钟只复测当前第 1 组 4 条，控制慢链路下的后台流量；第 2 组及以后是备份，可用性已在扫描时验过，耗时等降级时由请求侧实测刷新。
    - 删除已无引用的 `toArray`。
  - **语义**：组内并发、组间串行；不可用的条目不成组（`avail=false` 不落盘）；尾组不足 4 条单独成组并参与降级。
  - **验证**（PKR110，副实例，构造 9 条 = 2 整组 + 1 条尾组）：`载入上一轮扫描结果 9 条` → `全量扫描完成：0 域（1 域沿用）` → `启动复测完成：可用 8 条`；落盘 8 行——`20.205.243.161` 复测失败被剔除，其余 8 条保留（含未复测的第 2、3 组）；`20.6.7.17` 复测出 4099ms，排序自动下沉。
  - **影响面**：首次全扫每域会试到候选上限（16 条）而不是 4 条收手，首次那一次会变长；之后重启/换链路仍只复测第 1 组 4 条，复测流量不变。竞速面仍在 `raceN × raceWaves` 内，不会「一次全打」。

- **追加修复（同一版本内，2026-12-20 深夜）：开机久 + 镜像域抖动整批 502**
  - **现象**：用户"开机要挂载好久才能进 GitHub"；"子页一直转圈"。
  - **证据**（PKR110，`/data/local/tmp/ghrp.log` 23:12–23:22）：`23:12:22 hosts 落地 70 行` → `23:13:43 预热完成`（82s，逐域串行）；`23:13:43` / `23:15:09` / `23:22:08` 三次 `上游失败 /: 扫描表里该域暂无可用边缘: github.githubassets.com` 紧跟 `换边缘重放失败`；`opengraph.githubassets.com` 从 23:12:45 失败到 23:13:04 才 `补扫完成`（19s）。
  - **根因 1（候选面是空壳）**：`hint_fast` 对镜像域直接 `continue`，池里该域整行只有 `mirror:站@IP`；而 `main.go` 的 `scanDoms` 按设计排除了镜像域。镜像站一抖（404 / 取回失败），`serveMirror` 返回 false，回落直连时 `resolve()` 拿不到任何 IP，`dialUpstreamRace` 报「暂无可用边缘」并回 502；补扫也不会扫这个域，等于永远等不到兜底。
  - **根因 2（重建会抹掉）**：`hint_build` 同样 `hint_skip_mirror && continue`，即使手工补了 IP 行，下一轮重建又抹掉。
  - **根因 3（启动不补）**：`hint_get` 有 TTL，未过期直接 `cat` 旧快照；`lib/ghrp.sh` 的启动路径只在快照为空时才跑 `hint_fast`，所以旧快照的这个缺口会原样带进开机。
  - **修法**：`hint_fast` 镜像分支写出 `mirror:` 行后，再补一行同域系统 DNS 结果；`hint_build` 对镜像域写同一行；新增 `hint_mirror_direct_patch`，在 `lib/ghrp.sh` 启动路径对已有快照就地补缺（只查镜像域、不做 TLS、毫秒级），补到就写回 `hint-all`。三条路径都去重、幂等，已有 IP 行的域一律不动。
  - **影响面**：只影响池内容。`parseHint` 收 IP、`parseMirrorHint` 只认 `mirror:`，两者不互相覆盖，顺序无关。镜像仍优先，直连只在镜像失败时启用。

- **追加修复（同一版本内，2026-12-20 深夜）：指纹长缓存的判据不能靠猜命名格式**
  - **现象**：用户"不管是 WiFi 还是流量，仓库里面的这些子页加载都好慢"；并指出此前的改动都是"细枝末节"，未解决子页问题。
  - **证据**（PKR110，`ghrp.log` 5 分钟窗口）：`githubassets` 代取 17 次、合计 **5.57 MB**；其中 `index-plbD5oZY.js` 一个文件被完整下载 **7 次**（1832/1988/1940/2826/31093/3314/1940 ms）。回吐头 `Cache-Control: public, max-age=60, s-maxage=60`。蜂窝实测 48 KB/s：5.57 MB ÷ 48 KB/s ≈ 116 s，并发摊开即用户体感的 20–30 s。
  - **根因**：镜像站把 GitHub 的 immutable 长缓存降级成 60 s，浏览器每 60 s 把整批 chunk 重拉一遍——"子页转圈"不是取得慢，是同一批字节被反复取。上一版已用 `isFingerprinted` 改写为一年 immutable，但该判据依赖文件名形如「主干-哈希.扩展名」且哈希 ≥8 位，这是对打包器命名约定的猜测；换 bundler 即静默失灵，且失灵时不报错，只悄悄退回 60 s，表现为"过一阵子子页又开始慢"。
  - **修法**：`mirror.go` 新增 `assetExt`/`hasAssetExt`；`isFingerprinted` 先判一条与命名无关的——路径以 `/assets/` 开头且扩展名属静态资源即按内容寻址长缓存。原文件名判据保留，覆盖 `assets/` 之外仍带哈希的路径。
  - **影响面**：只改 `Cache-Control` 回写，不动字节、不动内容编码、不动镜像寻址；头像等非 `/assets/` 路径维持镜像站原值。**不解决**蜂窝带宽上限导致的首次加载，只消除"重复下载"那一半。

- **现象/诉求**（2026-12-20）：用户"我们就只要把流量对齐，WiFi 的这一套能对齐就对齐""要是有哪一天他又改了，我们这个改动不就又坏了吗"。此前 `main.go` 有 8 处 `p.isMobile()`：竞速宽度（6×4 / 3×2）、单条拨号预算（3s / 6s）、首响应校验是否跳过、验首响应超时（2s / 5s）、出站首响应预算（3s / 6s）、响应体停滞与 Range 续取是否启用、吞吐采样门槛（1.5s / 20s）。全部以"本次上游连接落在 `dev rmnet*`"为开关。
- **证据**（2026-12-20 23:5x，PKR110，USB `3B1F57E9B8L740MK` 保控制、临时切蜂窝后已恢复 `wlan0`）：
  - 蜂窝 `ping 104.18.42.163`：10/10 收、0% 丢包、RTT 85/103/127ms；同批资源吞吐 **76–131 KB/s**，WiFi 约 **588 KB/s**，差 5–8 倍——链路快慢是客观事实，但不是"因为它是 rmnet"。
  - 内核 `tcp_available_congestion_control = reno bbr cubic`、当前 `cubic`；`tcp_rmem = 524288 1048576 8808040`。按 RTT 103ms × 76KB/s 算 BDP 仅约 8KB，窗口远大于需求，**瓶颈是可用速率，不是窗口或拥塞算法**。
- **根因**：分档开关用的是"出口类型"，而出口类型是运营商随时会改的外部事实（同一张卡换套餐、换基站、限速策略调整都会变），不是"这条链路此刻有多快"。把预算写死在类型上，运营商一变，模块就按旧标签跑，且改一次要动 8 处常量——这正是用户担心的"他一改我们就坏"。
- **修法**：
  - `proxy` 新增 `linkSlow int32` + `linkMu/linkStreak`；`noteLinkSpeed(bps)` 用**实测正文速率**分档：连续 2 次低于 `bpsFastEnough`（256KB/s，与排序"够快"同一口径）升慢档、连续 2 次不低于则降回快档；`slowLink()` 替代全部 8 处 `p.isMobile()` 分档判断。
  - 链路样本门槛独立于边缘样本：`n >= 32KB && 耗时 >= 200ms` 即采样，不吃 `bpsSampleMax`——否则慢链路的大正文永远进不了样本，档位升不上去，等于又退回按类型硬编码。
  - 常量改名去掉"Mobile/WiFi"语义：`headerFast/headerSlow`、`dialPerIPSlow`、`raceDialRetrySlow`、`edgeVerifyToSlow`、`bpsSampleMaxSlow`、`bodyStallSlow`。
  - `mobile` 字段降级为诊断：只写日志、切网清样本，不参与任何预算；`resetLinkState` 增加 `resetLinkSample()`（切网即清零档位与计数）。
  - `tools/check.local.ps1` 的 `transportFor` 判据同步改为 `p.slowLink()`。
- **追加修复（同一版本内，装机前未验收）**：镜像回落直连被 Host/SNI 污染。
  - **现象**：用户"用流量加载主页、仓库主页，子域还是好慢，发布二三十秒才出来"。
  - **证据**（2026-12-20 22:53–22:54，PKR110，出口 `100.107.3.202 dev rmnet_data2`）：`ghrp.log` 成片 `镜像回 404，回落直连 host=objects… uri="/"`，紧接着 `换边缘重放失败（objects.githubusercontent.com，1 次）: tls: failed to verify certificate: x509: certificate is valid for *.githubusercontent.com, githubusercontent.com, not gh-proxy.com`；同段 `github.com` 304 请求就绪 12.368s / 13.343s。
  - **根因**：`serveMirror` 直接在调用方的 `out` 上改写 `URL.Host/Host = station`。镜像回 404 或取回失败时返回 false，调用方拿同一个 `out` 去直连回落——Host/SNI 已是 `gh-proxy.com`，却按原域候选 IP（`20.29.134.23`）建连，证书必然不匹配，回落直连整条作废，请求只能等重放超时堆叠，前台就是 20–30s。
  - **修法**：`serveMirror` 开头 `req := out.Clone(...)`，之后的寻址改写、3xx 跟随、RoundTrip 全部作用在副本上，调用方的 `out` 保持原域不变。
- **追加修复（二，同一版本内，装机前未验收）：慢档跳过首响应校验，撞上「握手快、不回话」的边缘必赔一个首响应超时**
  - **现象**：用户"不是仓库主页的问题，我说的是主页里面的那些子页——文件夹呀、发布啊，套餐呐这些子页一直在那转圈圈出不来"。
  - **证据**（2026-12-20 23:0x–23:1x，PKR110，USB `3B1F57E9B8L740MK` 保控制）：
    - `ghrp.log` 里 `/dioedh/github-sni-bypass/overview-files/main` 全天 **13 次、0 次成功**：8 次 `context canceled`（浏览器在等到之前就取消了）、1 次 `EOF`、1 次 `context deadline exceeded`、1 次 `timeout awaiting response headers`。
    - 设备侧同一接口实测：WiFi **0.54s / 0.08s，200，28,638 字节**；纯蜂窝（`rmnet_data2`）第 1 次 **10.34s**、第 2/3 次 1.53s / 1.36s——转发链路本身没毛病，慢只发生在蜂窝冷启动。
    - 23:06 那次 10.333s 的日志链：`timeout awaiting response headers` → `边缘降级 4.237.22.38 对 github.com 回过协议级错误` → `上游 20.27.177.113 建连（竞速 6 条取最快 196ms）` → `换边缘重放成功` → `慢请求 code=200 就绪=9.473s 总=10.333s size=28638`。
  - **根因**：竞速（`raceUpstream`）只判「握手成功」。`4.237.22.38`（GitHub 官方 web 段，AWS 新加坡）握手 496ms 赢下竞速，之后一个字节不回；而 `dialUpstream` 里的首响应校验被 `!p.slowLink() &&` 在慢档整段短路，于是它被直接交给真实请求，请求只能等满 `headerSlow`(6s) 判死再重放——**一次冷启动稳定赔 6 秒**，用户看到的就是子页转圈。旧短路的原因是怕「慢档另开连接校验误杀、24 候选撞空 502」，那个代价换来的正是现在这个问题。
  - **修法**：
    - `raceUpstream` 的每条候选在握手成功后，**就在这条刚握好的连接上**做 HEAD 探针（新增 `verifyOnConn`），判据与扫描线 `probeHTTPS` 一致（协议级错误码 / 主域 4xx / 无应答 → 不合格）。同链路、同一时刻，不另开连接、不额外吃拨号闸名额，不会重演「双拨被自己的并发挤掉」的误杀。
    - 探针失败标记 `soft`：只换下一条、**不进坏边缘表**（`markEdgeDead` 前判 `!r.soft`），避免慢链路抖动把可用边缘永久判死。
    - 探针用完即关，胜出后重拨一条干净连接交给真实请求，不让探针污染请求连接。
    - `dialUpstream` 里慢档的 `!p.slowLink() &&` 去掉，保留一次兜底校验。`tools/check.local.ps1` 第 26 段守卫正则放宽到允许 `ctx.Err() == nil && ...`（守卫语义不变）。
  - **预期**：冷启动不再为坏边缘白等首响应超时；最坏情况是这一枪探针超时后换下一条，而不是把死边缘交给真实请求。
- **追加修复（三，同一版本内，装机前未验收）：子页慢的真因——镜像站把长缓存降级成 60 秒**
  - **现象**：用户"不管是 WiFi 还是流量，仓库里面的这些子页加载都好慢"。
  - **证据**（2026-12-20 23:12–23:13，WiFi，PKR110）：`ghrp.log` 里同一个 `github.githubassets.com/assets/index-plbD5oZY.js`（424KB）被**完整下载 5 次**——23:12:49（2392ms）、23:13:04（1832ms）、23:13:13（1988ms）、23:13:20（1940ms）、23:13:30（2826ms）。设备侧 `curl -D -` 抓回吐头：`Cache-Control: public, max-age=60, s-maxage=60`。
  - **根因**：GitHub assets 的文件名就是内容哈希（`index-plbD5oZY`），官方缓存策略是长期 immutable；但经 `gh-proxy.com`（Cloudflare）代取后被降级成 **60 秒**。60 秒一过浏览器必须重新下载整个 424KB，点几下子页就重下几次，单这一项每次 2 秒上下，叠加其它 chunk（988ms / 1611ms / 685ms）就是「子页一直转圈」。
  - **修法**：`mirror.go` 新增 `isFingerprinted`（文件名末段为 ≥8 位字母数字即视为指纹），对这类路径把 `Cache-Control` 提升为 `public, max-age=31536000, immutable`。文件名与内容绑定、内容永不变，不会缓存脏；头像等非指纹路径保持镜像站原值。
- **追加修复（四，同一版本内，装机前未验收）：开机预热串行 82 秒，和用户首屏请求抢链路**
  - **现象**：用户"开机的时候要挂载好长时间才能打开 GitHub"。
  - **证据**（`/data/adb/github-sni-bypass/log`）：`23:12:21 ghrp started` → `23:12:22 hosts 落地 70 行` → `23:13:43 [ghrp] 预热完成：35 域各撞一次，失败 3`，**82 秒**。
  - **根因**：`lib/ghrp.sh` 的预热是 `for` 串行、每个域一个 `curl --max-time 8`，35 域逐个撞；这段时间的握手与请求和用户开机后打开 GitHub 的首屏请求抢同一条链路。
  - **修法**：改为每 6 路一批、批内 `wait` 收齐的并发预热，失败清单落临时文件后统计。最坏 6 批 × 8s，常态十几秒。
- **静态验证**：`go vet`（linux/arm64）exit 0；`tools\check.ps1` 连跑三遍 **0 失败 0 警告**。
- **回滚计划**：装机后若慢档/快档切换反而变慢或页面缺件，装回 `dist\github-sni-bypass-v5.9.4.zip`。

## v5.9.4 (355)：镜像改「本进程代取」——302 跨域被 GitHub CSP 拦死，页面缺 JS/CSS

- **现象**：用户"打开 GitHub 主页，这些子域还是加载不出来""有时候还会出现排序错乱"。设备 `v5.9.2 (353)` 已装镜像方案，`ghrp.log` 里 141 条 302、其中 98 条是 `github.githubassets.com`，全是正常 302 转发；`github.com` 主文档经反代 `200 / 532KB / 0.12s` 正常。
- **证据**（2026-12-20 22:1x–22:3x，PKR110，WiFi+蜂窝双在线）：
  - 网络层没问题：抓首页 HTML 提取 99 个 `githubassets` 资源，6 并发实测 **24/24 全 200、平均 1.73s**，20 并发 **94/200（5 个 404 只是 tile-gradient 装饰图与 favicon）**——资源都能取到。
  - `curl -sI https://github.com/` 的 CSP：`script-src github.githubassets.com 'sha256-…'`、`style-src 'unsafe-inline' github.githubassets.com`。
  - 302 的落点是 `https://gh-proxy.com/https://github.githubassets.com/...`，浏览器按 CSP 校验**最终 URL**，`gh-proxy.com` 不在白名单 → 脚本与样式被拒绝执行。网络层全绿、页面缺 JS/CSS，正是"加载不出来 + 排序错乱"。
  - 直连对照：绕过镜像按 `--resolve` 直连 Fastly `185.199.111/109/108.215`，同一批资源 **6–15s/个、且频繁 000 超时**、还出现 15,511 字节截断——直连比镜像慢 5–10 倍，不能退回直连。
  - 连接成本：设备到 `gh-proxy.com`（Cloudflare）DNS 20ms / TCP 330ms / TLS 640ms / TTFB 970ms，即每个资源一次新建连接要付 0.64s 握手。
- **根因**：镜像的落点是另一个域，与 GitHub 的 CSP 不可能共存——**只要实现形式是 302，这条路在 github.com 上就走不通**，与镜像站好坏无关。同时 h1 下浏览器对单域只有 6 路并发，99 个资源要 26s。
- **修法**：
  - `src/ghrp/mirror.go`：`serveMirror` 从"回 302"改为"本进程代取后原样回吐"——资源 URL 保持在 `github.githubassets.com`，CSP 天然合规；透传 `Content-Type/Length/Encoding/Content-Range/Cache-Control/ETag/Last-Modified/Vary/Accept-Ranges`（少了这些浏览器每次刷新都要重量）；镜像回 3xx 只跟随**同站**重定向（跨站不跟、回落直连），镜像回 ≥400 也回落直连，不死磕。
  - `src/ghrp/main.go`：`mirrorAlive` 换成 `mirrorHitFor`（同时返回站 IP 列表）；`handleConn` 的 ALPN 由 `["http/1.1"]` 改为 `["h2","http/1.1"]`，并给 `http.Server` 设 `TLSConfig`——Go 的 `setupHTTP2_Serve` 只在"TLSConfig 非空且 NextProtos 含 h2"时才注册内置 h2，挂上后协商到 h2 就走 h2、没协商到仍是 h1，两条都可用。
  - `lib/hint.sh`：镜像条目由 `域 mirror:站;` 扩为 `域 mirror:站@ip1,ip2;`——ghrp 降权 uid2000 做不了 DNS，镜像站 IP 必须随池下发；站 IP 按站只解析一次，解析不到就不写这一行（没 IP 的镜像条目在 ghrp 侧等于不可用）。
  - `mirror.go` 的 `mirrorTransport`：按站缓存 Transport（连接池跨请求复用，否则每个资源一次 TLS），上游也 `ForceAttemptHTTP2`，`DisableCompression` 让压缩体透传。
- **动态验证**（设备 `192.168.1.60:5555`，设备本地直测，不经 adb 转发）：
  - ALPN 协商实测 `h2`；主文档 `200 / 532,565B / 0.48s / HTTP/2.0`。
  - 99 个资源全并发：**99 成功 0 失败，总 8.34s**；对照 h1 6 并发为 **26.17s**（16 并发 19.61s、32 并发 15.38s）——h2 把首屏压到 1/3。
  - 日志出现 `镜像代取 github.githubassets.com/... via gh-proxy.com -> 200 126891 字节`，镜像回 404 时如实回落直连并留痕。
  - 池：34 行 = 34 IP 行 + 19 镜像行（带站 IP），35 域除 `gist.github.com` 当轮瞬时解析空外全齐。
- **回滚计划（按发布规范 §3.5）**：
  - 触发条件：装机后主页脚本/样式反而加载失败，或日志持续 `镜像这条路本次未成，回落直连` 且页面缺件。
  - 回滚步骤：`magisk --install-module github-sni-bypass-v5.9.3.zip` → 重启 → `verify.sh` 确认 35 域与证书正常。
  - 恢复时间目标：10 分钟内回到可用状态。

## v5.9.3 (354)：池被「本次能解析的域」整份削掉——主页子域忽快忽慢、加载错序

- **现象**：用户反馈"主页里面这些子域加载得好慢，有时候还会出现排序错乱"。设备现场 `v5.9.2 (353)`，池 `/data/adb/github-sni-bypass/hint-all` 只有 **14 行、mirror 行 0 条**，`GHRP_DOMAINS` 却配了 35 域——`github.com` 与 20 个镜像域共 21 域整块缺席。
- **证据**（2026-12-20 22:06–22:14，PKR110，蜂窝+WiFi 双在线）：
  - `ghrp.log`：`hint 载入 35 个域名`（22:06:24）→ `快照热重载完成：14 个域名`（22:06:44）→ 22:08:44 仍是 14 域。
  - `hint_fast` 单独跑只出 15 行；`hint_sysdns github.com A` 当时为空（切网瞬间），该行直接不写。
  - `hint_build` 手动只跑 3 个镜像域时能正确写出 `raw… mirror:gh-proxy.com;`，说明镜像分支本身没问题，问题在「首份池」这条路径。
  - `.hb.*` 临时目录有多轮残留（最早 18:38，最新 22:11），建池多轮被中断未收敛。
- **根因**：`hint_fast` 每次 TTL（120s）过期都用「本次系统 DNS 能解析的域」**整份覆盖**池——解析为空/镜像无旧行的域整行消失，池被削到 14–15 域，ghrp 对缺席域只能自解析/seed，同一 IP 被多域复用、SNI 不匹配，于是 CSS/JS/头像时好时坏、页面加载错序。v5.9.2 新增的 20 个镜像域首轮没有旧 mirror 行可沿用，把这条既有缺陷放大成「镜像域全体缺席」。
- **修法**（只改 `lib/hint.sh` 与验收，不动域范围、不动 ghp 逻辑、不新增定时器/状态文件）：
  - `hint_fast`：非镜像域 `hint_sysdns` 为空时**沿用上一份池的旧行（只补不削）**；镜像域零联网沿用旧 mirror 行。
  - 新增 `hint_mirror_fill`：对 `RS_MIRROR` 的镜像域 6 路并发探测，输出 `域 mirror:站;`；`hint_get` 写首份池时按 `GHRP_DOMAINS` 顺序合并（镜像行优先），首份池即完整。
  - `hint_build`：镜像域不再在逐域循环里串行探测，改为开头统一调 `hint_mirror_fill` 一次写 `$_hb_dir/mirror`，建池不再被 20 次串行探测拖长。
- **动态验证**（设备 `192.168.1.60:5555`，热更 `lib/hint.sh` 后重建池）：
  - 池 `hint-all` 从 14 域 → **34 行、20 条 mirror 行**；合并测试 35/35 域零缺席（仅 `gist.github.com` 因该轮解析瞬时为空缺席，下轮 TTL 自补）。
  - 跟随跳转实测真实内容：`avatars` `200 / 13,138B / 1.33s`（修复前 `200 / 4B` 空壳）、`githubassets` JS `200 / 1,507,959B / 2.47s`、`raw` README `200 / 6,034B / 0.91s`、`github.com` `200 / 532,649B / 0.12s`。
  - 新增验收项 `池轮换`：镜像域必须逐域在池、全量域缺口 ≤2，实测 `池覆盖 34/35 域，镜像域 20/20`。
- **回滚计划（按发布规范 §3.5）**：
  - 触发条件：升级后池行数再次掉到受管域一半以下，或 `verify.sh` 的 `池轮换` 连续两轮 FAIL。
  - 回滚步骤：`magisk --install-module github-sni-bypass-v5.9.2.zip` → 重启 → `verify.sh` 确认 35 域恢复。
  - 恢复时间目标：10 分钟内回到可用状态。

## v5.9.2 (353)：镜像站单点化——全模块 20 个静态域一刀切 302，镜像站一死整块归零

- **现象**：用户提出"能不能把镜像当一条候选去竞速，不能把所有东西直接靠路径替代掉，万一镜像站死了整个模块不就坏了"。核对代码确认担忧成立：`mirror.go` 的 `serveMirror` 无条件 `http.Redirect(302)`，没有任何健康判定；同时用户问"镜像能不能覆盖 35 个域，全面增幅"。
- **证据**（2026-12-20 21:5x，PKR110，蜂窝）：
  - 35 域逐个打 `https://gh-proxy.com/https://<域>/`：全部有响应（200/302/404），通道层面无一不通；但语义层面两类硬边界——`github.com` 公开页回 `302/142B`（被跳走，登录 cookie 随域丢失）、`api.github.com` 的 POST 回 `403`（写操作全废）、`codeload` 归档回 `200/4.4MB/11.6s`（镜像忽略 `Range`，整包重下，比直连 `301` 更快更省）。
  - 直连现状逐个实测：`avatars`、`avatars0`、`camo`、`user-images`、`private-user-images`、`favicons`、`media`、`cloud`、`desktop`、`gist.githubusercontent` **全部 `200/4B/text/plain`**（与 raw 同一种空壳），不是个别域坏，是 user-content 整族瘫；`githubassets` 小文件 959B/1.6s、大文件 12–21KB/s；`codeload` `301` 正常、`render`/`viewscreen` 正常 404 页。
- **根因**：镜像域在 `hint_build`/`hint_fast` 里被 `hint_skip_mirror` 直接 `continue`，池里没有它们的任何一行，`ghrp` 无从判断镜像站死活，只能按配置一刀切 302。镜像站寿终 = 全部镜像域当场归零，比不走镜像还糟（直连至少还回空壳）。
- **修法**：
  - `lib/hint.sh`：新增 `hint_mirror_station`（站名只从 `RS_MIRROR` 取，代码不写死）、`hint_mirror_probe`（单域一次 GET，任何非 `000` 响应即算活着）；`hint_build` 对镜像域不再跳过，改为在同一轮里测一次并写池内条目 `域 mirror:站;`，与 IP 候选同文件、同 TTL、同 `watchHint` 20s 热换；`hint_fast` 零联网沿用上一份池的镜像行。
  - `src/ghrp/main.go`：新增 `parseMirrorHint`/`mirrorToken`（`mirror:` 前缀单独收走，`parseHint` 不再把它当 IP dial）；`proxy.mirrorOK` 与 `cliHint` 同锁同一次换池；`serveMirror` 调用点改为 `p.mirrorAlive(host, 站)` 才 302，否则日志 `镜像候选本轮未测通，回落直连` 并走正常直连竞速。
  - `config.conf`：`RS_MIRROR` 从 4 域扩到 20 个**静态 GET 族**域（raw 族 4 + avatars 7 + camo/user-images/private-user-images/favicons/media/cloud/desktop/gist.githubusercontent + githubassets），**主站/API/gist 网页/codeload/uploads/子站一个不含**，理由见上证据。
- **存活口径**：镜像候选与 IP 候选同命运——某轮测不通，该行从池里消失，请求回落直连；镜像恢复，下一轮建池自动写回。不新增独立定时器、独立状态文件（遵循 §26 不造机制、§30 不造学习表）。
- **回滚计划（按发布规范 §3.5）**：
  - 触发条件：升级后 10 分钟内静态域（头像/图片/raw）打不开，或日志持续出现 `镜像候选本轮未测通，回落直连` 且直连空壳。
  - 回滚步骤：`magisk --install-module github-sni-bypass-v5.9.1.zip` → 重启 → 跑 `verify.sh` 确认 35 域恢复；或只把 `config.conf` 的 `RS_MIRROR` 缩回 raw 四域后 `service.sh` 热重载。
  - 恢复时间目标：10 分钟内回到可用状态。

## v5.9.1 (352)：每次开机/热重启都联网重扫 35 域（约 15MB/次）——启动流程根本没看落盘快照

- **现象**：用户发现"重启还会有预热"，原话："我不是说了要用以前的缓存吗？这样就我们就可以接上啊？最多最多也就是第一次装模块的时候建池，后面不应该有啊？"进一步追问模块每天耗多少流量。
- **证据**（2026-12-20 20:08–20:15，PKR110，WiFi 侧 `/proc/net/dev` wlan0 rx）：停用模块 60s → `+44,852 B`（系统背景）；`service.sh --start` 后 60s → `+16,257,938 B`（约 15.5MB）。稳态空载窗口 ghrp 上游套接字 `bytes_received` 冻结在 5528、日志无一条 `建连/竞速/scan`，证明空载 ≈ 0，15MB 全在启动那一轮。
- **根因**：`lib/warmup.sh` 被 `service.sh` 无条件调起，直接 `for 域 in GHRP_DOMAINS: curl -s -o /dev/null https://域/`。`-o /dev/null` 只丢输出不丢流量，github.com 首页正文本身 533KB，35 域全拉约 15MB/次。而 ghrp 本来就把「域 → 好 IP」写进 `/data/local/tmp/ghsni-hint`（实测 35/35 域齐全），这份快照从没被启动流程读取——缓存躺在盘上，预热照旧联网。
- **修法**：启动先判快照。`ghsni-hint` 存在、mtime 在 `ST_HINT_TTL`（默认 86400s）内、且覆盖 ≥90% 受管域 → 写 `warm.stamp` 后直接退出，**零联网**；只有首次安装（无快照）/ 快照过期 / 缺域三种情况才真去建池。
- **动态验证**：热重启后日志 `预热跳过：复用落盘快照（33/35 域，1s 前），不联网`，从启动到预热段结束 14s；`sh -n` 通过；`tools\check.ps1` 0 失败。
- **回滚计划（按发布规范 §3.5）**：
  - 触发条件：升级后开机 5 分钟内受管域不通；或日志出现 `预热跳过` 但 GitHub 全站打不开（快照内 IP 集体失效）；或 `warm.stamp` 长时间不更新。
  - 回滚步骤：`magisk --install-module github-sni-bypass-v5.9.0.zip` → 重启 → 跑 `verify.sh`（35 域 + 证书 + 106 命名空间）确认回到可用；或临时 `rm /data/local/tmp/ghsni-hint` 后 `service.sh` 重起，强制走一次建池验证是否快照问题。
  - 恢复时间目标：10 分钟内回到可用状态。

## v5.9.0 (351)：蜂窝下"能用但极慢"——吞吐样本被 1.5s 门槛全丢，排序退化成握手顺序

- **现象**：切到流量后主页 25.7s、仓库页 11.0s、发布页 10.9s（用户原话："又切换流量之后又不行了"），但**没有一条 400**——和上一版修的 Range 无关，是另一件事。
- **证据**（2026-12-20 19:55–19:58，纯蜂窝 CGNAT 100.122.76.201）：`慢请求 github.com code=200 就绪=14.432s 传体=11.269s 总=25.7s size=533422`、`就绪=2.046s 传体=8.985s 总=11.031s size=278035`；同时 `上游失败 /: net/http: timeout awaiting response headers` → `边缘降级 4.228.31.150` → 换边重放才成功。即：先被一条坏边缘烧掉 12s 首响应预算，再落到一条 30KB/s 的边缘上慢慢传。
- **根因**：`ServeHTTP` 里吞吐采样的门槛写死 `bpsSampleMax = 1500ms`（按 WiFi 定的**绝对耗时**），蜂窝下 278KB 本来就要 6–11s，样本一律超门槛被丢，`edges[].bps` 永远是 0 —— 排序拿不到任何吞吐判据，只能按握手耗时选，于是反复选到「握手 200ms、传体 30KB/s」的边缘。再叠上 `sortByMs` 旧口径把 `bps>0` 一律排在无样本前面、且按吞吐高低排序，本身也不是用户要的口径。
- **修法**：①采样门槛按出口分档：WiFi 1.5s、蜂窝 20s（`bpsSampleMaxMobile`），让慢链路也能积累真实样本；②排序口径改回用户口径**延迟为主、吞吐只当门槛**：新增 `bpsFastEnough = 256KB/s`，先分三档（够快 / 未知 / 已证明传不动），档内一律按实测握手耗时升序，**不再比较谁吞吐更高**；③蜂窝首响应预算 `headerToMobile` 12s → 6s（当日正常就绪 2.0s/4.5s，12s 只够把坏边缘的代价翻倍）。
- **动态验证**（装机 v5.9.0，PKR110，2026-12-20 20:00–20:02，纯蜂窝 CGNAT 100.122.76.201）：同一批 URL 由「主页 25.7s / 仓库页 11.0s / 发布页 10.9s」降到「主页 5.3–8.2s / 仓库页 3.2–4.7s / 发布页 3.7–4.8s」，且分段读数变成 `就绪=0.40–1.88s、传体=2.31–7.34s`——开头那 14.4s 的等头彻底消失，剩下的是这条链路本身的带宽（533KB ÷ 7.3s ≈ 73KB/s）。切回 WiFi：主页 0.41s、仓库页 0.70s、发布 0.58s。- **验证**：`go vet`（linux/arm64）exit 0；`tools\check.ps1` 0 失败 0 警告。
## v5.8.9 (350)：蜂窝下 GitHub 应用页回 400——是我们自己发的 Range 招来的

- **现象**：切到纯蜂窝后的第一批请求，`github.com` 仓库页/文件夹页/发布页稳定回 `400 / 1440 B`（GitHub 自家 `Bad request · GitHub` 错误页），主页能过但要 13s；同时 `api`/`assets`/`gist`/`raw` 全部正常。日志里查不到任何 400 记录，说明是原样透传给前台的。
- **证据**（设备 PKR110，2026-12-20 19:39–19:47）：同一 URL 连打 `400 / 400 / 200`，几分钟后自愈；直接打头 `Range: bytes=1000-` → **400 / 1440 B**，`Range: bytes=999999-`（越界）→ 200 / 278000 B，普通 GET → 200。即 GitHub 的 HTML 前端根本不支持区间取，`Accept-Ranges: bytes` 是它前面缓存层声明的。
- **根因**：蜂窝出口的「正文停滞 → 带 Range 从已写字节续取」（`copyBodyResumeFrom`）只按 `Accept-Ranges: bytes` 判可续取，把应用页也当成可分段对象。续取请求被边缘回 400 后，错误页字节接在已写正文后面；而 `resumable` 不可用/续取失败的分支又是「安静结束」，等于把缺尾或带错页的半张页面交给前端——前端既不报错也不重取，表现就是转圈、点不动。
- **修法**：`resumable(resp, host)` 追加两道判据：`Content-Type` 为 `text/html` 一律不续取，GitHub Web 族（`github.com`/`*.github.com`/`gist.github.com`）一律不续取；不可续取却停滞、续取失败、续取未获 206 三种情况统一 `panic(http.ErrAbortHandler)` 掐断客户端连接，让浏览器按正常失败干净重取，不再把半截正文当完整响应交出去。
- **顺带**：`ServeHTTP` 对「普通 GET（无 Range）+ 边缘回 400」换边重放一次——400 与 Fastly 的 `Site not found` 同类，是这条边缘不服务该前端，不是业务答案；GET 无体可安全重放。
- **验证**：`go vet`（linux/arm64）exit 0；`tools\check.ps1` 0 失败 0 警告。
- **动态验证**（装机 v5.8.9，PKR110，2026-12-20 19:52–19:54）：`verify.sh` 全 OK（35 域、根证书、106 个命名空间、反代双栈）；WiFi 态 8/8 全通（主页 0.10s、仓库页 0.58s、文件夹 0.47s、发布 0.95s、api 2.22s、gist 302/1.98s、raw 0.53s）；切纯蜂窝后第一批请求 **8/8 全 200**（主页 2.29s，此前同位置是 13.15s；仓库页 4.32s、文件夹 2.26s、发布 2.63s），仓库页连打 6 次 1.69–3.31s **无一条 400**；切回 WiFi 主页 0.49s / 仓库页 0.88s / 发布 0.61s。原先「切网后仓库页/发布页 400」不再复现。
## v5.8.8 (349)：切换 WiFi↔蜂窝后要撕裂很久才能上——链路换了，选路记忆没换

- **现象**：每次切换网络后 GitHub 很久上不去；蜂窝态经常整页打不开（用户原话：「切换成流量之后就上不去了」「每一次切换都有一种撕裂般的感觉」）。
- **证据**：19:29 切网后日志成片 `已知好 IP 20.200.245.244 在 github.com 上 0ms 未建好：dial tcp … i/o timeout，立即竞速重选`、`context deadline exceeded`；同一时刻 `github.com` 回 400、`api.github.com` 回 200，几分钟后未做任何改动又恢复 200。`-hint` 里 `github.com 20.247.166.64` 等旧网选出的优边在新链路上根本不可达。
- **根因**：`mobile` 原子值翻转时只清了吞吐样本，`edges`/`pref`/`verified`/`resCache`/连接池/坏边缘表全部沿用旧链路结论 —— 连接池里的 TCP 源地址已变（死连接），边缘表的可用性也是按旧网测的。切换后第一批请求逐条撞死，每次失败还写进 10 分钟坏边缘表，越撞越黑。
- **修法**：新增 `watchLink` 盯网卡地址集合（2s 一次，纯内核读取、不 spawn 进程），链路一变即 `resetLinkState`：关掉全部空闲连接、清空选路记忆与解析缓存、删掉落盘坏边缘表、清补扫防抖与出口判定缓存，再按新链路全量补扫。
- **验证**：`go vet`（linux/arm64）exit 0；`tools\check.ps1` 0 失败 0 警告。
## v5.8.7 (348)：开机后 GitHub 要等 30 秒才通——hosts 与预热排在了 iptables 对账后面

- **现象**：开机后 GitHub 很久上不去（用户原话：「开机之后好像要很久才能上」）。
- **证据**（设备 PKR110，2026-12-20 19:18 那次真开机，按 uptime 对齐）：`ghrp` 0.42s 已在听 443、10s 第一遍规则过完、22.4s 到 `svc.end`、**31s `rs-hosts` 才落地**、38s 最终规则、99s 预热完成。停→起基线复量：`svc 返回 29s`、**hosts 落地 14s**（其中约 11s 在等三族规则对账）。
- **根因**：`service.sh` 把「hosts 接管」和「启动预热」都排在 iptables 三族对账（force，本机 10–14s）之后。可 hosts 一旦把受管域指到 `127.0.0.1:443` 请求就进反代了，跟 443 REDIRECT 无关；这段排队期间 GitHub 域名仍按系统 DNS（污染地址）直连，用户侧就是全站打不开。
- **修法**：把 hosts 接管与启动预热提到 `ghrp` 起来之后、三族规则对账之前并行跑（`ghrp` 出站是 uid0，已被 uid0 例外放行，不依赖 REDIRECT 就位）；原 hosts 位置改成 `rs_mounted` 复核，未落地才补一轮（幂等，已落地零开销）。
- **验证**：hosts 落地 14s → **5s**；`t+10s` 主页 2.08s / 发布页 0.68s（原首点 8.0s）、`t+16s` 文件夹页 0.45s；`sh -n` 通过；`tools\check.ps1` 0 失败 0 警告。
- **说明**：开机后最初约 15s 是 Magisk `late_start service` 阶段本身（模块脚本还没被拉起），这一段不在模块可控范围。
## v5.8.6 (347)：首响应校验把好边缘成批判死，突发后整域 502

- **现象**：并发突发后连打 `竞速胜出但首响应不合格（20.27.177.119）：github.com，已判坏边缘并继续下一波` 共 6 条，随后 `全部候选失败（24 个），已丢弃解析缓存`，仓库页 502 / 5.35s、主页 5.09s；空闲 6s 后同一批边缘 0.28s / 0.56s / 0.22s 全 200。
- **根因**：`dialUpstream` 把「首响应校验不合格」当成边缘死刑，直接 `markEdgeDead` 写进 10 分钟坏表。但校验是另开一条连接做的（v4 还要过 ciadpi 分片），突发时先被自己的流量挤死；24 个候选被这样一路否掉，校验事实上成了整域的放行闸门。
- **修法**：校验不合格不再进坏表，只换下一条；同时留一条已握好的连接做兜底，全波次校验都不合格时把它交给请求期，由 `isBadEdge` 与换边重放判真伪，不再因校验本身发 502。
- **验证**：`go vet`（linux/arm64）exit 0；`tools\check.ps1` 0 失败 0 警告；`bin\ghrp` 重编 `1b1d271a…`。
## v5.8.6 (347)：客户端取消被记成「上游全死」，一次刷新就清空候选面

- **现象**：页面并发加载时日志成片 `上游失败 /assets/issue-viewer-references-…: context canceled`，紧跟着 `上游 github.githubassets.com 全部候选失败（8 个），已丢弃解析缓存`；同一时刻单发 `curl https://github.com/` 却是 200 / 0.17s，站点偶发整域 502、越刷越慢。
- **证据**：`raceUpstream` 已按 `ctx.Err() == nil` 保护坏边缘表，但 `dialUpstream` 尾部没有；`19:08:35 github.com 全部候选失败（24 个）`、`19:09:23 gist.github.com 全部候选失败（24 个）` 都夹在 `context canceled` 之间，而 24 条候选里存在刚验活的边缘。
- **根因**：`dialUpstream` 把「浏览器自己取消请求」和「该域上游候选全部真的死掉」当成同一件事：取消也执行 `forget(host)` 丢解析缓存、`kickScan(host)` 唤醒后台补扫，并打印「全部候选失败」。于是一次刷新就把该域候选面清空重来、触发一轮补扫，页面并发越高抖动越明显。
- **修法**：`dialUpstream` 尾部先判 `ctx.Err() != nil`，客户端已取消时直接返回，保留解析缓存与坏边缘表，不补扫、不打「全部候选失败」；顺带删掉快速通道处重复粘贴的一整段注释。
- **验证**：`go vet`（linux/arm64）exit 0；`tools\check.ps1` 0 失败 0 警告；`bin\ghrp` 重编 `2c88b288…`（与源码一一对应）。
- **影响面**：只改失败记账与缓存删除，不动选路、拨号与转发路径。
## v5.8.6 (347)：编译产物带脏标记，无法证明包内二进制等于源码

- **现象**：出包前核对 `go version -m bin\ghrp`，输出 `vcs.revision=05626377`、`vcs.modified=true`；按真实口径（linux/arm64、CGO_ENABLED=0、-trimpath）重编，字节不同但大小一致（7,274,656）。
- **证据**：`git diff 05626377..HEAD -- src/` 显示 `main.go` 改过 5 行（蜂窝不双拨验首响应那处），而产物 revision 停在改动之前；关掉 VCS 戳后连编两次哈希完全一致（`a7047a05…`），旧包内二进制 `Select-String 'vcs.revision'` 为 True、重编后为 False。
- **根因**：`build-src.ps1` 未禁 VCS 戳（Go 1.18 起默认 `-buildvcs=true`），二进制嵌进 commit 号与「工作树是否脏」，同一份源码在不同目录/状态编出不同字节——「包内二进制是否等于源码」从此无法用哈希核对，旧二进制冒充新代码这类问题查不出来。
- **修法**：`build-src.ps1` 编译加 `-buildvcs=false`，产物成为源码的纯函数；`check.local.ps1` 新增第 38 段拦截（脚本必须含该开关、产物不得含 `vcs.revision`），反向自证：剥掉开关的副本判 FAIL、旧包产物判 FAIL。
- **验证**：`tools\check.ps1` 0 失败 0 警告；`bin\ghrp` 重编两次哈希均 `a7047a05…`；产物元信息已无 `vcs` 字段。
- **影响面**：只改编译口径与检查器，运行逻辑零变化；`dist` 旧包按 §18 全部保留。

## v5.8.6 (347)：检查器里整块旧代判据没删，13b/13c/13d 各跑两遍

- **现象**：`tools\check.local.ps1` 里 `# 12)` 在 463 与 721 各出现一次，`13b/13c/13d/#14` 在 556/588/619/644 与 760/792/823/848 各出现一次；输出里 `bin\ghrp 产物内含 CA_HASH_NAME` 重复两行。
- **证据**：新版（463-720）含本轮新增的 `13.1`（nsenter -t 1 -m 装配口径），旧版（721-890）没有；旧代 33 条判据文案逐条比对，无一条是新一代没有的；`HEAD~1` 里同样是 2 份，说明是历史遗留而非本轮引入。
- **根因**：上一代判据整段被新一代顶替时只插入了新段、没删旧段，两代并存——旧段改不动也不会报错，只会每次多跑一遍、并让「只改一份」的漂移无人发现。
- **修法**：整段删除旧代 721-890（171 行纯删除、0 新增），保留含 `13.1` 的新代；写回保持 UTF-8 BOM 与 CRLF。
- **验证**：删除后 `tools\check.ps1` 仍 0 失败 0 警告，结果行 179；`CA_HASH_NAME` 产物核对由 2 次降为 1 次；`git diff --stat` 只有删除。
- **影响面**：仅检查器自身，模块运行路径零变化。
## v5.8.6 (347)：单实例判据改目录锁，热启动不再把子壳当 peer 而全员让位

- **现象**：手工 `kill` 掉 ghrp 后重跑 `service.sh`，连续三次输出 `service.sh 另有实例处于启动窗口内（60s），本次让位退出`，此后 `pidof ghrp` 为空、443 无人监听（那段时间 GitHub 整页不通），只能手工 `rm run/svc.start` 再跑才起得来。
- **证据**：`svc_pids` 当场命中 12 个 `sh service.sh`，其中 21427 / 5010 / 7626 的 `ppid=1`、`wchan=pipe_read`、龄 124 / 149 / 80 秒——全是 service.sh fork 出来的子壳（`lib/warmup.sh`、`lib/fftrust.sh` 的历史注释已记过「每热重启就多留一个同 argv 的壳」），没有一个是真在启动的实例。
- **根因**：单实例判据按「argv 里出现 service.sh」数 peer，再按 `svc_peer_age` 判是否在 60s 启动窗口内。子壳与父进程 argv 完全相同且长期存活，随时有壳落在窗口内 → 新实例走 `_busy=1` 分支让位 `exit 3`；而 `_svc_ready` 此时为假（ghrp 已死），让位之后没有任何人负责把它拉起来。
- **修法**：判据换成目录锁 `run/svc.lock`（内容 `pid 秒`）：拿不到锁且持锁 pid 仍存活 → 让位；持锁 pid 已不存在 → 清残锁后接管（最多重试 3 次）；退出 trap 只删自己持有的锁。argv 归集只保留「拿锁后清残留脚本实例」一个用途。`run/svc.start` / `svc.end` 打点格式不变（`verify.sh` 忙闲判据继续按原口径读）。`service.sh --stop` 连带清锁。零引用的 `svc_peer_age` 删除。
- **验证**：`tools\check.ps1` 0 失败 0 警告；设备侧 `sh -n` 通过；装机后连跑两次 `service.sh`，第二次走「锁持有者仍在运行」让位、服务不受影响。
- **影响面**：`service.sh`、`lib/proc.sh`；不改业务路径与规则。

## v5.8.6 (347)：哨兵巡检漏判 ghrp，反代死了没人拉

- **现象**：`kill` ghrp 后 12 秒仍无新进程，443 无人监听；只有 ciadpi 缺失时哨兵才会动。
- **证据**：`sentinel.sh:145` 旧判据是 `[ -z "$(pidof ciadpi)" ] || ! rules_ok || return 0`；`ghrp_health_guard` 开头 `[ -n "$(pidof ghrp)" ] || return 0`——两处都把「ghrp 不存在」当成无需处理。
- **根因**：进程存活巡检只覆盖 ciadpi 与 443 规则，反代 ghrp 不在判据内；而 ghrp 正是 443 的唯一监听者，它死了报文会被 REDIRECT 到一个没人监听的端口，表现为整页打不开。
- **修法**：`revive_guard` 的 `_rv_need` 增加 `GHRP_ENABLE=1 且 pidof ghrp 为空`；`ghrp_health_guard` 的早退补注释写明「进程缺失由 revive_guard 统一判」，避免两处同时拉撞单实例锁。
- **验证**：装机后 `kill ghrp`，一个巡检分片（≤60s）内被拉起，日志出现带 `ciadpi=/ghrp=` 实参的巡检行。
- **影响面**：`sentinel.sh` 一处判据。

## v5.8.6 (347)：蜂窝出口加响应体停滞判死 + Range 续取（WiFi 路径不动）

- **现象**：手机走流量（出口 `rmnet_data2`，32 条上游全在蜂窝）时，`raw.githubusercontent.com/module.prop` 回 502 耗 27.4s、`codeload` 取一个 301 要 18.2s、`avatars.githubusercontent.com` 12s 超时（curl `rc=28`）；同一批域在 WiFi 上 0.1–0.6s 出 2xx。
- **证据**：流量出口下 `verify.sh` 51 OK / 1 FAIL（头像域超时）；同一时刻 `ss` 显示 16,314 条 TIME-WAIT、1,694 条 ESTAB 堆在蜂窝口，`ghrp.log` 有 `慢请求 codeload … 传体=1.175s` 与多段 `边缘首响应不合格`。
- **根因**：蜂窝侧对长连接静默丢包——响应体传到一半就再没有新字节，但 TCP 不发 RST，`io.Copy` 的 `Read` 一直阻塞到浏览器自己超时，前台表现为「整页转圈」。
- **修法**：`forwardResponse` 保持原签名与原 `io.Copy` 语义（WiFi/有线一行不动）；新增 `forwardResponseMobile`：用 `httptrace.GotConn` 取本次真实上游 IP，问内核路由（`ip route get <ip>`，落在 `dev rmnet*` 即蜂窝），连续 8s 无新字节判死，带 `Range: bytes=<已写>-`（有 ETag 再带 `If-Range`）续取，只认 206，同一响应最多续 3 次。出口判定按 IP 缓存 60s，纯缓存不改判定。响应头回写抽成 `copyRespHeaders` 一份共用。
- **验证**：`go vet` + arm64 交叉编译通过；`tools\check.ps1` 0 失败（含「Go 侧无 IP 字面量」「慢请求分段打点」两条判据）。
- **影响面**：`src/ghrp/main.go`、`bin/ghrp`；仅蜂窝出口启用，需整包安装生效。

## v5.8.5 (346) 返工（不升版本）：链序巡检字段错位，每轮误报「外部跳转压在本模块规则之上」

- **现象**：主日志每轮固定刷 `优先级：有外部跳转压在本模块规则之上（不动别人的规则，只报）`，而 nat OUTPUT 前两行就是本模块自己的 `uid0 RETURN` 与 `uid2000 → 1081 REDIRECT`，前面没有任何外模块跳转。
- **证据**：现场跑 `ipt_order_guard` 得 `rc=1`；把同一条 `-L OUTPUT -n --line-numbers` 输出按现有判据喂给 awk，命中行是 `1 RETURN 6 -- 0.0.0.0/0 …`——被当成「外部跳转」的正是本模块自己的 uid0 例外行。按修正判据（`$2` 比 target、行号须为数字）同一时刻零命中，`rc=0`。
- **根因**：`probe.sh` 的 `ipt_order_guard` 用 `$3` 判 target。`iptables -L -n --line-numbers` 的列序是「行号 target prot opt 源 目的」，target 在 `$2`，`$3` 恒为协议号 `6`，于是 `$3 != "REDIRECT" && $3 != "RETURN" && $3 != "ACCEPT"` 恒为真——只要 REDIRECT 前面有任何一行（本模块自己的 uid0 RETURN 就够），就判成有外部跳转。表头行 `num target prot …` 的 `$1="num"` 在 awk 里按数值算作 0，也在比较范围内。
- **修法**：判据改为 `$1 ~ /^[0-9]+$/ && $1 < lim && $2 != "REDIRECT" && $2 != "RETURN" && $2 != "ACCEPT"`，并就地写明列序，防止再被写回 `$3`。只读巡检，不动任何人的规则（§31）。
- **验证**：设备实测同一时刻 `rc=0`、零命中；重启哨兵后主日志不再出现该条。
- **影响面**：`probe.sh` 一处判据；假警报消失，真插队才有信噪比。不改规则、不改业务路径，不升版本。

## v5.8.5 (346) 返工（不升版本）：下载域恢复镜像站前缀转发（RS_MIRROR 被清空）
- **现象**：点击 GitHub 下载链接时不再跳到镜像站，下载速度回到直取水平。
- **证据**：设备上 `config.conf:36` 是 `RS_MIRROR=""`，ghrp 进程 `-mirror` 实参为空，`ghrp.log` 里镜像相关记录 0 条；而 `parseMirror` 只认 `域=镜像站`，空串解析结果就是空映射，`serveMirror` 永远不会被调用。
- **根因**：`15ce135`（2026-12-20 02:07）把 `RS_MIRROR` 清成空串、改由 ghrp 竞速直取官方边缘；同一版把 `-mirror` 的语义从「统一前缀」改成「域=镜像站」逐域映射。配置留在空串，转发就整条失效。
- **修法**：`RS_MIRROR` 按新语义写回 `release-assets.githubusercontent.com=gh-proxy.com objects.githubusercontent.com=gh-proxy.com`（`lib/ghrp.sh` 的 `tr ' ' ','` 转成 `-mirror` 要的逗号分隔）。只对这两个下载域生效，其余受管域仍直取，不把主站单点化。
- **验证**：进程实参 `-mirror release-assets.githubusercontent.com=gh-proxy.com,objects.githubusercontent.com=gh-proxy.com`；两域请求均回 `302`，`Location` 为 `https://gh-proxy.com/https://<原域>/<原路径>?<原签名>`，签名参数一字节未改。两个镜像站 `HEAD` 均 `200`。
- **影响面**：`config.conf` 一处；需重启 ghrp 生效（已热重载）。

## v5.8.5 (346) 返工（不升版本）：443 链序判据误把自身出站规则当外模块，每轮删插 165 条
- **现象**：主日志半小时 23 条 `本模块 443 规则被别的模块插队（当前链首 443 指向别处），重新插回链首`，另有 7 次 `外部跳转已降到本模块规则之后`。
- **证据**：nat OUTPUT 实际链序——第 2 行本模块 `! -d 127.0.0.0/8 --uid-owner 2000 --dport 443 -j REDIRECT --to-ports 1081`（出站进 ciadpi）、第 3 行 uid0 RETURN、第 4 行起 165 条接管规则（/28 77 条、/32 81 条、其它 7 条）。前面没有任何外模块 443 规则，链序本身是对的。
- **根因**：`sentinel.sh` 的 `prio_guard` 用 `grep -m1 -- '--dport 443'` 取链里第一条 443 规则，取到的正是本模块自己的出站规则（目的端口同为 443）；`case` 比对 `--to-ports $COVERPORT`（=443）自然不匹配 → 每轮都判「被插队」→ 对 165 条接管规则做全量 `-D` + `-I`，白抢 xtables 锁、刷满日志，重建窗口里规则短暂缺失。
- **修 1**：判据先排除 `--uid-owner 2000` 再取首条。同场对照——旧判据取到 `--to-ports 1081` 判插队，新判据取到 `--to-ports 443` 判正常。
- **修 2（§31）**：删除 `ipt_foreign_demote`。它对别人的 `-A OUTPUT -j <别人的链>` 做 `-D` 再 `-A`，等于移动别的模块建的 iptables 条目；实测对方每轮又插回来（3 小时 144 次删插、纯空转）。`ipt_order_guard` 改为只读上报，`service.sh` 的调用与 `ST_DEMOTE_GAP` 配置一并删除，`.demote.ts` 节流文件不再产生。
- **影响面**：`sentinel.sh`、`probe.sh`、`service.sh`、`config.conf`。

## v5.8.5 (346) 返工（不升版本）：ghrp 日志落点移出 /data/adb，首次轮转后永久静默的根因消除
- **现象**：`ghrp.log` 从 `2026-12-20 04:57:45` 起一字不写，而 ghrp 进程 `11:59:27` 才起——进程活着、443 在听、请求 200，日志却冻结。设备侧 `ghrp.log` 8,388,555 B（上限 8,388,608，只差 53 字节），进程 fd 列表里没有任何日志句柄，`fd 0/1/2` 全指 `/dev/null`。
- **根因（三段，设备实测逐条钉死）**：① 日志由 root 在 `demote` 之前打开，所以能写满 8MB；② 写满触发内部 `rotLog` 轮转：`Close` → `Remove(.1)` → `Rename`，三步都要目录写权限，而 `/data/adb/github-sni-bypass` 是 0711、**`/data/adb` 是 0700 root**，uid2000 连穿过都做不到 → 必然失败；③ 失败分支 `r.f=nil`，此后每次 `Write` 都重试 open、都失败、返回 `os.ErrClosed`，日志永久静默。
- **排除项（实测验伪）**：把满文件 mv 走、`touch` 一个 0 字节、`chown 2000:2000`、`chmod 600` → 请求 200 后日志仍 0 字节（与文件大小无关，是 open 失败）；再 `chcon u:object_r:shell_data_file:s0` → 仍 0 字节（不是 SELinux 文件标签，挡在 `/data/adb` 目录层）。`su -c 'touch /data/local/tmp/...' 2000` rc=0、追加写 rc=0，确认 `/data/local/tmp` 对 uid2000 可写。
- **修 1｜落点**：`GHLOG_PATH` 收到 `lib/state.sh` 作唯一真源（默认 `/data/local/tmp/ghrp.log`）；`lib/ghrp.sh` 的创建授权与 `-log` 参数都引用它；`hosts-conf.sh` 的 `pb_log_cap_open` 删掉第二份默认值。`lib/state.sh` 里「0711 是为了让 ghrp 穿过目录写 ghrp.log」这句骗人注释同步改成真实原因。
- **修 2｜轮转改原地清零**：`src/ghrp/main.go` 的 `rotLog.rotateLocked` 不再 `Close`/`Rename`/重开，改 `Truncate(0)`（只用现有可写 fd，不要目录权限）；`Write` 每行写前 `Stat` 一次，以文件真实大小为唯一判据——内部计数与真实大小脱钩时（外部守卫截断过、或别处把文件灌大），拿内部计数当闸门等于永不自查，上限直接失效（实测灌到 8,519,476 B 仍继续追加）。
- **修 3｜不留渣**：`clean.sh`、`uninstall.sh` 的 `rm -rf /data/local/tmp/ghsni-*` 通配匹配不到 `ghrp.log`，各补一行 `rm -f /data/local/tmp/ghrp.log`。
- **影响面**：`src/ghrp/main.go`、`bin/ghrp`（重编译）、`lib/state.sh`、`lib/ghrp.sh`、`hosts-conf.sh`、`clean.sh`、`uninstall.sh`、`features.md`。
- **历史**：`-uid 2000` 自 v4.3.4（`909d2c6`）起；`-log` + `ghrp.log` 自 v5.7.1(332)（`15eec3c`）起，故 v5.7.1 至 v5.8.5 全部受影响，平台在售 v5.8.2 同样有。

## v5.8.4 (345) 返工（不升版本）：证书库就地同步 + 跨命名空间自愈；火狐同走证书，透传整条拆除
- **现象与根因**：Chrome 与火狐同时报证书错误、任何站点都打不开。旧 `lib/cacert.sh` 每次装配都 `rm -rf $STORE` 再 `mv` 新目录，把别的命名空间正挂着的挂载源删掉——`mountinfo` 出现 `/adb/github-sni-bypass/ca/store//deleted`，Chrome 与 zygote 视角下 `/apex/com.android.conscrypt/cacerts` 变成 0 张空壳，全机等于没有根证书。依据 `mount_namespaces(7)` 脚注 6：挂载点在某个命名空间被 unlink 后，该命名空间里的挂载点即被移除；平台真正读的是 APEX 那条库（设备 `conscrypt.jar` 的 dex 字面量实证）。
- **修 1｜就地同步，永不换 inode**：新增 `sync_store()`，逐文件 `cmp -s` 差异后 `cp -f` 覆盖进 `$STORE`，多余文件 `rm -f`，`chmod 755` + `set_context` 沿用目录标签；`ca_install_all` 不再 umount+删源，只有首次装配才 `mv`；`install_ca` 识别 `*deleted*` 空壳挂载先 umount 再重挂。
- **修 2｜跨命名空间自愈（新增 `ca_heal_ns`）**：遍历 `/proc/*/ns/mnt` 按 `mnt:[inode]` 去重，先用 `mountinfo` 过滤（挂载根是 `*/ca/store` 直接跳过、不起子进程），对不达标的命名空间用 `nsenter -t <pid> -m` 进去 `umount` 后 `mount --bind` 现役 `$STORE` 再回读。判据是「里面有没有 `$HASH` 这张」而非「张数是否为 0」——实测 3 个命名空间是 145 张（ROM 原库、缺我们这张），按 0 张判会漏。自身命名空间跳过。入口：`service.sh` 装配后即补、`sentinel.sh` 按 `ST_CERT_EVERY` 周期补、`lib/env.sh` 统一载入。
- **修 3｜火狐也走证书**：`lib/fftrust.sh` 取回并接线（用户库 `user:` 登记、writer 对齐实测 reader 目录 `/data/misc/keychain/cacerts-added`、Fenix `pref_key_allow_third_party_cert_roots` 与各 profile `user.js` 双写、开机一次 + 周期补装）。
- **修 4｜删除并存的第二条路**：`-passaddr`/`passLoop`/`passConn`/`closeWrite`/`dialTCP`/`raceTCP`、`GHRP_PASS_PORT`/`GHRP_PASS_ENABLE`、`ff_pass_sync`/`ff_pass_purge`/`ghsni-ffpass`、UDP443 REJECT、`clean.sh`/`uninstall.sh` 的透传清理段全部删除；`bin/ghrp` 重编 7,143,584 B（与引入透传前同尺寸）。
- **验收**：`verify.sh` 恢复「用户库信任 / 火狐进程快照 / 火狐第三方根」，新增「进程命名空间」（按命名空间核有没有现役库，只看自己这层会假绿）；`features.md` 恢复对应三行；`check.local.ps1` 第 15 段回「证书巡检三件套」、第 37 段反转为「透传层不得回潮」、第 13.1 段新增跨命名空间判据，并删掉逐字重复的一段判据。
- **检查器补洞（骨架 suite 42→43）**：`tools/check.ps1` 先 `Parser` 解析私有判据再执行，语法不通过直接 FAIL 并写明「整份私有判据未执行，结论不可信」。此前 `check.local.ps1` 被写成无 BOM UTF-8、中文全崩，dot-source 只抛解析错误、`$script:fail` 不增加，检查照报 0 项失败——最坏的一种假绿。已用故意写坏的样本验证闸门会拦住。
- **设备实测**：122 个命名空间，117 个当时是 0 张空壳，全部补到 146 张（Chrome、火狐 5 个进程、zygote64、system_server 均在内）。

## v5.8.3 (344) 改动：两个下载域改为镜像站前缀直拼
- **需求**：点击官方下载链接时，只要把它改成「镜像站前缀 + 原链接」即可，不要围绕进程自己连镜像站派生一堆机制。
- **机制（只有一条）**：`serveMirror` 回 302，`Location = https://<镜像站>/https://<原域><EscapedPath>?<RawQuery>`（非 GET/HEAD 用 307 保方法）；文件由镜像站直接传给客户端，数据面不经本进程；签名参数一字节不动。
- **删掉的东西（不留旧实现）**：进程内代取、镜像站地址解析（`-mirrorip`）、系统根池装配、候选 IP 择优、`mirror-good` 记录——这些全部是为「进程要自己连镜像站」而派生的复杂度，前缀直拼后不再需要。`src/ghrp/mirror.go` 由 350 行降为 40 行，`bin/ghrp` 回到 7,143,584 B。
- **配置**：`RS_MIRROR` 两个下载域统一指向 `v4.gh-proxy.org`。
- **验证（设备 uid2000 实跑）**：直连 `release-assets.githubusercontent.com` 得 `HTTP/1.1 302 Found`，`Location: https://v4.gh-proxy.org/https://release-assets.githubusercontent.com/…`，日志 `下载域前缀转发 …`；整链（github.com → release-assets → 镜像站）带 `--resolve` 实测 `code=200 size=4181362 t=3.16s speed=1324KB/s`。`curl` 不带 `--resolve` 会停在 302，是因为 uid2000 自身无 DNS，浏览器不受影响。
- **影响面**：`src/ghrp/mirror.go`（重写）、`bin/ghrp`（重编译）、`lib/ghrp.sh`、`config.conf`、`module.prop`。## v5.8.2 (343) 修复：日志时区 / 资源域验收探针 / 双栈判据读注释 / 私有判据加载范围
- **需求**：四个"测不出来"的缺陷从根因上消除——日志时间对不上、资源域坏了照样报绿、双栈判据被一句注释骗过、模块私有判据把 selftest 夹具污染。
- **现象**：①`ghrp.log` 写 `11:5x`，设备 `date` 是 `19:5x`，差 8 小时，排错时把刚写的日志读成"没写"；②`verify.sh` 的 `camo/raw/avatars/...` 只打根路径，4xx 即判 OK，业务路径或证书坏了也绿；③`check.ps1` 对只靠 hosts `::1` 接管的模块判「IPv4 与 IPv6 成对接管」，依据是 `hint.sh` 一句注释里的 `ip6tables`；④模块 `selftest-check.ps1` 跑 39 个探针漏 1 个（「独立模块上传提醒」），骨架跑同一批 0 漏检。
- **根因**：①ghrp 用 `log.LstdFlags`（走 `time.Local`），而二进制是 `GOOS=linux` 交叉编译；Android 无 `/etc/localtime`、`/system/usr/share/zoneinfo` 只有打包 `tzdata` 单文件，Go 初始化 `time.Local` 两条来源都失败 → UTC。设备实测 `TZ=Asia/Shanghai`、`TZ=UTC-8`、`ZONEINFO=zoneinfo.zip`、`TZ` 指 tzdata 单文件四种全无效；②判据把「能握手」当「资源可用」，没有可证伪的业务路径，`curl -s` 又把证书错配（rc=60/51）和 404 一起吞成绿；③族别证据扫的是含注释的原始文本，且 `ipv6` 这种宽泛词也算 v6 证据——判据读的是文字，不是接管动作；④`check.ps1` 用 `$PSScriptRoot` 找 `check.local.ps1`，`-Root` 指夹具时仍加载本模块私有判据，夹具缺 `lib/*.sh` → 整片 FAIL → 上传提醒被 FAIL 闸门压掉 → 文案不含「未上传仓库」→ 探针漏检。
- **落地**：①`src/ghrp/main.go` 新增 `-utcoffset`（秒，-1 表示不改），`flag.Parse()` 后 `time.Local = time.FixedZone("LOCAL", *utcoffset)`；`lib/ghrp.sh` 用 `date +%z` 算偏移秒（处理负号与 `10#` 前导零）传入；②`verify.sh` 新增 `_res_path()`：raw→`/github/gitignore/main/README.md`、avatars→`/u/1?s=64`、githubassets→`/favicons/favicon.svg`；有公开路径的按 2xx/3xx 判、4xx 直接 FAIL；无公开路径的（签名 URL 型）要求 `curl rc=0` 且 404；输出带 `rc=` 与 `path=`；③骨架 `check.ps1` 第 25 段与 `verify.ps1` 同段新增 `$shCode`/`$dsCode` 剥注释，`$v6Fw`/`$dsV6` 收紧为 `ip6tables|inet6|disable_ipv6|ENABLE_V6|ip -6|::1`，豁免声明仍读原始文本；④骨架 `check.ps1` 的 `$localCheck` 改跟随 `$Root`，与本模块 `tools\check.ps1` 同步。
- **验证**：①新 `bin/ghrp`（7,143,584 B，SHA256 `505d81bb…be76`）设备实测：带 `-utcoffset 28800` 日志 `19:55:22`，不传仍 `11:55:24`；②新 `verify.sh` 设备实跑 33 域全 OK、RC=0；反向把 githubassets 探针改成真 404 的 `/__nope__` → `FAIL|http=404`、全域 FAIL、RC=1；③骨架双栈判据 5.1/pwsh7 均 exit 0，反向把副本所有 `::1` 换成 `::2` → `FAIL 这是处理流量的模块，却对 IPv6 没有任何处置`、exit 1；④selftest 骨架 39/39、模块 39/39 均 0 漏检；模块 `check.ps1` 实跑 0 失败 0 警告且私有判据在位。
- **遗留（可复现事实，非本轮引入）**：GitHub raw 对根级单段路径（如 `/__no_such_path__`）返回 `200 OK` 4 B，不能用根级路径当"不存在"探针；`su 2000` 与 `root` 访问同一 raw 路径可能落到不同边缘。
- **影响面**：`src/ghrp/main.go`、`bin/ghrp`（重编译）、`lib/ghrp.sh`、`verify.sh`、`tools/check.ps1`、`tools/verify.ps1`、骨架 `模块基线\tools\check.ps1` + `tools\verify.ps1`。未打包、未装机。
## 待发布（打包时 -Bump 至 v5.8.1 / 342）修复：bin 权限按目录派生（sysdns 装成 0644 致实时解析整条失效）+ 判据编码
- **需求**：既能查清"为什么 github.dev / github.githubassets.com 屡次 502"，也要让这类问题不再从别处冒出来。
- **现象**：设备实测 `ls -l bin/sysdns` = `-rw-r--r--`；`hint_sysdns` 第一句 `[ -x "$_hy_bin" ] || return 1` 恒假 → 实时解析全程为空；`hint-all` 33 行里没有这两域；走模块 assets 6.0s / 502，直连 200 / 2.0s。
- **根因**：①"bin 里有哪几个可执行"在三个地方各存一份——`customize.sh` 两条写死的 set_perm、`check.local.ps1` §18 写死的 ghrp/ciadpi 两个名字；新增 `bin/sysdns` 时两处都没跟着改，装成 0644。②`check.local.ps1` 无 UTF-8 BOM，Windows PowerShell 5.1 按本地代码页解码，中文判据整份静默失效：同一反向用例 5.1 报"0 项失败"，pwsh 7 才报 FAIL。
- **落地**：①`customize.sh`：`bin/*` 按目录遍历设权（`.dex` 0644、其余 0755），新增二进制无需再改这里；②`tools/check.local.ps1` §18 重写为按目录核对 + 禁止再出现逐个点名（两份清单会分叉）；③`verify.sh` 新增 §5「工具可执行」：`bin/` 下每个非 dex 文件必须带执行位；④`tools/check.local.ps1` 新增 §35：所有 `.ps1` 必须 UTF-8 BOM；给 `check.local.ps1` / `selftest-check.ps1` / `src/ghrp/build-src.ps1` / `src/helper/build-dex.ps1` 补 BOM；⑤`module.prop` 描述不再写死域名数（config 35 / hosts 33 两套口径并存会永久打架）；⑥删除从未接线的 `update.json`（停在 v5.7.9，`module.prop` 无 `updateJson=`）及打包排除项；⑦补 `tools/selftest-check.ps1` 转发器，静态检查不再报"判据没有反向回归"；⑧`build.ps1` 删掉 `Invoke-DistRetention`（"dist 只留最近 5 个"的自动清理，R31 已改为历史全保留）与其两处调用，并新增 `check.local.ps1` §36 拦"枚举 dist 旧包后删除"这一形态。
- **验证**：①设备临时 `chmod 755 bin/sysdns` 后 `hint_fast` 出 34 行，含 `github.dev 20.99.227.183;` 与 `github.githubassets.com 185.199.108.215;…`；单域 `hint_build` 产出 `github.dev` 行。②`verify.sh` 新判据反向：644 → `工具可执行|FAIL|缺执行位： sysdns`，755 → `OK 3 个二进制全部可执行`。③`check.ps1` 反向：把安装器改回逐个点名 → 5.1 与 pwsh 7 均 `1 项失败`；还原 → `0 项失败 / 0 项警告`。④`sh -n` 两个脚本 `rc=0`。⑤§36 反向：写回"枚举 zip 再删" → `build.ps1(L188→L189)` FAIL；还原 → OK。
- **遗留（未收敛）**：`github.githubassets.com` 单域构建仍可能为空——该域 4 个边缘同一时刻常只有 1 个过探针（实测 1/4），而 `hint_build` 只按本轮实测决定是否写行；它一旦从未有过行，`hint.carry` 也无从沿用。属"探活口径 vs 首行入库"的独立根因，需单独一轮，不在本次放宽判据。
- **影响面**：`customize.sh`、`verify.sh`、`module.prop`、`tools/check.local.ps1`、`tools/selftest-check.ps1`（新增）、`src/ghrp/build-src.ps1`、`src/helper/build-dex.ps1`、`build.ps1`、`update.json`（删除）。未打包、未装机。
## v5.7.2 (333) 返工（不升版本）：权威表按语义族成表（族定义 + 域归属），去掉逐域抄写与跨族串地址
- **需求**：35 个受管域的权威表重复率太高，要按域分档、每域各成一类，而不是把同一份地址抄 35 遍。
- **现象**：`meta.tab` 35 行、264 个 (域,IP) 对，去重后只有 **24 个 IP**；按「候选地址集」分档只有 4 组（21 域 / 11 域 / 2 域 / 1 域）。重复比 11:1。
- **根因**：①表是「每域一行、各抄一份」的结构，同族地址被复制 11 遍；②`metaRoles(host)` 按域名的语法大类映射角色，`.githubusercontent.com` 直接吃 `pages+git` 两组，于是 pages 组的 `.153` 被灌进内容域（内容域只认 `.133`，`.153` 必 502）；③内容域真身 `.133` 与 v6 `::154` 根本不在官方 meta 里，meta 只能靠大段×学习末位猜，猜出来的 `192.30.252.153` 这类地址同样是死位。
- **落地**：①`src/ghrp/meta.go`：新增 `metaFamily(host)`（`core`/`api`/`pages`/`content`/`assets`/`solo`）与 `familyRoles(fam)`，族只决定取哪组官方段；`candidatesMeta` 改按族取段，`content`/`assets`/`solo` 官方无精确地址时返回空（不再拿别族大段猜末位）；v6 `/128` 只归 `pages` 族。②`src/ghrp/main.go`：`-table` 输出改两段式——`F\t<族>\t<地址集>` 每族只写一次、`D\t<域>\t<族>` 每域写归属。③`lib/hint.sh`：`hint_auth_pool` 改为先建族映射再按族取地址。④`tools/check.local.ps1`：第 32 项判据改按族（`metaFamily` + 默认 `core` 分支 + `github.io`/`githubusercontent`/`api`/`github.dev` 专属分支）加两段式表与消费侧断言。⑤`features.md` 同步口径。
- **护栏（同轮补）**：`content` 族清空官方地址后，官方表里没有它的域级地址，实时解析一旦被投毒该域就是空池——于是补了「族内互借」：`hint_family_of` 取域所属族，`hint_family_borrow` 从同族其它域**本轮已过证书自证 + 双枪**的地址里借最多 3 条，`hint_build` 在本域全灭且无历史可沿用时调用；借来的地址同样过准入，不造任何地址。借用数落盘 `hint.borrow` 便于观测。单测（设备上，伪造 meta.tab + hint-all）：`raw` 从 `cloud` 借到 `185.199.110.133;185.199.111.133;`，`cloud` 排除自己返回空，未知族返回空。
- **验证**：`check.ps1` **0 项失败 / 1 项警告**（WARN 仍是「没有上传基线」）；设备上跑新 `bin/ghrp -table` 输出 5 族（`core` 8 条、`api` 8 条、`pages` 8 条含 v6 `::153`、`content`/`assets`/`solo` 空）+ 每域归属行；新 `hint_auth_pool` 按族取回同一份地址（`github.com`/`api.github.com`/`github.io` 有值，`raw.githubusercontent.com`、`github.githubassets.com` 为空即交给实时解析）。
- **影响面**：`src/ghrp/meta.go`、`src/ghrp/main.go`、`lib/hint.sh`、`tools/check.local.ps1`、`features.md`。版本保持 v5.7.2 (333)（未装机验收，不升版）；`meta.tab` 由 35 行 264 对降为 5 行族定义 + 35 行归属。

## v5.7.2 (333) 返工（不升版本）：候选「降级不剔除」排序 + 每域候选行格式修
- **需求**：①判死的候选不要剔除，只降级——又快又稳的排前面，死的排最后，其中**越早判死的越往沉**；②每轮请求重排，活过来的自己爬回前排。③（现场表格式）`hint-all` 每域必须一行「域 ip;ip;」。
- **根因**：①`sortByMs` 把 `dead` 直接丢弃，死地址永久退出候选，池越用越小（现场 `全部候选失败（1 个）` 累计 368 次）；②`resolve()` 只返回 `scan.fastList(host,3)` 的「本轮验活」3 条，死的连候选都进不去，`rankEdges` 的降级排序无从生效；③`hint_fast`/`hint_build` 拼行时把域名写在每条候选前（`_line="$_line$域 $ip;"`），一个域 4 条候选就写成 `域 ip1;域 域ip2;…`，解析方只取首条有效，其余全是废地址（实测 `avatars0`/`avatars4`/`private-user-images` 三行如此）。
- **落地**：①`src/ghrp/main.go`：`sortByMs` 新增 `deadAt`，活组按实测耗时升序、死组整组垫底且组内按判死时刻**倒序**（最近判死在前、最早判死沉底）；`rankEdges` 收集 `deadAt` 并传参；②`resolve()` 改为「live 3 条（`fastList`）+ `poolFor` 全池」去重合并，封顶 `raceN×raceWaves`=24，让判死的地址仍留在候选里只被降级；③`lib/hint.sh`：三处拼行改为「域名只写一次、放行首，IP 逐条追加」——`hint_fast` 主写入、`hint_build` 主写入、`hint_build` 的「沿用上一轮」awk（原 `printf "%s %s;", d, ip` 在循环内，同样把域名写在每条候选前）；沿用路径同时加 token 白名单（只认 `[0-9a-fA-F:.]`），防止把旧脏 token 再抄回池里。
- **验证**：`check.ps1` **0 项失败 / 1 项警告**（WARN 仍为「没有上传基线」）；`bin/ghrp` 7,143,584 B，包 38 文件 / 4071.4 KB / SHA256 `55b02915…`。真机：常驻 3 进程（`ghrp`/`ciadpi`/单 `sentinel.sh`，PID 21124 PPID=1）；`hint-all` 34 行、**0 行格式异常**；`全部候选失败（1 个）` 计数 **0**；竞速条数分布 6 条 89 次、5 条 2 次、4 条 7 次、1 条 1 次（`github.dev` 仅 seed 单条）；35 域两轮验收 **34/35 → 35/35**（首轮 `resources.github.com` 502 属瞬时，日志随后「换边缘重放成功」308/6.8s）。
- **遗留（非本轮引入）**：`gist.github.com` 系统 DNS 返回投毒值（`37.61.54.158`/`159.106.121.75`/`2001::1`），`hint_build` 判掉后该域在 `hint-all` 缺席（34 行），运行期靠 meta 次优地址仍可 302 连通；该域要修属 DNS 投毒面，不在排序口径内。
- **影响面**：`src/ghrp/main.go`、`lib/hint.sh`、`changelog.md`。版本号保持 v5.7.2 (333)。

## v5.7.2 (333) 返工（不升版本）：v4/v6 同池竞速 + 单域候选 16 → 8
- **需求**：①v4 与 v6 要「同等竞速」——不拆成两个 IP 家族各占名额；②准入顺序是「能进 GitHub（证书自证）→ 稳定 → 快慢」，不是只比快；③单域 16 条候选太宽，砍到 8。
- **根因**：①`candidatesMeta()` 先铺满 16 条 v4 才轮到 v6（两个 `return` 都在 v4 填满时提前返回），v6 永无位置——`meta.tab` 实测 v4=518 / v6=0，`meta6.cidrs` 那 6 条 `/128` 从未被使用；②`hint.sh` 选路 awk 按族别分配名额（v4 保底 1 条 + v6 上限 `HINT_V6_MAX`），族别参与排序；③`hint_fast()` 与 `hint_build()` 各有一道 `hint_v6_managed` 总开关（内核无 `ip6tables nat` 表就整族排除），准入被族别而非证书决定；④16 条里 `raw.githubusercontent.com` 只有 `185.199.108–111.153` 4 条是真身，其余 12 条是别家后端，75% 探针预算花在必死地址上。
- **落地**：①`src/ghrp/meta.go`：`metaCandCap` 16 → 8；`candidatesMeta()` 改为单池——v4 精确地址与 v6 `/128` 交错输出（`v4[0],v6[0],v4[1],v6[1]…`），族别不分配名额，总数仍受 `metaCandCap` 约束；②`lib/hint.sh`：删 `hint_v6_exit`/`hint_v6_managed` 与 `_hb_v6`/`_hf_v6` 开关，`hint_build` 与 `hint_fast` 都同轮取 A+AAAA；选路 awk 去掉 `v6max` 与 `q4` 保底队列，只按实测耗时取前 `HINT_CAND_MAX`；③`config.conf`：删除 `HINT_V6_MAX`（键退役），注释改为族别不分配名额；④`tools/check.local.ps1`：两条判据按新口径重写（同池无配额、A/AAAA 同轮且无族别总开关），新增 `HINT_V6_MAX` 残留检测。
- **装机后现场缺陷（已修）**：①`hint_fast` 里 `hint_sysdns` 输出末尾无换行，命令替换把 v6 末条与 v4 首条粘成 `…::154185.199.109.133` 这种无效地址 → 改用 `printf '%s\n---\n%s\n'` + awk 两族交错输出；②`inGitHub` 只拿 v4 段集合判归属，v6 地址必然不匹配 → 每条 v6 候选都被 `filterGitHub` 判「非官方网段」丢弃（`meta.tab` v6 恒为 0 的真因，日志 `丢弃非官方网段候选：2606:50c0:8000::153`）→ `parseMeta` 保留 v6 全量段到 `rawNets6`，`inGitHub` 按族比对（v4 对 v4 段、v6 对 v6 段）；③`HINT_CAND_MAX` 4 → 6：v6 单个 PoP 死活不一（实测 `8000::153` 200/0.76s、`8001::153` 000/8s），4 条时撞两条死 PoP 就整域 502，多留两条活边缘不设族别名额。
- **验证**：`check.ps1` **0 项失败 / 1 项警告**（WARN 为「没有上传基线」，非本轮引入）；`bin/ghrp` 重编 7,143,584 B；最终包 38 文件 / 4070.9 KB / SHA256 `ad1c818b…`。真机验收：常驻 3 进程（`ghrp`/`ciadpi`/唯一 `sentinel.sh`）；`meta.tab` 每域上限 8 条、v6 已进表；`hint-all` 里 v6 真实进池；35 域实测 **30 通 / 5 不通**，不通全为 `*.githubusercontent.com`；同刻手测 `8000::154` 301/0.66s、`8001::153` 000/8s、v4 `185.199.108.133` 000/10s、`185.199.111.133` 301/1.6s —— 属边缘 PoP 死活不一，不是判据问题。
- **影响面**：`src/ghrp/meta.go`、`lib/hint.sh`、`config.conf`、`tools/check.local.ps1`、`features.md`、`README.txt`。版本号保持 v5.7.2 (333)。

## v5.7.2 (333) 返工（不升版本）：常驻 sh 2 → 1
- **需求**：真机「进程管理」里能看到一串同名 `sh`，要求把模块常驻进程收成一个。
- **根因**：①`lib/ffwatch.sh` 是独立常驻看护（`while pidof 火狐; sleep 5`，最长 1 小时），与哨兵并存 → 常驻 sh 永远是 2 个以上；②巡检期多出来的同名 `sh` 是命令替换 `$(...)` 的瞬态子壳（busybox/mksh 子壳继承 argv，`ps` 里显示成同一脚本名），会随该轮结束退出，不是泄漏。
- **落地**：①`lib/fftrust.sh` 的 `ff_pref_watch` 改为「火狐在跑只置 `ffpref.pending` 标记，否则立即写」，新增 `ff_pref_tick` 供哨兵每轮巡检调用（标记存在且火狐已退出才补写一次）；②`sentinel.sh` 的 `tick` 末尾接管 `ff_pref_tick`；③删除 `lib/ffwatch.sh`；④`clean.sh` 对 `ffwatch.sh` 只保留历史残留清理；⑤同步 `service.sh`/`warmup.sh` 失实注释。
- **验证（真机 PKR110 / Android 14）**：全停后单次启动，稳态 **3 个进程**：`sentinel.sh`（唯一 sh）+ `ghrp` + `ciadpi`，`ffwatch` 归零；`ghrp` 监听 127.0.0.1:443 与 [::1]:443，`ciadpi` 监听 1081；日志「预热完成：35 域各撞一次，失败 0」；35 域验收 **33 通 / 2 不通**（`github.io`、`github.githubassets.com` 仍为已知 Fastly 边缘 502）。
- **影响面**：`lib/fftrust.sh`、`sentinel.sh`、`clean.sh`、`service.sh`、`lib/warmup.sh`、`config.conf`（`DOM_CORE` 同步去掉 `githubstatus.com`，否则静态检查报「分组与受管清单不一致」）。版本号保持 v5.7.2 (333)，包重打 38 文件 / 4071.1 KB / SHA256 `c7b974e3…`。

## v5.7.1 (332) 返工（不升版本）
- **需求**：彻底砍掉全部第三方解析通道（腾讯 `doh.pub`、阿里 `dns.alidns.com`、RIPE ASN、学习表），上游候选只「动态跟随系统 DNS」。
- **落地**：①新增 `src/sysdns/main.go` + `bin/sysdns`（原始 RFC1035 报文，A/AAAA，UDP 1.5s，TC 转 TCP），直接问当前活动网络的 `DnsAddresses`，绕开受管域被 hosts 劫持成 `127.0.0.1` 的回环答案；②`lib/hint.sh` 删 `doh_src_*`/`hint_doh*`/`doh_gc`，新增 `sysdns_servers`（按活动网络号取服务器、`SYSDNS_TTL=60` 缓存、换网立即重读）、`sysdns_gc`、`hint_sysdns`；③`lib/meta.sh` 删 `meta_doh`/`meta_fetch_doh`/`meta_try_ripe` 及其分支；④`config.conf` 删 6 个第三方解析键、新增 `SYSDNS_TTL=60`。
- **启动期缺陷（本轮真根因）**：`ghrp_start` 先 `cat hint-all` 再起进程，而 `hint_build` 是 36 域 × 每域最多 `HINT_POOL_MAX=10` 条的真 TLS 实测（每条 1 次 TCP + 2 次 TLS、间隔 2s、并发 `HINT_PARA=5`），实测一轮 **>5 分钟**；冷启读到空串 → `-hint ""`、`-hintfile` 不存在 → `ghrp` 以空池启动，受管域全 502 秒拒（日志「扫描表里该域暂无可用边缘」）。
- **修法**：①新增 `hint_fast()`：只按系统 DNS 直出候选（每域 ≤ `HINT_CAND_MAX` 条，不做 TLS 实测），设备实测 **11 秒出 35 域**；②`hint_get` 改为「fast 先落盘 → 后台 `hint_build` 收敛后覆盖同一份文件」；③`ghrp_start` 读到空 `hint-all` 时用 `hint_fast` 顶上再起进程；④系统 DNS 有答案时单域候选面由 `HINT_POOL_MAX` 收敛到 `HINT_CAND_MAX`；⑤`HINT_PARA` 5 → 12。
- **验证（真机 PKR110 / Android 14）**：36 域 uid2000 经本机反代实测 **33/36 首轮通过**（改前 27/36），剩余 `githubstatus.com`、`avatars3.githubusercontent.com` 重测即 301/302 通过；`github.io` 边缘抖动（502、502、第三次 301/10.7s）。静态检查 `0 失败 / 1 警告`（唯一 WARN 为「没有上传基线」，改前既有）。
- **影响面**：`src/sysdns/*`、`bin/sysdns`、`lib/hint.sh`、`lib/meta.sh`、`lib/ghrp.sh`、`service.sh`、`config.conf`、`tools/check.local.ps1`、`README.md`、`README.txt`、`features.md`。版本号保持 v5.7.1 (332)，`dist\github-sni-bypass-v5.7.1.zip` 覆盖重打（39 文件 / 4071.7 KB / SHA256 `f635eb03…`）。


- **现象（真机现场）**：模块自签 CA 登记进用户库后，系统挂出「受到不明第三方的监控」常驻通知（`pkg=android` / `tag=DevicePolicyManager` / `id=33` / `channel=SECURITY`）；同时火狐对用户库锚的枚举不稳。
- **证据（SDK35 设备逐目录对照）**：reader（`AndroidCAStore` / 无参 `TrustedCertificateStore` 构造）实测只枚举 `/data/misc/keychain/cacerts-added`；上一版 writer 写到 `/data/misc/user/0/cacerts-added` 那份 reader 扫不到（`present=0`）；把同一张 `ca.crt`（PEM 680B）拷进 legacy 目录并 `chown 1000:1000` / `chmod 644` / 沿用目录 `keychain_data_file` 标签后，helper `present=1 alias=user:ab6d7867.0 roots=1`。
- **根因（writer 与 reader 目录不一致）**：`CertHelper` 的 writer（反射三参构造器）显式传 per-user 目录，reader（无参构造 + `AndroidCAStore`）走 Conscrypt 默认用户库根 `/data/misc/keychain`；登记落进了 reader 不扫的目录，等于用户库条目对枚举方不存在。
- **修法（方向 B：writer 对齐 reader 实测枚举目录，把条目写成正规产物）**：①`src/helper/CertHelper.java` 的 `USER_ADDED` / `USER_REMOVED` 常量改到 `/data/misc/keychain/...`；②`lib/fftrust.sh` 的 `ff_ca_dirs` 枚举 legacy 目录，补写轨落 legacy，新增 `ff_ca_purge_peruser` 只清上一版留在 per-user 镜像目录的游离残留（不作写入目标）；③`lib/cacert.sh` `clear_removed` 改为 legacy 优先 + per-user 残留兜底；④`tools/check.local.ps1` 第 15 段断言反转：writer 必须在 legacy、per-user 路径只允许出现在 `rm -f` 清理行；⑤`config.conf` / `features.md` 口径同步；`bin/cert-helper.dex` 已按源码重编。
- **验证（装机复核项，尚未回填）**：helper `present=1 alias=user:ab6d7867.0`；火狐重启后 `cert9.db` 导入该锚、受管域 TLS 不再 unknown CA。**说明**：用户库存在 CA 时系统常驻告警属标准行为，方向 B 只保证用户库条目正规可枚举，不承诺该通知一定撤掉；通知触发点（扫目录文件 vs 扫 KeyChain 登记册）仍待框架层定位。
- **影响面**：`src/helper/CertHelper.java`、`bin/cert-helper.dex`（重编）、`lib/fftrust.sh`、`lib/cacert.sh`、`tools/check.local.ps1`、`config.conf`、`features.md`、`changelog.md`。系统库 bind 轨、nat 分流、ghrp 二进制、hint 选路、常驻进程数均未动。**回退锚点**：`dist/github-sni-bypass-v5.6.9.zip`。

## v5.7.2 (333)
- **现象**：v5.7.1 动态验收里 `cloud.githubusercontent.com` 与 `viewscreen.githubusercontent.com` 恒回 GitHub Pages 的 `404 Site not found`，判 FAIL。
- **证据（uid0 与 uid2000 同轮对照）**：uid0 直连 `viewscreen` 得 `404 / "404 page not found"`（0.97s，`140.82.114.21`，是该前端的正常答案）、`cloud` 得 `403 / AccessDenied`（7.9s，`185.199.110.133`，S3 桶前端的正常答案）；uid2000 走模块时 `viewscreen` 偶回 301、`cloud` 恒回 Pages 404 页——同一条链路把两个「S3/纯文本 404 前端」接到了 Pages 边上。
- **根因**：`HINT_ASSET_EDGE_DOMAINS` 只管 release-assets / objects 两域，`cloud` 与 `viewscreen` 仍走默认选路：解析取交集、自有段被抬成优先组，结果是 Pages 边（`185.199.x.153` 族）先入池并抢跑，而这两域的真前端在 `140.82.x` 与 `185.199.x.133` 族。
- **修法**：`lib/hint.sh` 的 `HINT_ASSET_EDGE_DOMAINS` 默认清单由 2 域扩到 4 域（加 `cloud.githubusercontent.com`、`viewscreen.githubusercontent.com`），沿用现成三件——两源并集解析、3xx 跨域一律判坏、候选不抬自有段。作用域仍是域级，其余 32 域选路一行未改。
- **验证**：设备热验（push `lib/hint.sh` + 重建 hint 池）后 `cloud` / `viewscreen` 各探 3 次全为 `301`（0.10~0.15s），不再出现 Pages 404 页；`sh -n` 通过。
- **回滚计划（§3.5）**：**触发条件**——升级后火狐 unknown CA、受管域大面积 `http=000`、release 资产 404 复现；**回滚步骤**——装回 `dist/github-sni-bypass-v5.6.8.zip` 并跑 `verify.ps1` 确认回到可用；**恢复时间目标**——10 分钟内。
- **影响面**：`lib/hint.sh`、`changelog.md`、`update.json`。

## v5.7.1 (332)
- **现象（真机自检假红）**：v5.7.0 装机后跑自带验收，`全域连通` 报 `连通 release-assets.githubusercontent.com：http=000`、`连通 objects.githubusercontent.com：http=000`，另有 `进程 sentinel.sh：实例数 0（应为 1）`；同一轮复测失败项每次都不同（8 → 7 → 5 → 6 项）。
- **证据**：①`grep -nE "release-assets|objects.githubusercontent" /system/etc/hosts` 无任何命中——两域确实已按 `RS_HOSTS_SKIP` 不落 hosts；②`su 2000 -c curl https://<两域>/` 实测 `404/000` 交替（`release-assets` 一次 404 2.92s、一次 000 3.26s；`objects` 两次 000 3.24s）；③`api.github.com` 走模块 403（0.06s 本地秒回），`su -c` 直连 200（`20.205.243.168` 0.42s）；④热重启 ghrp 重建 hint 池后，`api` 三次全 200——属池陈旧，不是代码回归；⑤进程项假红来自热重启时用相对路径（`sh sentinel.sh`）拉起哨兵，命令行不含模块路径，验收按模块路径匹配不到。
- **根因**：`verify.sh` 的 `全域连通` 仍是「主域必须 2xx/3xx，主域 4xx/5xx/000 判 FAIL」的老判据；而 `RS_HOSTS_SKIP` 已把这两域改成「系统 DNS 真实边缘 → nat 重定向 → ghrp 拿原目的直连」，根路径能不能出结果由该边缘自己决定，同一条 000/404 不再是模块回归。检测套件没跟上功能变化（执行者约束 §27）。
- **修法**：`verify.sh` 的 `全域连通` 段新增 `_skip`（从 `config.conf` 读 `RS_HOSTS_SKIP`）：命中且本轮不是 2xx/3xx/404 时，判 **提示** 并附实测码与口径说明，不计 FAIL；汇总行同步写出「N 域只作提示」。判据本体未放宽——其余 34 域仍是主域必须 2xx/3xx、资源域 4xx 要看 `Site not found`。
- **验证**：改后重跑 `verify.ps1`，`全域连通` 由 FAIL 转 OK（两域以提示列出）；其余 34 域结论不变。
- **回滚计划（§3.5）**：**触发条件**——升级后火狐 unknown CA、受管域大面积 `http=000`、release 资产从"能下"退化成 404 页；**回滚步骤**——装回 `dist/github-sni-bypass-v5.6.8.zip`，再跑 `verify.ps1` 确认回到可用；**恢复时间目标**——10 分钟内。
- **影响面**：`verify.sh`、`changelog.md`、`update.json`。

## v5.6.9 重编记录（旧·未落地；versionCode 331 编号已由顶部 v5.7.0 方向 B 新包占用）
- **版本进位**：v5.6.9（330）的内容按打包进位重编为 v5.7.0（331），功能与包级比对结论同下面 v5.6.9 一条，不重复叙述。
- **修法补全（本版新增，v5.6.9 段未覆盖）**：`sentinel.sh` 的 `hosts_guard` 原按 36 域 ×2 = 72 行判，实际只落 68 行 → 日志每 60 秒刷 `ERROR 落地守护：重跑后仍只有 68 行（应为 72）`。现改为与 `resolve.sh` 同一套 `rs_skip_dom` 扣除口径（`hosts_guard` 开头 `. "$MODDIR/resolve.sh"` 取 `rs_count_emit` / `rs_skip_dom`），期望值 68 行。
- **验证**：设备 mksh `sh -n` 三个脚本（`resolve.sh`、`sentinel.sh`、`verify.sh`）通过；静态 `check.ps1` 结果见发布记录；装机后哨兵不再刷上面的 ERROR。
- **回滚计划（上传前写死，R §3.5）**：**触发条件**——装机重启后火狐打开 GitHub 出现 unknown CA、受管域大面积 `http=000`、或 release 资产从"能下、慢"退化成 404 页；**回滚步骤**——装回 `dist/github-sni-bypass-v5.6.8.zip`（34 域现役锚点，SHA256 `87371ea7…bd126`），再跑一遍 `verify.ps1` 确认回到"34 域通 + 两资产域按旧口径"；**恢复时间目标**——发现问题后 10 分钟内回到可用状态。
- **影响面**：`sentinel.sh`、`changelog.md`、`update.json`、`README.md`。

## v5.6.9 (330)
- **现象（真机现场）**：5.6.8 基线上火狐点 release 资产落到 404；回退 v5.6.4 后用户实测能下、只是慢。本次在 5.6.8 源码上重做，只盯 `release-assets.githubusercontent.com` / `objects.githubusercontent.com` 两个资产回源域，其余 34 域选路一行未改。
- **证据（设备逐跳实测）**：uid0 直连 release 下载链回 302 跳签名资产域；uid2000 走模块得 404（9 字节 `404: Not Found`），签名票据被剥成 `github.com`，主站无此资源；ghrp.log 里两域候选混入官方 meta web/git 组的 Azure AFD 段（20./4.237./20.87./20.207. 族），对资产 host 回跨域 301 弹回 github.com。
- **根因（hosts 抹掉目的地址，把 ghrp 逼进它唯一会选错的那一步）**：不写 hosts 时系统 DNS 取真实边缘，连接带原始目的地址进反代；写 hosts 后目的地址被抹成 `127.0.0.1`，ghrp 只能在自身候选池自选上游，候选面混入 AFD 假活口，于是 302→301→404。
- **修法（域级排除，两域仍留在 `GHRP_DOMAINS` 反代名单，nat 段规则照常覆盖、流量照样进模块过 ghrp；只是渲染 hosts 时跳过）**：①`config.conf` 新增 `RS_HOSTS_SKIP`，口径写明“仍受管、仍走 nat 重定向、只是不写 hosts”；②`resolve.sh` 抽 `rs_skip_host()`，`rs_ghrp_emit` 跳过两域，`rs_render` 空表守卫改为按**扣除后**域数 ×2 计（否则 68 行会被判成渲染失败而整表不落地）；③`verify.sh` 第 6 段（hosts 逐域核对）、第 7 段（全域连通，两域只作提示不计 FAIL）、第 12 段（标记块行数）同步排除；④`sentinel.sh` `hosts_guard` 期望行数改同一套扣除口径。
- **验证**：Git bash `sh -n` 三脚本 0 错；`check.ps1` 0 失败 / 2 警告；回读包内 `resolve.sh`/`verify.sh`/`sentinel.sh`/`config.conf`/`module.prop` 与磁盘 md5 全一致；未动 ghrp 二进制、nat 规则、证书链、hint 选路与常驻进程数。**回退锚点**：`dist/github-sni-bypass-v5.6.8.zip`（现役锚点）。
- **影响面**：`config.conf`、`resolve.sh`、`verify.sh`、`sentinel.sh`、`features.md`、`changelog.md`。

## v5.6.8 (329)
- **现象（真机现场）**：火狐点 release 资产（`dioedh/DirectFirst` v5.2.3 的 `autoegress-v5.2.3.zip`）仍是 **404 页**；v5.6.7 的弱域 3 枪没有解决，因为本轮池里根本没有能用的边。
- **证据（设备端逐跳实测，root 直连口径 = uid0 不被 nat 重定向，与 ghrp 出站同族）**：完整跳转链是 **302 → 301 → 404**——首跳 `github.com/.../releases/download/...` 回 302 指向 `release-assets.githubusercontent.com/github-production-release-asset/…`（签名票正确未被改写）；第二跳该域回 **301，Location 指回 `github.com/github-production-release-asset/…`**；第三跳主站对该路径回 **404**（前台看到的就是这一页）。同一张签名票逐边实测：`185.199.108/109/110.133` 全 12s 超时（000）、`185.199.111.133` **206 / 1024 字节 / 3.03s（真出体）**、`20.87.245.0` 与 `20.205.243.166` 均 **301 → github.com（假活口）**、`20.207.73.81` **400**。普通 DoH（doh.pub）对该域给的是 `185.199.109.133`（正好是死位），而模块池里拿到的是 Azure 段四条。
- **根因（三处叠加，全在 shell 选路层）**：①**解析面**——`hint_doh` 默认取两源交集，交集为空时只回退第一源的 2 条记录；这两条恰好都是死位，第四位（真正活着的 `.111.133`）从未进候选。②**判据面**——`hint_tls_once` 接受 2xx/3xx/4xx，AFD 段那种「301 跨域弹回 github.com」被判成通，而且它 0.3s 最快，竞速必然排第一 → 必然 404。③**排序面**——`hint_balance` 把自有段（20./140.82.）抬成优先组并先输出，Azure 段占满 `HINT_POOL_MAX` 槽位，Fastly 位连探针机会都轮不到。既不是「边缘活不活」，也不是阈值松紧；是数据源 + 判据 + 排序三处都指向了错的那一族。
- **修法（域级限定，只作用于 `release-assets.githubusercontent.com` / `objects.githubusercontent.com`，其余 34 域代码路径一行未改）**：新增 `HINT_ASSET_EDGE_DOMAINS`（默认就是这两个域），三处各接一个开关——①`hint_doh` 增第三参 `union`：这两域取两源**并集**（最多 4 条），把 `185.199.x.133` 全谱铺进候选；②`hint_tls_once` 的 `-w` 增 `%{redirect_url}`，对这两域**3xx 的 Location 主机必须仍是本域**，跨域跳走一律出局（2xx/206 与 4xx 不受影响，Fastly 根路径正常回 206/404）；③`hint_balance` 增参 `noorigin`：这两域**不把自有段抬成优先组**，按 /24 正常轮转，Fastly 位不再被截断。判据本体（本轮真连 + 证书自证）未放宽；未动 `verifyEdgeFirstResponse` / `edgeVerifyTo`、未动 nat 与出站通道、未动 ghrp 二进制。
- **检索记录（§3.3）**：对标 FastGithub（`dotnetcore/FastGithub`，DNS 拦截 + 扫描线判活）——其选路层同样不做「首响应码族一刀切」，而是按域分类判活；本次沿用其「域级判据」思路，落点在解析来源与 3xx 归属，而非放宽耗时阈值。另：GitHub 官方 `api.github.com/meta` 的 `pages` 组只有 `185.199.108~111.153` 十个 `/32`，**不含 `.133`**，所以 `.133` 只能来自 DoH，必须保证 DoH 的并集能覆盖到它。
- **影响面**：`lib/hint.sh`（`HINT_ASSET_EDGE_DOMAINS` / `hint_doh` union / `hint_tls_once` 跨域 3xx 判坏 / `hint_balance` noorigin）、`features.md`、`changelog.md`。域名清单、证书链、nat 分流规则、ghrp 二进制、常驻进程数均未动。**回退锚点**：`dist/github-sni-bypass-v5.6.8.zip`（SHA256 `87371ea7…`），`push + 解压覆盖 + service.sh --restart` 秒级回退。

## v5.6.7 (328)
- **现象（真机现场）**：火狐点 release 资产下载跳 GitHub 404；`ghrp.log` 里 `release-assets` / `objects` 上游全部候选失败、换边缘重放失败 → 502。
- **证据**：池内候选全是 Azure 自有段（20.207.73.81、4.228.31.144、4.237.22.36、20.205.243.161、20.87.245.0），回 301/400，不服务对象下载；唯一活口 `20.87.245.0` 回 301、size=0。DoH 权威解析 `release-assets` / `objects` 为 Fastly `185.199.108/109/110/111.133`；本机直拨实测 `.111.133` 一枪 404/2.21s（对象存储根路径正常答案）、一枪 3s 超时，间歇可用。
- **根因**：本机到 Fastly `.133` 裸连间歇抖动；shell 选路层「两枪都过」口径把一枪慢/超时的活口剔出池并写 60s 负缓存，池内只剩不服务对象下载的 Azure 段。其余 34 域现状正常，本次只动资产下载族。
- **修法（复用既有弱稳定域机制，不新增判据）**：把 `release-assets.githubusercontent.com` / `objects.githubusercontent.com` 纳入 `HINT_WEAK_DOMAINS`（gist 为历史先例），与 gist 同口径 3 枪任一过即入池；判据本身不变——仍是本轮真连、证书自证、2xx/3xx/4xx。`hint_score` 的 case 单模式改为 for 遍历匹配，以支持多域列表。未动 ghrp 侧 verify 预算、未动出站通道、未动其余域判据。
- **检索记录（§3.3）**：对标 FastGithub（DNS 拦截架构，浏览器拿真实 IP 直连，反代只在握手层接管），其选路层不做首响应码/耗时淘汰；本模块受管域钉回环必须自选 IP，故沿用既有弱域多枪口径适配间歇边缘。
- **影响面**：`lib/hint.sh`、`tools/check.ps1`、`tools/verify.ps1`（套件同步 35→36 / 25→26）。域名清单、证书链、分流规则、ghrp 二进制、出站链路均未动。

## v5.6.6 (327)
- **现象（真机现场）**：Chrome 点资产下载加载不出来。取证：`/system/etc/hosts` 停系统基线，`rs-hosts` 76 行（36 域 × 双栈）完整但 bind 缺失（inode 不一致、`mount` 无 hosts 项）；日志 13:54:34 / 13:55:43 / 13:58:11 三轮 `ghrp 未在 20s 内双栈监听 443，本轮不渲染、不接管`。ghrp 双栈实际在听，手动一轮 `resolve.sh sync` rc=0 成功落地。
- **根因（就绪判据双轨、live 侧依赖 netstat 列解析）**：`resolve.sh` 的 `rs_ghrp_live` 与 `lib/ghrp.sh` 启动存活复核都走 toybox `netstat -tln` 输出列解析；toybox 对 IPv4-mapped / IPv6 地址按列宽截断，高连接表（上百条 TIME_WAIT）下回环监听行可能错列漏读。启动竞态窗口 ghrp v6 后绑叠加判据漏读，20s 等待误判超时提前退出，`rs_bind` 没执行；哨兵 60s 周期重跑又重新走 20s 等待，判据再漏读则 hosts 持续空窗。`verify.sh` 第 10 段早已改用 `/proc/net` 双判据，两条实现口径不一致（§7 单一真源）。
- **修法（改在判据实现本身，不放宽阈值）**：①`rs_ghrp_live` 改为直接读 `/proc/net/tcp` 与 `/proc/net/tcp6`，匹配回环 443（v4 `0100007F:01BB`、v6 `0000…0001000000:01BB`，state 0A=LISTEN），与 `verify.sh` 第 10 段同一口径；②`lib/ghrp.sh` 抽本地 `_ghrp_v4_live`，同 `/proc` 口径替换等待循环与存活复核两处 netstat v4 grep（v6 绑失败 Go 侧直接 fatal，进程活着即双栈）；③`tools/check.local.ps1` 第 30 段断言同步为 `/proc/net/tcp`+`tcp6` 双判据在位，并禁长回 netstat tcp6 解析旧实现。
- **检索记录（§3.3）**：`/proc/net/tcp` 是内核套接字表标准读法（kernel.org `proc_net_tcp.rst`、OWASP MASTG-TECH-0028，state 0A=LISTEN）；toybox/busybox netstat 历史上有多个 IPv6 列宽/格式修复提交，列对齐解析易碎。无可直接搬的仓库实现，结论：借鉴重写，对齐本仓 `verify.sh` 现成 `/proc` 口径。
- **骨架同步与 R33**：`tools/check.ps1` / `tools/verify.ps1` 经 `sync-to-module.ps1` 对齐骨架（套件 30→35 / 25→26）；新判据 R33 要求含 `mkdir` 的脚本显式 `umask 022`，`service.sh` / `post-fs-data.sh` / `fallback.sh` 在 MODDIR 兜底后补 `umask 022`（不靠调用方默认 umask，避免 adb/su 侧 000 建成 777/666）。
- **验证**：`check.ps1` 0 项失败（仅剩「版本未上传」红线警告，待指令）；装机后跑 `verify.sh` 全量 36 域验收。
- **影响面**：`resolve.sh`、`lib/ghrp.sh`、`tools/check.local.ps1`、`service.sh`、`post-fs-data.sh`、`fallback.sh`、`tools/check.ps1`、`tools/verify.ps1`、`changelog.md`。选路、证书链、分流规则、36 域清单均未动。

## v5.6.5 (326)
- **根因（常驻通知）**：通知「已安装证书授权服务／受到不明第三方的监控」（channel=SECURITY，不可普通清除）。手动在「设置→安全」里装 CA 只进 per-user 用户库，不弹该通知；模块相对手动安装多写了一条 legacy 全局库（旧版 Conscrypt 路径），helper 登记与 shell 拷贝两处都落它。
- **修法**：用户库口径改成与手动安装一致，只写 per-user 目录：①`CertHelper.java` 的 `USER_ADDED/USER_REMOVED` 由 legacy 全局库改为 per-user 0 目录；②`fftrust.sh` 的 `ff_ca_dirs` 枚举去掉 legacy 目录，hash 回退、巡检、补装与日志口径同步；③`uninstall.sh` 保留 legacy 兜底清扫（清旧版本残留），另补 per-user 清理；④静态断言改为「必须含 per-user、不得再含 legacy 写入」。
- **未动**：系统库 bind 轨、火狐 prefs/user.js 开关轨、36 域 hosts 接管与选路逻辑均未改；直写火狐 cert9.db 方案仍挂起不做。
- **验证（待装机真重启复核）**：本地 dex 重编 9260B，字符串扫描 legacy 路径 0 处、per-user added/removed 各 1 处；`check.ps1` 0 项失败。装机后需真重启一次清掉栏内现存通知，再看通知是否复现、火狐/Chrome 受管域是否仍信任。
- **影响面**：`src/helper/CertHelper.java`、`bin/cert-helper.dex`、`lib/fftrust.sh`、`uninstall.sh`、`tools/check.local.ps1`、`service.sh`、`sentinel.sh`、`config.conf`、`features.md`、`changelog.md`。

## v5.6.2 (323)
- **根因（实测复现）**：`service.sh --stop` 里一个 `tr` 以 100% CPU 空转 12 分钟不退出，`/proc/<pid>/fd/0` 指向早已消失的 `/proc/17249/cmdline`，`stat` 显示 `utime=17327 / stime=43012`（时间几乎全在内核态，就是 `read()` 反复重试）。成因是 `[ -r "$_pcf" ] || continue` + `tr '\0' ' ' < "$_pcf"` 的 TOCTOU：检查通过时进程还在，真正 `read()` 时进程已退出，`read()` 返回 `ESRCH`，toybox 的 `tr` 把 read 错误当可重试，无限循环。
- **修法**：`lib/proc.sh` 新增唯一读取入口 `proc_args`（只打开一次 `exec 3<`；有 `timeout` 就用 `timeout 1 tr <&3` 包裹，没有就 `head -c 16384 <&3 | tr`，EOF/EPIPE 必达）与 `proc_alive`（只读 `/proc/<pid>/stat` 的状态字段，僵尸/消失一律判死）。全部调用点收口：`service.sh` 停机段、`lib/proc.sh` 的 `svc_pids`、`action.sh` 哨兵存活判断、`fallback.sh` 锁持有者判活；`clean.sh` 按“模块目录被删后仍要能跑”的设计不 source 共享库，内联同口径的 `cargs`（有界读），注释注明改口径须同步 `lib/proc.sh`。
- **实测**：设备上死 pid 连续 5 次读取 **7ms** 完成（旧写法挂死 12 分钟）；20 轮“起 0.05s 即退的进程、立刻读其 cmdline”的竞态窗口共 **392ms**；`proc_alive` 自检 self=0 / dead=1 / 非数字=1。中途修掉一处噪音缺陷：`exec 3<` 打不开时 shell 自己会打 `can't open .../cmdline`，`2>/dev/null` 必须挂在整段子 shell 外层才屏蔽得住。
- **静态判据**：`tools/check.local.ps1` 新增第 33 项——任何 `.sh` 里出现 `tr '\0' ' ' < ` 且同行为 `/proc/` 路径即 FAIL，同时反向校验 `proc_args/proc_alive/cargs` 封装在位，防止回退。
- **第一次改完引入的性能回退（已修）**：`proc_args` 每调一次 fork 4 个进程，全量扫本机 1069 个进程从 16s 涨到 48s（`--stop` 变慢一倍）。修法两处：①载入时解析一次 `timeout` 路径存 `PROC_ARGS_TO_BIN`，不再每次 `command -v`；②新增 `proc_comm` / `proc_sh_like`，用内建 `read`（零 fork）先按 comm 预筛，只对 shell 类进程读 cmdline。中途踩坑留档：`proc_sh_like` 里若用 `_pl=$(proc_comm "$1")` 又变成每进程一次 fork，实测预筛仍要 9s，改成函数内直接 `read` 后降到 0s。
- **实测（v5.6.1）**：`service.sh --stop` 48s → 22s → **4~6s**（1069 进程），`start` 25s（含上游解析），全程无 `tr` 残留；装机 `deploy.ps1` 1.63s 热激活。
- **影响面**：`lib/proc.sh`、`service.sh`、`action.sh`、`fallback.sh`、`clean.sh`、`tools/check.local.ps1`、`module.prop`、`changelog.md`。域名清单、证书链、hosts 落地、选路逻辑均未动。

## v5.4.3 (304)
- **结构性重构（对标 FastGithub，真源 shiftwinting/FastGithub master）**：把「选路判定发生在请求期」改成「判定全在后台、请求侧只查表」。新增 `src/ghrp/scanner.go`，逐项搬它的四个源文件：`GithubContext`→`scanCtx`、`GithubContextCollection.FindFastAddress`→`scanIndex.findFastAddress`（同规则：先用上次的 IP，失效才取该域可用集里 Elapsed 最小）、`PortScan→HttpsScan→ScanElapsed` 三段管道、`ScanAllInterval=2h / ScanResultInterval=1min` 双周期。判据常量原样照搬：**443 端口 1s、HTTPS+TLS 首响应 5s、结果复扫只复扫已可用集合**。
- **根因**：`resolve()` 每次请求现场铺 12~36 条模板 IP，`dialUpstream` 竞速每波 6 条×3s、胜出再验 2s、坏边缘还要 `replayOut` 3 次×5s，最坏 12.0s——**试错成本被算进了浏览器等待时间**。FastGithub 把这份成本全放后台，请求时只剩一次查表，所以它不会因为「试错」挂十几秒。
- **请求路径改法**：`resolve()` 拆成两件事——`resolve()` 只查扫描表（每域最多取 3 条按耗时升序），`poolFor()` 保留候选池但**只允许扫描层与冷启动引导期调用**；扫过的域若一条可用都没有，直接秒级失败并 `kickScan` 唤醒后台补扫（30s 防抖），绝不回退成 36 条盲试。
- **权威 IP（meta.go）**：照 `GithubOptions.MetaUri` 用 gitee 镜像的 `meta.json`（国内可达；`api.github.com/meta` 在本网络不可达且自己也要走反代，先有鸡先有蛋），24h 拉一次、落盘 `/data/local/tmp/ghsni-meta.json`，把 `web/api/git/pages/packages/hooks/importer/actions/dependabot` 解析成 CIDR 集，候选 IP **必须落在官方网段内**才进池——这条是「36 域是不是权威 IP」的硬判据。保留不变量：**归属过滤不得制造空池**（整池都不在网段时保留原池并记日志）。
- **身份判据**：`HttpsScanMiddleware` 用 `Server: GitHub.com` 确认「边缘确实在服务 GitHub」，本模块硬校验仍是 TLS（RootCAs + SNI=front），`Server` 做软校验：为空不判，明确是别家服务端才判死。
- **明确不搬的两条**：① DNS 拦截带来的「任意子域覆盖」——要劫 53 且只能全局劫（Android 应用 DNS 由 netd 代发，按 uid 抓不到火狐），会与 mosdns 抢 53，且此方案此前已被否决；② 失败回落直连——hosts 已把域指到 127.0.0.1，回落直连就是拿真 SNI 打真 IP，本网络这条链路正是被阻断的那个，回落等于送回去撞墙。
- **验证**：`bin\ghrp` 7143584B / `981884b0…`，二进制内特征串 `ghrp-meta`、`gitee.com/jiulang/fast-github`、`丢弃非官方网段候选`、`ghrp-scan` 全部命中；`check.ps1` 通过。中途失败留档：`meta.go:24 "sync" imported and not used`（删 `metaState` 后成死导入，已删）、`go vet` 卡死 10 分钟（终止改直接 `go build` 取错误原文）。
- **影响面**：`src/ghrp/scanner.go`（新增）、`src/ghrp/meta.go`（新增）、`src/ghrp/main.go`（`resolve/poolFor` 拆分、扫描层字段与两条后台扫描线、空表秒级失败）、`bin/ghrp`、`changelog.md`、`update.json`。清单、证书链、hosts 落地与入口形态未动。
## v5.4.2 (303)
- **现场**：36 域验收里 `githubapp.com`、`github.dev` 恒 `http=000 12.003s`，`private-user-images.githubusercontent.com` `404 10.733s`，`objects` `10.7s`、`avatars2` `5.7s`——就是你看到的“进主页后子域、发布页、套餐页一直转圈十几秒”。
- **根因**：选边分两段且第二段太晚。`raceUpstream`（`main.go:1423` 起）的胜出判据只有 **TLS 握手成功**，谁先握上谁进 `p.setPref` 并返回连接；直到真正发请求撞上 `ResponseHeaderTimeout: 5 * time.Second`（`main.go:1584`），才由 `isBadEdge` 判出坏边缘、再“换边缘重放”最多 3 次。于是 **5s × 2~3 次 = 10~12s**，正好对上 `12.003s`。而“握得上但不服务这个前端”的边缘是主流：`185.199.108.133` 对 `objects` 握手 233ms 后一个字节不回、`185.199.108.154` 对 `favicons` 回 500。
- **修法（校验前移到选路当场）**：新增 `edgeVerifyTo = 2 * time.Second` 与 `verifyEdgeFirstResponse`——竞速胜出后立刻用一条独立短连接（出站路径与竞速一致：`directHost` 先直连、失败回落 SOCKS）发 `GET /`，**只协商 http/1.1**（出站 ALPN 是 `h2,http/1.1`，协商到 h2 会把明文请求读成乱码），只读状态行不读正文；判据与请求期 `isBadEdge` 对齐：`badEdgeStatus`（400/405/501）判坏、严格主域根路径 4xx 判坏，其余 2xx/3xx 与资源域 404 放行。不合格就 `markEdgeDead(host, ip)` 落盘并 `continue` 进下一波竞速，坏边缘**不再进连接池**，首屏不为它等十秒。
- **为什么不是“把 ResponseHeaderTimeout 调小”**：那只是把 5s 变 2s，10~12s 变成 4~5s，边缘仍是坏的、仍要重放；选路判据不修，慢的来源一直在。
- **验证**：`go tool nm` 无输出（二进制剥了符号），改用字符串特征核对——本地新 `bin\ghrp` 含 `ghrp-verify`=True，设备上旧版=`0`，证明校验真的进了包；`check.ps1` → `0 项失败, 1 项警告`。
- **影响面**：`src/ghrp/main.go` + `bin/ghrp`（必须重编）、`changelog.md`、`update.json`。清单、证书链、hosts 落地与入口形态未动。

## v5.4.1 (302)
- **现象（真机现场，23:49 之后）**：用户改说「主站也慢得一批」「核心域也一样」。取证结果比域数量严重：`/system/etc/hosts` 的标记段是空的（`# >>> ghsni resolve >>>` 紧跟 `# <<< ghsni resolve <<<`），`/data/adb/ghsni/rs-hosts` 只有 4 行、`grep -c github.com` = **0**，`mount` 显示 `/system/etc/hosts` 就是系统分区 dm-69 本体（bind 没在）。同轮日志：`23:50:48 上游巡检：控制面 5 域不通（连续第 1 轮）` + 13 个资源域全不通。也就是说火狐的 GitHub 流量一条都没进反代，全走直连/ciadpi。
- **根因（空表接管）**：`resolve.sh` 的 `rs_render` 在 `rs_ghrp_live` 为假时走「保持系统基线、本轮不接管」分支，但它**照样把标记块写进产物并 bind 上去**——标记块里一行反代都没有。而 service 是先起 ciadpi/规则、再起 ghrp，ghrp 建 CA、绑双栈、载 hint 都要时间，render 抢在前面跑完就是一次「空表接管」，此后没有任何路径会重渲染，模块变成挂了个壳。
- **修法一（等就绪 + 空表绝不落地）**：新增 `rs_wait_live`（上限 `config.conf` 的 `RS_LIVE_WAIT=20` 秒，逐秒轮询 v4/v6 双栈监听）；`rs_render` 先等就绪，等不到直接 `return 1` 不落地；渲染完按「受管域 N 个 ⇒ 标记块内必须 2N 行（v4+v6）」用 `rs_count_emit` 点数，少于 2N 就删产物、不切换。
- **修法二（bind 后回读）**：`rs_sync` 在 `rs_bind` 之后回读 `/system/etc/hosts` 的标记块行数，少于 2N 记 `ERROR 挂载点回读只有 N 行` 并返回失败——bind 成功不等于内容对，挂错文件/被别的模块占住都要在这里抓出来。
- **修法三（哨兵自愈）**：`sentinel.sh` 的控制面不通分支里补一条：若 `/system/etc/hosts` 的反代行为 0，记日志并后台重跑 `resolve.sh sync`（空表下换池、热重启 ghrp 都救不回，必须先修解析层）。
- **修法四（证书装配被 `-domains` 打死）**：`cacert.sh:156` 装配系统证书库时调 `ghrp -init -ca <dir>`，而 v5.3.1 把 `-domains` 改成全局必需参数，于是每次 `-init` 都 `FATAL 缺少 -domains` 直接退出，系统库一张证书都没装进去（`ghrp-ca.log` 从 23:18 起一路 `ERROR 取不到证书库文件名`）。前台后果比 hosts 空表更硬：`/system/etc/security/cacerts/ab6d7867.0` 根本不存在，火狐对 36 个受管域的 TLS 全部当场失败（真机验收 36 条全是 `http=000 1.7ms`）。修法：`-init` 只生成/读取 CA 并打印指纹，全程不碰域清单，把必需参数这项检查改成 `len(managedDomains) == 0 && !*initOnly`——该拦的漏传照拦，不该拦的证书装配放行。
- **受管清单扩到 36 域（对齐同类项目反代面）**：`config.conf:20 GHRP_DOMAINS` 由 18 扩到 36，新增 `central/collector/education/resources/archiveprogram.github.com`、`githubapp.com`、`githubstatus.com`、`github.dev`、`github.io`、`cloud/desktop/favicons.githubusercontent.com`、`avatars0-5.githubusercontent.com`。口径来源是三个同类项目的真实做法：FastGithub 用 6 条通配后缀接整个 `*.githubusercontent.com` 族，Watt Toolkit 的 GitHub 组是 13 个具体条目（含 `education`/`resources`/`uploads`/`githubapp`/`github.io`/`github.dev`），GitHub520 只是 hosts 不反代但列全了 `avatars0-5`/`favicons`/`cloud`/`desktop` 这些名字。
- **证书侧无需手改**：`lib/ghrp.sh` 的 `ghrp_allow_suffix` 从清单末两段派生，36 域自动产出 `github.com, githubusercontent.com, githubassets.com, github.dev, github.io, githubapp.com, githubstatus.com`——即整个后缀族在反代侧都是动态的；`leafFor(sni)` 按 SNI 现签叶子证书，名单进清单就等于进签发范围。**没有另造 DNS 层**（DNS 劫持方案上一轮已被否决并删除，不留死代码）。
- **Go 侧兜底补齐**：`builtinFor` 资源域 case 并入 9 个 usercontent 族新域，共用 Fastly `133/153/154` 族；`hint.sh` 的 `case *githubusercontent.com)` 按后缀归类，新域自动跟上，不用改。
- **判据同步**：`tools/check.local.ps1` 第 32 段 `$ok32cfg` 由写死 `-eq 18` 改为「≥18 且等于三个分组并集」，加域不再需要改判据。
- **验收**：`bin\ghrp` 重编 6291616B / `6435769…`（含 `-init` 放行）；`check.ps1` 30 套件 → `0 项失败, 1 项警告`（仅「82 版未上传」）；5 处文案（`module.prop`/`README.md`/`features.md`）的「18 域」改 36；`build.ps1 -Root <模块> -Json` 出包 2902835B；`-NoBump` 重打后 `dist\github-sni-bypass-v5.4.1.zip` 2902835B / `68b5f93b…`，包内 39 条目。
- **影响面**：`config.conf`（清单 + `RS_LIVE_WAIT`）、`resolve.sh`（等待/守卫/回读）、`sentinel.sh`（自愈）、`src/ghrp/main.go` + `bin/ghrp`（兜底）、`tools/check.local.ps1`（第 32 段）、`module.prop`/`README.md`/`features.md`/`update.json`/`changelog.md`。

## v5.3.2 (300)
- **现象（真机日志，v5.3.1 装机后立刻暴露）**：`/data/adb/ghsni/log` 出现 `23:29:24 [ghrp] 预热完成：1 域各撞一次，失败 1`。18 个受管域的清单不可能只撞 1 次。
- **根因**：`config.conf:20` 的 `GHRP_DOMAINS` 是**逗号分隔**，而 `lib/ghrp.sh:96` 写的是 `for _d in $GHRP_DOMAINS`——shell 按空白切分，整串 18 个域名被当成一个 token，于是只发一次 `curl --resolve "<整串>:443:127.0.0.1>"`，URL 里带逗号必然失败。这条预热段的全部意义是「冷启首撞惩罚防护：在被用户撞到之前先把每个域的坏边缘标记掉」，形同空转等于防抖没做。同文件其它消费点（`lib/hint.sh:536/604/624`、`resolve.sh:118`、`verify.sh:84/110`、`sentinel.sh:227`）都按逗号切分过，只有这一处漏了。
- **修法**：`for _d in $(printf '%s' "${GHRP_DOMAINS:-}" | tr ',' ' '); do`。
- **判据同步**：`tools/check.local.ps1` 第 32 段新增 `$ok32pre`，断言 `lib/ghrp.sh` 里预热循环必须是切分后的写法；不切分直接 FAIL，防止这处再长回来。
- **验收**：`check.ps1` 套件 32 → `0 项失败, 1 项警告`（纳管域一条现为「预热清单从 GHRP_DOMAINS 派生且按逗号切分」）；`build.ps1 -Root <模块> -Json` → `exitCode=0`，产物 `dist\github-sni-bypass-v5.3.2.zip` 2900722B / `86cdf5d7…`；`release-check.ps1` → `0 项失败, 0 项警告`。真机日志应变成「预热完成：18 域各撞一次」。
- **影响面**：`lib/ghrp.sh`（一处循环）、`tools/check.local.ps1`（第 32 段）、`update.json`、`changelog.md`。Go 侧与候选族未动，`bin/ghrp` 不需重编。

## v5.3.1 (299)
- **现象（前台，用户原话）**：「为什么反代启动要 280 多秒？按理来说开机启动一个模块也就四五秒的时间」。`stage.log` 原文：`22:59:19 boot 283810ms 反代启动`、`23:09:57 boot 269270ms 反代启动`、`23:10:20 boot 292100ms 启动全程`。装机本身只有 1.85 秒（推送 413ms + Magisk 安装 1229ms + 热激活 112ms），慢的全在启动段。
- **根因一（慢的来源）**：`lib/ghrp.sh` 的 `ghrp_start` 在拉起 `ghrp` 之前同步调用 `hint_get`/`seed_get`，而 `hint-all` 的缓存周期是 `config.conf:196 HINT_CACHE_TTL=120` 秒，几乎每次启动都已过期，必然走 `hint_build` 全量重建：18 域 × 每域最多 `HINT_POOL_MAX=10` 条候选 = 最多 180 次真连探活，每条至少「1 次 TCP 预筛（`TCP_TO=3`）+ 2 次 TLS（`HINT_PROBE_TO=5`）」，两次 TLS 之间还强制 `sleep 2` 限流（`lib/hint.sh:495-500`），并发只有 `HINT_PARA=5` 路，按批 `wait`（`lib/hint.sh:595-599`）→ 36 批 × 每批平均 7 秒 ≈ 270 秒。候选里大半是已知死位（`185.199.108-111.133`、`8000/8001::153/154`），每条都要等满 3–5 秒超时。**这期间 ghrp 还没监听，18 个受管域全部打不开**，用户看到的就是「装个模块要等四五分钟」。
- **修法（启动路径不重建，重建丢后台）**：`ghrp_start` 改为直接读上一轮快照文件（`$STATE_DIR/hint-all`、`$STATE_DIR/seed`，纯文件读、毫秒级）立刻拉起 `ghrp`；`hint_get`/`seed_get` 移到启动成功之后的子壳后台执行，结果写回 `hint-all` 后覆盖 `-hintfile` 快照，由二进制既有的 `watchHint`（20s 周期、内容比对，不依赖 `os.Stat` 以免 uid2000 下 EACCES）原地换池，不 kill 进程、不断在途连接。失败只留日志，旧快照仍是上一轮实测过的值，不会把上游池放空。
- **根因二（§7 单一真源，三处手抄副本）**：受管域清单同时存在于 `config.conf:20 GHRP_DOMAINS`、`src/ghrp/main.go:260 managedDomains`（注释自己写着「与 GHRP_DOMAINS 同序同集」，靠人肉同步）、`lib/warmup.sh:33 _wu_list`。加一个域要改三处，漏一处就是静默漂移；`warmup.sh` 那句注释还写「两个 gist 域不进这一轮」，而清单里明明有这两个域（注释骗人，§2）。
- **修法（只留 config.conf 一处）**：① `main.go` 删掉 `var managedDomains` 表，改 `-domains` 参数，`managedDomains := splitList(*domains)`，为空直接 `fatal` 拒绝启动（不回落默认表）；`lib/ghrp.sh` 启动行补 `-domains "${GHRP_DOMAINS}"`。② `lib/warmup.sh` 的 `_wu_list` 改 `printf '%s' "${GHRP_DOMAINS}" | tr ',' ' '` 派生，空则记日志退出。
- **根因三（§12 死文件）**：`common/install.sh` 是 0 字节空文件，`common/functions.sh:252` 的 `[ -f ] && . $MODPATH/common/install.sh` 源进来什么都不做，却随包发出去（包内 40 个条目里就有它）。删除后该守卫自然跳过，行为不变。
- **判据同步（`tools/check.local.ps1` 第 32 段）**：`$ok32n` 由「Go 里有 `managedDomains = []string{` 且 ≥18 个域字面量」改为「Go 有 `flag.String("domains")`、有 `splitList(*domains)`、且不再有硬编码表」；`$ok32warm` 由「warmup 里含 `user-images.githubusercontent.com`」改为「含 `${GHRP_DOMAINS}` 与 `tr ',' ' '`、且不再出现域名字面量」——旧断言正好在守着那两份副本，不改就会把根因修法判红。
- **验收**：`src\ghrp\build-src.ps1` 重编 `bin\ghrp`（6291616B，SHA256 `23f85e87571df146995fd98c450096ac9d97db7ea3c83e646b1ddf38483d1ddb`）；`check.ps1` 套件 32 → `0 项失败, 1 项警告`（仅「78 版未上传」）；`check-all.ps1` → `0 项失败`，第 32 段转为 `[OK] 纳管域 18 个与候选面同步`；`selftest-check.ps1` → `31 个探针, 0 个漏检`；`build.ps1 -Root <模块> -Json` → `exitCode=0`，产物 `dist\github-sni-bypass-v5.3.1.zip` 2900564B / `c6a9210c…`。装机与真机验收见下条。
- **影响面**：`src/ghrp/main.go` + `bin/ghrp`（必须重编）、`lib/ghrp.sh`、`lib/warmup.sh`、`common/install.sh`（删）、`tools/check.local.ps1`、`update.json`、`changelog.md`。选路判据、候选族、18 域清单本身、证书信任链均未改。

## v5.2.9 (297)
- **过程版本**：`v5.2.8 (296)` 装了机但没走完验收——它只做了「三表合并 + 18 域扩域」，`render` / `viewscreen` 还留在 Fastly 资源域共用族里，verify 立刻抓到 `连通 render.githubusercontent.com|FAIL|http=500 0.205660`。该版已并入本条，不再单独发。
- **现象（前台，用户原话）**：进仓库目录页（他自己叫「文件夹子子域」）、发布页、套餐页，页面内资源一直转圈十几秒；后台 verify 却 11/11 全 OK。
- **根因一（结构，用户自己猜中的那条）**：这些页面的资源不在原 11 域里，而是 GitHub 的其他资源域，从未被纳管。实测未接管时全部解析到 `185.199.108–111.x`（已知死位）：`camo` 000/3.26s、`user-images` 000/8.00s、`private-user-images` 404/6.00s、`raw.github.com` 000/3.56s、`render` 404/1.34s、`media` 302/2.05s。纳入反代后立刻正常：`camo@140.82.113.22` 200/0.84s、`raw.github.com@8003::133` 301/1.15s。**这就是「目录页、发布页转圈」的直接来源。**
- **根因二（候选面没有活位）**：`builtinFor` 的资源域末位族只有 `154/153`，实测 `8000::154`、`8001::154`、`8000::153` 对资源域全 5s 超时——候选池里一条活位都没有，竞速必然全败。真活位在 `2606:50c0:800X::133`（`8003::133` 对 raw 0.60s / release-assets 0.81s / avatars 1.98s / media 0.98s 全通）。所以只加域不补末位更糟：纳管域会从「慢但通」直接变「全失败」。
- **根因三（竞速覆盖不到）**：`raceWaves=2` 固定、`raceN=4` 只试 8 条，而 avatars 候选 21 条、release-assets 10 条；`2 波 × 3s = 6s` 正好对上现场 `release-assets 就绪=6.57s`。
- **根因四（真正的结构缺陷：三张表两种键）**：旧版同时存在 `p.pref[host]→ip`（按域，对）、`p.lat[ip]→ms`（按 IP，错）、`p.fail[ip]→时刻`（按 IP，错），落盘只写 `ip\t时刻`。后果链条实测：`8000::133` 对 raw 成功 → `lat` 记全局 680ms → 排序把它提到最前 → avatars 直取它 → 失败 → 按 IP 全局拉黑 10 分钟 → 连本来可用的 raw 一起拖死。前台表现就是「同域一会通一会不通、raw 时快时慢、前后台对不上」，重启后落盘表更分不清是哪个域用坏的。
- **根因五（v5.2.8 残留，v5.2.9 修掉）**：`render` / `viewscreen` 在 Fastly 上没有服务。实测 v6 `8002::133` / `8003::133` / `8001::133` 全 000（0.000s 瞬时拒），`185.199.108.133` 回 `500`（`Server: Varnish` / `X-Served-By: cache-itm1220068-ITM`），只有 origin 应答：`140.82.113.22` 404/0.92s、`140.82.114.21` 404/0.91s、`20.205.243.166` 301/0.35s。竞速只判 TLS 握手，一条 423ms 握手成功却只回 500 的 Fastly 边缘稳定赢过 1.7s 的 origin，前台就是 render 整片 500。**候选族必须按「该域在哪个边缘族上真有服务」划分。**
- **修法（全在结构层，不叠特判）**：
  1. **选路状态合并为单一真源**：删掉 `prefMu/failMu/latMu/lat/fail` 与 `latEntry`，只留 `edges map[string]*edgeState`，键 `host|ip`（`edgeKey`），字段 `{ms, exp, deadAt}`；新增 `edgeOf` / `noteEdgeOK` / `markEdgeDead` / `edgeDead` / `prefOf` / `setPref` / `dropPref`。判死、判快、选路全按 `(域,IP)` 口径，一个域用坏的边缘不再牵连别的域。
  2. **排序只留一个入口** `rankEdges`：借鉴 sing-box `urltest`（`protocol/group/urltest.go` 的 `URLTestGroup.Select` 与 `common/urltest`，「按目标维护实测延迟历史 + 容差防抖」口径，MulanPSL-2.0）重写；层内按该域实测毫秒升序，判死期内的剔除，整段被剔空时退回整段（一次请求取消可能把整族同时记坏，宁可多试一条）。删掉 `sortByLat` / `sortHintGroup` 两个并存入口。**保留原有正确分层**：hint 实测段在前、内置兜底族与 DNS 解析值在后——兜底族 `20.205.243.168` 对 github.com 恒 400，跨来源按时延重排会让坏边缘每轮夺魁。
  3. **落盘带域列**：`host\tip\tts` 三列，`loadEdgeFail` / `rewriteEdgeFail` / `saveEdgeFail(host,ip,t)` 同步改。
  4. **波次自适应**：`raceN=6`、`raceWaves=4`（只作封顶）、新增 `raceWavesFor(n)` 按候选条数派生、`raceDialRetry=1200ms` 收紧后续波；首波给足 `dialPerIP`(3s)。
  5. **候选族重划**：资源域末位先 `133` 铺满四段、再 `154/153`；`githubassets` 保持 `215/153`（实测不认 133）；`render` / `viewscreen` 单列 origin 族，不给会回 500 的 Fastly 段。
  6. **纳管面扩到 18 域**：新增 `camo` / `user-images` / `private-user-images` / `raw.github.com` / `render` / `media` / `viewscreen`；`config.conf` 的 `GHRP_DOMAINS` 与 `managedDomains` 同序同步，`DOM_ASSET` 分组同步，`lib/warmup.sh` 预热清单同步（原只列 9 域），`-allow` 后缀仍由清单末两段派生、无需另改。
- **检索记录（§3.3）**：关键词 `github 代理 边缘IP 探活 最快IP 选择 实现 githubusercontent Fastly 185.199 竞速`、`sing-box urltest outbound health check fastest node implementation`。采用：**借鉴重写** sing-box `urltest` 的「实测延迟历史 + 容差」口径，落点 `rankEdges`。未采用：`HHPF/FastGithub`（只做 DNS + IP 测速，无按域选路）、`lemonsuo/ipScanner`（Cloudflare 优选 IP，不同层）、`creazyboyone/FastGithub`（`DomainResolve/IPAddressService.cs`，commit `95ad36fbe91e65cef619ae4d2bd35209f9f308c9`，只做拨号测速）。
- **验收对账（§3.4 硬门槛 3）**：
  - 静态：新增第 31 段（选路状态 `(域,IP)` 二元键四断言：单一 `edges` 表 / 旧三表删净 / 落盘带域列 / 排序只有 `rankEdges`）、第 32 段（纳管面七断言：`config` 18 域 / `managedDomains` ≥18 / 资源域先 133 再 154·153 / assets 215·153 / `render`·`viewscreen` 留 origin 族 / 预热清单含新域）；第 26 段断言从 `p.markFail(` 改为 `p.markEdgeDead(host,`，第 29 段从 `p.pref[host]` 改为 `p.prefOf(host)` 与 `upstreamTLS(ctx, good, host, false, 0)`（重构后旧符号已不存在，不同步就会假红）。全量检查 0 失败。
  - 真机（v5.2.9，运行中 `ghrp` 前缀 `5a4deb801cbe`）：`verify.sh` **18 个受管域全部可用**，`全域连通|OK|18 个受管域经反代均可用`；`render 301/0.286s`、`viewscreen 301/0.287s`（v5.2.8 时 render 是 `500/0.205s`）；`release-assets 404/0.217s`、`raw 301/0.204s`、`avatars 302/0.196s`、`camo 404/0.231s`、`private-user-images 404/0.206s`、`objects 404/0.198s`——原本 5–8s 级的资源域全部落到 0.2s 级。
  - 判据改动自证：v5.2.8 的 `verify` 抓到 render 500，正是「候选族划分错」这一层；根因分类有实测支撑，不是事后归因。
- **影响面**：`src/ghrp/main.go`（`bin/ghrp` 重编，走 `src/ghrp/build-src.ps1`，新指纹 `5a4deb80…`）、`config.conf`（`GHRP_DOMAINS` + `DOM_ASSET`）、`lib/warmup.sh`、`tools/check.local.ps1`、`module.prop`、`README.md`、`features.md`、`changelog.md`。信任链、分片范围、双栈落地、快速通道与耗时闸均未改。
- **待真机核对（前台）**：`ghrp.log` 的 `慢请求` 行里，`就绪` 段应从秒级回落到亚秒级；若仍出现「传体」段很长（现场旧数据 `raw code=200 就绪=955 传体=1m29.026s size=4023543` ≈ 45KB/s、另一条 2.8MB 传 1m46s），那是**吞吐**问题不是选路问题，需另开一层查（分片通道 / Fastly 边缘限速 / 单连接拷贝缓冲），不在本版范围。

## v5.2.7 (295)
- **过程版本**：`v5.2.6 (294)` 只装了机、没走完验收——它把「已知好 IP 直取」写死成 `direct=false` 且**没有耗时上限**，现场强制每请求新连接连打 5 次，耗时从 `0.19s` 递增到 `3.57s`，第 5 次直接 `dial tcp [2606:50c0:8000::154]:443: i/o timeout` 回落竞速。说明直取会锁死在一条正在劣化的边缘上。该版已并入本条，不再单独发。
- **现象（前台，用户原话）**：主页能开，但进仓库目录页、发布页这类二级页面后，页面内资源一直转圈十几秒才出来。后台 verify 却是 11/11 全 OK——「后台过、前台慢」反复出现。
- **证据（真实前台，三条互相印证）**：① v5.2.5 分段打点日志：`慢请求 raw.githubusercontent.com code=404 就绪=7.957s 传体=2.634s 总=10.591s`，即响应头要等 8 秒才回来；同一时刻竞速本身只有 `679ms`，说明慢不在握手而在「排队 + 换边缘重放」。② 同机对照实验：`curl -4` 走 hosts 的 `127.0.0.1:443` 是 `000/10s`，`curl -6` 直连 `[2606:50c0:8001::154]:443` 是 `301/3.84s`；`netstat` 里火狐大量 ESTABLISHED 指向 `2606:50c0:xxxx::`、`2a04:4e42:15::347` 的真实 IPv6，而 `ip6tables` 里 443 规则数为 0。③ `hosts` 只有 `127.0.0.1 <域>` 11 条，`grep -c "^::1 "` = 0；`ghrp` 只监听 `127.0.0.1:443`。
- **根因（两条，都在「流量到底走哪条路」这一层）**：
  1. **每连接都竞速 + 全局拨号闸只有 5**：`dialUpstream` 每个新连接都拉 `raceN(4)×raceWaves(2)` 竞速，浏览器一页几十条连接同时要 4 个拨号令牌，全堵在 `dialSem` 上排队；排队不计入请求预算，就绪被拖进 8 秒。这不是链路坏，是自己把正常流量堵死。
  2. **IPv6 整条绕过反代（也违反发布规范 R29「承载代理的模块必须处理 IPv6」）**：`hosts` 只写 v4 回环、`ghrp` 只听 v4，火狐按 Happy Eyeballs 选中 AAAA 拿到的真实 IPv6 裸连 Fastly——既不经过 TLS 本地终止，也没有坏边缘保护，资源域整页就靠这条 3.84s 的裸连慢慢转圈。
- **修法（改在根因所在的两处判断上，不叠特判）**：
  1. `dialUpstream` 竞速之前加**已知好 IP 单条快速通道**：该域上次握手成功的那条 IP（`p.pref[host]`）在未进失败表时直接单条拨号，成功即返回，只有它拨不通才回落竞速重选。稳态每域占 1 条令牌，把「正常浏览」与「重新选路」拆开。`dialMax` 相应从 5 抬到 12（11 域稳态并发所需），竞速只在冷启动/好 IP 已死时发生，4 条一波仍在 12 以内。**并加耗时闸 `fastMaxMs=1200`**：直取成功但超过 1.2s，说明这条边缘已劣化——本次仍用这条已建好的连接，但撤掉偏好位，下一次新连接去竞速换更快的，不锁死在劣化链路上。
  2. **双栈落地**：`ghrp` 在 `127.0.0.1:443` 之外再监听 `[::1]:443`，两条 listener 并入同一个 accept 通道（SNI 分流逻辑不变）；绑不上直接 fatal，不静默降级。`resolve.sh` 的 `rs_ghrp_emit` 同时输出 `127.0.0.1` 与 `::1` 两行；`rs_ghrp_live` 升为「v4 与 tcp6 都在听」才算就绪。
  3. **v6 不走 SOCKS5**：本实现的 socks5 协商只做 ATYP=1（IPv4），v6 目标塞进去必被拒。`dialTarget` 改为 v6 目标一律直连（链路固有限制，不是兜底）——否则非 `directHost` 的资源域里 v6 候选整族白试，而 hint 实测 Fastly v4 在国内基本不可用。
- **检索记录（§3.3）**：Go 侧 `net.Listen("tcp6", ...)` 双栈、buffered-channel 作信号量、`p.pref` 复用上次成功地址都是标准库惯用法；同类项目 `creazyboyone/FastGithub`（commit `95ad36fbe91e65cef619ae4d2bd35209f9f308c9`，`DomainResolve/IPAddressService.cs`）只做拨号测速、无「已知好地址直取」与双栈监听组合，无可直接搬的实现；IPv6 回环监听参考 AOSP/Go 官方文档的 `tcp6` 语义。结论：自己写，理由如上。
- **验收对账（§3.4 硬门槛 3：验原路）**：`tools/check.local.ps1` 第 27 段同步改为 `dialMax=12`；新增第 29 段（快速通道四条断言：位置在竞速之前 / 用 `upstreamTLS` 单条 / 命中打「已知好 IP 直取」日志 / 有 `fastMaxMs` 耗时闸并在偏慢时撤偏好）与第 30 段（IPv6 五条断言：`tcp6` 监听 / accept 并入同一通道 / v6 不走 SOCKS / `resolve.sh` 输出 `::1` / 就绪判据含 `tcp6`）。`verify.sh` 第 6 段改为 v4+v6 双核，第 10 段改为 `/proc/net/tcp` 与 `/proc/net/tcp6` 双判，第 11 段 v4/v6 各取一次主页，第 12 段 hosts 双栈计数。`features.md` 三行口径（落地层/反代监听/纯反代落地）同步。按骨架 `sync-to-module.ps1` 同步 `tools\check.ps1` 套件 29→30。静态检查 0 失败。
- **影响面**：`src/ghrp/main.go`（`bin/ghrp` 必须重编，走 `src/ghrp/build-src.ps1`，新指纹 `ffcb42c8…`）、`resolve.sh`、`verify.sh`、`action.sh`、`lib/meta.sh`、`lib/hint.sh`、`lib/cover.sh`、`hosts-conf.sh`、`tools/check.local.ps1`、`tools/check.ps1`（骨架同步）、`features.md`、`changelog.md`。选路判据、兜底表、11 域清单、信任链、分片范围均未改。
- **待真机核对**：装机后 `netstat -tln` 应出现 `[::1]:443`；`grep -c '^::1 ' /system/etc/hosts` 应等于受管域数；`ghrp.log` 稳态应大量出现「已知好 IP 直取」而不再反复「竞速 4 条」；`慢请求` 的「就绪」段应从 8 秒级回落到亚秒级。

## v5.2.5 (293)
- **目的（定位，不是改判据）**：用户反馈进主页正常，但进仓库目录页、发布页等二级页面后，页面内资源一直转圈十几秒才出来。现有日志只记「建连时刻 / 上游失败」，看不到单个请求在「握手排队、等响应头、传 body」各段各花多久；凭体感调并发或超时会重复 v5.2.1 那种越调越差。本版只加分段观测，不改选路与兜底。
- **改动**：`forwardResponse` 回写返回已写字节数；`ServeHTTP` 记录进服务时刻 `t0` 与响应头就绪时刻 `tReady`，写完 body 后对总耗时超过 `slowReq`(1.5s) 的请求打 `慢请求 host code 就绪=Xms 传体=Yms 总=Zms size=N`。快请求不打，避免日志刷屏。
- **判据**：`tools/check.local.ps1` 第 28 段三条断言（body 返回字节数 / 就绪时刻+打点调用 / 门槛阈值）。另按骨架同步 `tools\check.ps1` 套件 28→29。
- **待观测结论**：装机后由用户正常浏览二级页面，回读 `ghrp.log` 的「慢请求」行——若「就绪」段长，问题在选路/握手/排队；若「传体」段长，问题在吞吐（分片通道或带宽）；据此再动对应层，不提前调参。
## v5.2.4 (292)
- **现象（前台）**：页面资源越多越慢，部分资源域转圈加载不出来；上一版落盘表复核时，反复验证过的活边缘 `2606:50c0:8000::154` 被整族记成坏。
- **根因（并发无上限，自己挤死自己）**：`dialUpstream` 每域 `raceN(4) × raceWaves(2)` 各自并发握手，**全局没有并发闸**。火狐一次打开 GitHub 页面会同时拉起 11 个受管域，几十条 TCP+TLS 握手同时在飞，把本机端口、连接表和 ciadpi 分片通道打满；候选在自己的 3 秒拨号窗口内超时，被当成「上游坏」记进失败表。这不是链路坏，是本机并发把候选拖超时——旧版内存表重启即清零还能自愈，落盘之后这种误判会跨重启存活。
- **修法（除根层，不叠特判）**：`main.go` 新增全局令牌通道 `dialSem`（容量 `dialMax=5`），挂在唯一握手出口 `upstreamTLS`：进握手前取令牌、`defer` 释放；排队等令牌不占单条 3 秒拨号预算，请求被前台取消时立即退出等待、不留队。已建好的长连接走 Transport 复用，不占这个闸。TCP 拨号与 TLS 握手已全量枚举确认只从 `upstreamTLS` 一个出口走（直连 `net.Dialer.DialContext`、SOCKS `dialTarget`、`tls.HandshakeContext`），闸覆盖全部路径，无旁路。
- **检索记录（§3.3）**：令牌桶/信号量限并发是 Go 标准库惯用法（buffered channel 作 semaphore），无需搬外部代码；FastGithub 系方案只做拨号测速、不做本机并发节流，无可直接迁移。
- **验收对账（§3.4 硬门槛 3）**：`tools/check.local.ps1` 新增第 27 段三条断言——① 有容量 `dialMax` 的全局令牌通道；② `dialMax=5`；③ 唯一握手出口里先取令牌、`defer` 释放。全量静态检查 0 失败。装机后以真实日志核对：并发浏览时在飞握手不超过 5，活边缘不再因排队超时被记坏。
- **影响面**：`src/ghrp/main.go`（`bin/ghrp` 重编，走 `src/ghrp/build-src.ps1`）、`tools/check.local.ps1`、`changelog.md`。候选清单、选路判据、落盘表、信任链均未改。
## v5.2.3 (291)
- **同批修掉一个会被落盘放大的误判（#142）**：装机后复核落盘表，发现 `2606:50c0:8000::154` 被记成坏——这条是反复验证过的**活边缘**，且同一时刻 Fastly 整族 4 条（`::153`/`::154`/`185.199.108.133`/`185.199.108.153`）被一起记进去。根因：竞速循环里候选失败无条件 `markFail`，而火狐切页/超时会取消请求 ctx，`cancel()` 会连带打断这一波全部候选，把「客户端不看了」当成「上游不活了」。原先内存表重启即清零，还能自愈；v5.2.2 一落盘，这种误判就会**跨重启存活**，比原机制更糟。修法：只有 `ctx.Err() == nil`（父请求仍活着）时的候选失败才进表；取消类的失败只记 `lastErr` 不记坏。同步加第 26 段判据守住这个守卫。
- **过程版本**：v5.2.2(290) 是本批的过程版本（只含落盘链路，未装机验收完毕），已并入本条；dist 只留 v5.2.3 及之前 4 个。
- **现象（前台）**：用户反馈「几乎所有页面都加载不出来，越来越慢」；v5.2.0 上半也能点进去，但资源域整体不稳。改看真实前台日志（`ghrp.log`）而不是自己造的 curl 请求，问题立刻显形。
- **证据（真实日志，按域）**：上游失败 `raw` 467、`avatars` 98、`release-assets` 88、`objects` 75、`gist.githubusercontent` 41、`githubassets` 31，而主站 `github.com` 只有 86 —— 失败几乎全压在资源域。坏边缘重放：命中 5 次、**成功 0 次**、失败 7 次，失败原因全部 `context canceled`（火狐等不到就已经取消请求，事后重放在浏览器并发下注定无效）。同一坏 IP 反复被选：`20.205.243.168` 被降级 16 次、`20.247.166.65` 10 次，跨十几次重启。
- **根因（记忆生命周期，不是链路好坏）**：`raceUpstream` 本来就用 `p.fail` 过滤候选（选路层是对的），但 `p.fail` 是**纯内存表**，没有落盘；而本模块启停与哨兵重建会反复重启 `ghrp`（实测日志 **188 次启动**），每次重启记忆归零，同一批坏 IP 第一跳又被选中。`hint.sh` 侧那份 negcache 只是候选探测的短 TTL 缓存（6 分钟无动静即被 `neg_find_gc` 删空，实测 0 条），不是坏边缘表，两者不能互替。
- **修法（改在记忆这一层）**：`main.go` 新增 `-edgefail <path>`，`markFail` 写内存同时追加落盘（`IP<TAB>unix秒`），`loadEdgeFail` 启动时读回、丢弃过期条目（同 `ipFailTTL` 10 分钟）并整体重写裁剪；每 64 次追加再做一次全量裁剪，文件不会无限长。落盘路径定为 `/data/local/tmp/ghsni.edgefail`：降权到 uid 2000 后写不进 `/data/adb/ghsni`（SELinux `adb_data_file` EACCES），且不能带 `ghsni-` 前缀——`state.sh` 的旧布局迁移会把 `/data/local/tmp/ghsni-*` 整体搬走或删掉。文件在 root 阶段载入后统一放开到 0666，否则降权后追加写 EACCES，落盘会退化成「只读一次的空架」。
- **验收对账（§3.4 硬门槛 3：验原路）**：`tools/check.local.ps1` 新增第 25 段三条断言——① Go 侧有 `-edgefail` + `loadEdgeFail`/`saveEdgeFail`；② `ghrp_start` 真的把 `-edgefail "$_gp_edge"` 传进进程、且路径不含 `ghsni-` 前缀；③ `uninstall.sh` 与 `clean.sh` 都清理该文件（不留死文件）。全量检查 0 失败。装机后以真实日志核对：重启一次后 `ghrp.log` 应出现 `坏边缘表已从磁盘载入 N 条`，且同一 IP 的重复降级应停止累积。
- **影响面**：`src/ghrp/main.go`（`bin/ghrp` 必须重编，走 `src/ghrp/build-src.ps1`）、`lib/ghrp.sh`（传参）、`uninstall.sh`、`clean.sh`、`tools/check.local.ps1`、`changelog.md`。选路判据、兜底表、11 域清单、信任链均未改。
- **过程说明（§1 失败与重试留在同一块）**：批中曾出过一个 `deploy.ps1 -Zip` 回退反而装错的事故——它的文件对账拿「模块工作区」当包内容基准，指定历史包时会把当前工作区的 `bin/ghrp` 推回设备，`[校验]` 还显示一致。本次回退改用设备原生路径（`magisk --install-module` + 整目录替换）才真刷回 `3108b4f1…`。该错源尚未修，属下一项待办。
- **v5.2.1(289) 不回入发布**：该版引入按域 Transport（修「重放清池波及其它域」），但用户前台体感更差并回退，dist 保留其包仅作追溯；本版在其之上只动记忆生命周期这一层。
## v5.2.0 (288)
- **现象（装的是新包，跑的还是旧进程）**：v5.1.7 整包装机后 `deploy.ps1 -Start` 打印「`[进程] ciadpi=1 sentinel=1 ghrp=1`、三进程俱在」，但 `pidof ghrp` 仍是装机前的 `18177`，`bin/ghrp` 已是新指纹 `3108b4f1…`。即整包的三处代码改动（Pages 错误页判据、全域重放、verify 指纹）一次都没执行，装机等于装了个空包。
- **根因（两处叠加，均在启停链上）**：① `service.sh --stop` 的停机判据走 `lib/proc.sh:svc_pids`，其匹配条件是 cmdline 含 `service.sh`，**只覆盖脚本实例、看不见模块派生的常驻进程** `$MODDIR/bin/ghrp` 与 `$MODDIR/bin/ciadpi`；停不干净 → 新 `service.sh` 进选主门时 `_svc_ready` 仍判「ciadpi 在 + ghrp 在 + 443 规则在」为就绪 → `exit 3` 让位 → 旧 ghrp 带着旧二进制继续活着。② `tools/deploy.ps1` 用 `setsid … &` 后台派生 `service.sh` 后**立即** `pgrep`，判据在赌派生速度而不验代码路径：v5.1.8 实测恰好相反——`--stop` 真停了进程，后台实例 14 秒后才起来，deploy 当场判「进程不全」并 throw。
- **修法（就地改两处判断，不叠外壳）**：① `service.sh --stop` 在停脚本实例之后追加常驻进程段：遍历 `/proc/*/cmdline`，cli 里出现 `$MODDIR/bin/ghrp` / `$MODDIR/bin/ciadpi` / `$MODDIR/sentinel.sh` 绝对路径的逐 kill，再按 `pidof ghrp` / `pidof ciadpi` 兜一次；归属只认本模块二进制绝对路径，不按进程名模糊匹配（本机另有同名二进制，会误杀）。② `deploy.ps1` 改为前台同步执行 `GHSNI_FAST=1 sh $modDir/service.sh`，等 service.sh 自己走完（其内部等到 443 真监听才返回）再回读一次进程，deploy 侧不再有任何 sleep 或轮询。③ 同一段新增二进制一致性校验：取运行中 `pidof ghrp` 的 `/proc/<pid>/exe` 做 sha256，与 `$modDir/bin/ghrp` 比对，不等直接 throw——「数进程个数」证明不了「跑的是刚装的那份」。
- **同时修掉自己造的一个取证事故（§1 失败与重试留在同一块）**：③ 的 sh 命令最初写成 PowerShell 双引号里拼 `` `$1 ``，漏一个反引号后变成 `awk '{print }'`，设备回 `sh:<stdin>[2]:noclosingquote`，`$liveHash` 拿到整段报错文本并与磁盘指纹不等，deploy 以「运行中的 ghrp 不是刚装的二进制」误报 throw。改法：整段 sh 走 here-string 原样交给 base64 通道，不在 PowerShell 侧拼引号与 `$1`。
- **验收对账（§3.4 硬门槛 3：验原路）**：原复现路径就是 `deploy.ps1 -Start`。修复后 v5.2.0 装机输出 `[进程] ciadpi=1 sentinel=2 ghrp=1` → `[校验] 三进程俱在` → `[校验] 运行中的 ghrp 与模块二进制一致：3108b4f1220c`，exitCode=0；设备 `pidof ghrp` 由 18177 变为 15939，`/proc/15939/exe` 与磁盘二进制同为 `3108b4f1…`。`sentinel=2` 经核实是启动瞬间父 shell 与子 `sentinel.sh` 的 cmdline 都含该串的瞬时计数，稳定后 `pgrep -f sentinel.sh` 为 1，符合 §13。
- **真实对象复测（用户口径 uid2000，走系统库、不带 --cacert，等价火狐路径）**：`avatars.githubusercontent.com/u/583231?v=4` 3/3 `200 / 27761B`（修复前 4/4 `404 / 9115B`）；`raw.githubusercontent.com/github/docs/main/README.md` 3/3 `200 / 2329B`；`github.com/gohugoio/hugo/releases/download/v0.172.3/hugo_0.172.3_checksums.txt` 3/3 跟随 302 落到 `release-assets` 后 `200 / 2555B`，正文是真校验值文本（`09ab4bf1… hugo_withdeploy_0.172.3_darwin-universal.pkg`），非 Pages 错误页。`verify.sh` 全量 23 项 `OK`、0 FAIL。
- **补拦截**：`tools/check.local.ps1` 新增第 23 段两条断言——① `service.sh` 的 `--stop` 段必须出现 `bin/ghrp`（停常驻进程）；② `deploy.ps1` 必须同时出现 `/proc/` 与 `sha256sum`（比对运行中二进制），只数进程个数判 FAIL。
- **影响面**：`service.sh`、`tools/deploy.ps1`、`tools/check.local.ps1`、`changelog.md`；`bin/ghrp` 本身未动（仍是 v5.1.7 那版 `3108b4f1…`）。中间迭代 v5.1.8(286)/v5.1.9(287) 是本批修复的过程版本，已并入本条，dist 只留 v5.2.0 及之前 4 个。

## v5.1.7 (285)

- **现象**：火狐打开含头像/资产的 GitHub 仓库、目录页时，资源加载失败、页面卡住转圈。设备实测：`avatars.githubusercontent.com/u/583231?v=4` 经反代 4/4 全 `404 / 9115B`；release-assets 签名直链同样 `404 / 9115B`。404 响应体标题是 `<title>Site not found &middot; GitHub Pages</title>`（GitHub Pages 默认错误页），不是对象真 404。
- **证据（公网直连同号对照，绕反代）**：avatars `185.199.109.133`、`::154` 直连均 `200/27761B` 真头像；`8002::153` 直连即 `404/9115B`，`8000::153` 直连 `000` 超时。release-assets 同型：`::154` → `200/2555B`，`::153` → `404/9115B`。即同一条边缘，握手成功后回 Pages 错误页或挂死。
- **根因（两处叠加，追到第一出错处）**：① 准入层 `raceUpstream` 只把「建连 + TLS 握手成功」当活位，握得上却回错误页/挂死的坏边缘（实测 `::153` 整族）能进候选并因握手快被置顶；② 出口护栏把所有 404 当业务答案直通，不区分业务 404 与坏边缘错误页，且换边缘重放循环原先只对 5 个 coreHost 开放，6 个 Fastly 资源域被排除——坏边缘的 9115B 错误页就这样直通前台，撞挂死则直接 502。
- **修法（除根，不叠特判）**：`main.go` 新增 `isNotFoundEdgePage()`：资源域 404 时 peek 响应体前 2KB，同时命中 `Site not found` 与 `GitHub Pages` 指纹即判坏边缘，peek 字节回填 body 不丢首段；新增 `isBadEdge()` 统一汇总协议级错误码、严格主域 4xx、错误页指纹三类判据；`ServeHTTP` 重构——抽 `replayOut()`（网络失败换源）与 `forwardResponse()`（统一转发），消除原有两套重复重放循环；换源重放从主域白名单扩到全部受管域（仅无体 GET，有体 POST 不重放避免重复提交），坏 IP 降级进 fail 表 10 分钟。
- **验收对账**：`verify.sh` 连通段资源域 404 额外拉 body 判 `Site not found` 指纹，命中判 FAIL，不再把坏边缘错误页当正常 404 假绿；`tools/check.local.ps1` 新增第 22 段三条断言（指纹识别在役 / 重放无主域白名单门残留 `chost` / verify 识别错误页）。
- **检索记录（§3.3，结论：借鉴重写，无可直接搬）**：代码检索 `"Site not found" "GitHub Pages" 404`、反向代理按错误响应体重试换源、上游不健康按 body 指纹识别三组表述均无命中；历史轮次已对标 `creazyboyone/FastGithub`、`Yoolk233/FastGithubForAndroid`，其候选只做 TCP/TLS 拨号测速，均不解析响应体错误页。本层属本场景独有，沿用仓内既有 `badEdgeStatus / markBadEdge / fail 表` 护栏结构自写。
- **影响面**：`bin/ghrp` 必须重编（走 `src/ghrp/build-src.ps1` 交叉编译）；覆盖 6 个 Fastly 资源域（raw/avatars/objects/release-assets/githubassets/gist.githubusercontent）；主域既有口径不变。本轮未打包、未装机、未上传，待指令触发复测与发布。

## v5.1.6 (284)
- **本版只改对外介绍，不动任何代码与判据**：用户要求把「目前只针对火狐浏览器生效」放到明面上，且这确实是真的边界——信任链由「系统库 bind + Conscrypt 用户库登记 + 火狐企业根开关」三件一起成立才有效，`lib/fftrust.sh` 写的是 fenix 的 `pref_key_allow_third_party_cert_roots`，`prefs.js` 写的是 `security.enterprise_roots.auto-enabled`，两个开关都是 Gecko/Fenix 专有键。Chrome、Via、系统 WebView、App 内 WebView 都不读这两个键，也就拿不到这条信任，访问 GitHub 仍会报证书不受信任。
- **改了三处可见文案**：`module.prop` 的 `description` 改为「仅火狐浏览器生效：……自签 CA 只供火狐企业根信任……」（97 字符，仍满足 ≤120）；`README.md` 首屏第 2 行独立加粗声明，并把「其它浏览器不在支持范围、报证书不受信任属预期」写清；`README.txt`（模块管理器内展示稿）顶部同样加引用块声明，原句「建立浏览器信任」改成「建立**火狐浏览器**的证书信任」。
- **为什么不做成「所有浏览器都能用」**：要让 Chrome / WebView 也认，得改它们各自的信任源（Chrome 读系统库但走 CT 与证书验证服务器策略，WebView 读应用自带 trust store），那是另一套工程量，且与「只接管 GitHub、不占 VPN」的定位冲突。本版按事实收窄口径，不写做不到的能力。
- **自证**：静态检查 0 FAIL；设备 v5.1.4 现场复验 11 域全 OK、根证书与用户库两条轨均在位、火狐两处开关 true。功能面与上一版完全一致，本版只换说法。

## v5.1.4 (282)
- **现象**：本次开机后系统证书库一个字节都没挂上——`/proc/self/mountinfo` 无任何 cacerts 记录，`/apex/com.android.conscrypt/cacerts` 与 `/system/etc/security/cacerts` 目录里找不到本模块证书，`post-fs-data` 日志末条只有 `ERROR 取不到证书库文件名`；带系统校验的 `su 2000 curl https://github.com` 全部 `000 / 2ms`，同一命令加 `-k` 立刻 `200`（链路通、本地信任挂不上）。
- **根因（第一个出错的地方）**：`src\ghrp\main.go` 的 `-init` 分支只打印 `CA/KEY/SUBJECT/NOTAFTER`，**从未打印 `CA_HASH_NAME`**；而 `post-fs-data.sh` 第 40 行按 `s/^CA_HASH_NAME=//p` 解析该行，取不到就 `abort` —— 后续装配与两处 bind 一次都没执行。设备现役二进制 `grep -c CA_HASH_NAME` 为 0，v5.0.9 源码快照里也没有，说明这是自 v5.0.9 装机起就存在的源码/脚本接口断裂，与火狐升级无关（升级只改了 profile 数据，没碰 mount namespace）。取证同时纠正一处旧误判：现存条目名 `ab6d7867.0` **是正确的**，`openssl x509 -subject_hash_old` 对它输出的正是 `ab6d7867`（文件名口径是 MD5(DER 编码 Subject) 前 4 字节小端拼 uint32，不是整张证书的 MD5）。
- **修法**：`main.go` 新增 `certHashName()` 按 OpenSSL `subject_hash_old` 口径生成 `<hash>.0`，`-init` 追加输出 `CA_HASH_NAME=`；`tools\check.local.ps1` 新增 13b 段三连断言（源码打印 / 脚本解析键名一致 / `bin\ghrp` 产物内真含该键），最后一条专拦「改了源码没重编」——这次事故正是它漏网。
- **检索记录（§3.3）**：借鉴重写。`zchee/mitmproxy-go` `internal/magisk/magisk.go`（blob `bd11e04a92d7c1cc5c19e9c5924ba4ea2c93022c`）与 `enowdev/antares` `internal/intercept/trust.go`（blob `b9bfa3e1ff2aa4e580843d08465a377c63a96f6c`）两处独立实现算法完全一致（`md5.Sum(RawSubject)` 前 4 字节小端、`%08x`），故按此重写，未整段搬运其模块打包逻辑。
- **同版补齐：装配从「只在开机可达」改为「两头可达」**。原装配逻辑整段只存在于 `post-fs-data.sh`，而它只在开机跑一次——装机后不重启设备，系统库永远是空的，热检查必然 000，与「热重启即可验收」直接冲突。现抽出 `lib/cacert.sh`（`ca_install_all` 唯一实现，内含张数/PEM/md5/SELinux/mountinfo 五道判据），`post-fs-data.sh` 退化为「打点 + 调用」，`service.sh` 在 `ff_trust` 之前复用同一份。幂等：已生效时两次 `ls` 即返回。`tools\check.local.ps1` 新增 13c 段：lib 必须存在、两个入口都必须调 `ca_install_all`、`post-fs-data.sh` 不许再出现 `mount --bind`（防装配双份）。
- **装配门必须放在选主门之前**：装机后第一次热启动验证，`service.sh` 走的是「主进程在位且服务已就绪」分支直接 `exit 3`，装配段一次没跑到——`ghrp -init` 已能输出 `CA_HASH_NAME`、`ca/hash` 也已落盘，但 `/proc/mounts` 里仍无 cacerts，`su 2000 curl https://github.com` 依旧 `000/0.0029s`。故把装配调用提到单实例选主之前（幂等，已生效时两次 `ls` 即返回），使「正常启动 / 让位退出 / 热重启」三种结局都保证证书在位；手工执行 `ca_install_all` 验证通过：`146 张，含 ab6d7867.0（PEM）`，两处 bind 覆盖成功。`check.local.ps1` 新增 13d：`ca_install_all` 只许出现一次，且行号必须小于首个 `exit 3`。
- **自证**：本机用同段算法代码对设备 `ca.crt` 求值得到 `CA_HASH_NAME=ab6d7867.0`，与 `openssl x509 -subject_hash_old` 的 `ab6d7867` 一致；交叉编译后 `bin\ghrp` 内 `CA_HASH_NAME` 命中 1，设备旧二进制命中 0。
- **影响面**：`bin\ghrp` 必须重编（已走 `src\ghrp\build-src.ps1`，6291616B，SHA256 `ea218fd8…f60`）；`post-fs-data.sh` 消费口径本就正确、未改；`verify.sh` / `uninstall.sh` / `action.sh` / `run.cgi` / `lib\fftrust.sh` 统一读落盘的 `ca/hash`，不需要跟着改。

## v5.0.9 (277)
- **单实例选主只比 PID 年龄，卡死/残留 peer 把新主全挡死（根因）**：现场 6 份 `service.sh` 残留、`fb.lock.d` 锁在，而 `ghrp` 进程为空。旧判据只要看到更老的 peer 在位就 `exit 3`，从不校验该 peer 是否真把 `ciadpi/ghrp/443` 规则带起来；卡死主进程在位时，后续所有新主都被挡住，链路静默躺倒、ghrp 无人拉起。
- **改法：选主三态门**。`lib/proc.sh` 新增 `svc_peer_age <pid>`（读 `/proc/<pid>/stat` 第 22 字段 starttime jiffies 减 `/proc/uptime`，`getconf CLK_TCK` 取不到回落 100）；`service.sh` 选主段改为：① peer 在启动窗口内（`< SVC_BUSY_MAX`，默认 60s，配置项落 `config.conf`）→ 让位 `exit 3`，不打断正在启动的主进程；② 窗口外但服务就绪（`ciadpi` 在、`ghrp` 在或 `GHRP_ENABLE=0`、nat 443→CIPORT 规则条数 >0）→ 健康主在位，让位 `exit 3`；③ 窗口外且服务未就绪 → 判定卡死/孤儿，清掉 peer 再接管。
- **预热子壳拆独立入口**：原内联 `( sleep 6; … ) &` 继承 `sh …/service.sh` 的 argv，每热重启多留一个同 argv 壳，撞单实例判据（ffwatch 当初就是因此拆出）。新建 `lib/warmup.sh`：独立 argv + `/data/adb/ghsni/warmup.lock` 目录锁（mkdir 原子，死锁 `kill -0` 判活后清，trap 退锁）；`clean.sh` 按 argv 特征补 warmup 残留清理。
- **自证**：v5.0.9 装机后二次启动实测 `rc=3`（健康主在位走就绪让位分支）；`svc_peer_age` 对存活进程返回秒数、退出/不存在返回空；`svc_pids` 不计 warmup/sentinel；`verify.sh` 11 域全 OK、0 FAIL。

## v5.0.8 (276)
- **热快照被自己人删掉的根因（脚本层）**：`ghrp` 日志反复出现 `热重载快照读取失败 /data/local/tmp/ghsni-hint: open … no such file or directory`，而手工 `cp` 同一条路径必成功。追到最后是 `lib/state.sh` 的旧布局迁移：`for _sm in /data/local/tmp/ghsni-*`，这条通配把**在役**热快照 `ghsni-hint` 当成旧残留搬走/删掉。
- **改法**：迁移循环里显式跳过 `ghsni-hint`（`case "${_sm##*/}" in ghsni-hint) continue ;; esac`），只搬真正的旧布局文件。
- **自证**：v5.0.8 装机后连续盯 90s，`/data/local/tmp/ghsni-hint` 稳定 1127B 不再消失，`ghrp` 随后 `快照热重载完成：11 个域名（未重启进程）`。
- **同版修正（我自己造的坑，已撤）**：一度给哨兵加 `trap 'rm -f …ghsni-hint' EXIT`，结果哨兵一退就把 `ghrp` 正在读的唯一热重载源删掉（实证同上一条日志）。清理只保留「停」的两个入口：`service.sh --stop` 与 `ghrp_start` 写前删除旧副本；哨兵退出仅当 `ghrp` 已不在时才删孤儿文件。

## v5.0.7 (275)
- **冷启首撞惩罚是真缺陷**：`ghrp` 只有在被撞到一次之后才知道某个边缘是坏的，于是每个域的**第一个真实请求要替用户踩坑**——实测 `raw.githubusercontent.com` 首撞 `http=502 t=5.006`（撞上 `ResponseHeaderTimeout=5s`），同域第二发 `404/0.19s`、第三发 `404/0.20s`。
- **改法**：`lib/ghrp.sh` 里 `ghrp_start` 起成功后，后台把 11 个域各打一发（`curl --cacert /data/adb/ghsni/ca/ca.crt --resolve <域>:443:127.0.0.1`，走本机回环即本模块反代），坏边缘在用户请求之前就被标记；只写日志、不影响启动结果，不用 `-k`（骨架静态检查禁止关证书校验）。
- **自证**：日志 `[ghrp] 预热完成：11 域各撞一次，失败 1`；随后 `verify.sh` 的 `raw` 项由 `502/5.0s` 变 `200/0.21s`，全域 11/11 OK。

## v5.0.6 (274)
- **`/data/local/tmp` 热快照没有清理入口（骨架静态检查 WARN 指出）**：补三处，都属于「停」的语义而不是「跑着的时候删」——`service.sh --stop` 停完即删；`lib/ghrp.sh` 的 `ghrp_start` 覆盖写前先删旧副本；哨兵退出时若 `ghrp` 已不在则删孤儿文件。
- 判据：`tools\build.ps1` 的「用了 /data/local/tmp 却没有对应删除」WARN 消除（0 FAIL / 1 WARN，仅剩「53 版未上传」提醒）。

## v5.0.5 (273)
- **主站 `github.com` 回 400 的根因（选路层，三处叠加）**：现象 `curl --resolve github.com:443:127.0.0.1` = `400/0.63s`，日志 `20.247.166.65 … 协议级错误`、`上游 20.205.243.168:443 建连`。同 IP 对照：root 直连 `20.207.73.82` = `200/2.68s`、`140.82.112.4` = `200/4.82s`，而池里该域只有 `20.27.177.113 / 20.247.166.64` —— **不是通道不行，是坏边缘占满池子**。
- **改法一：延时排序不再跨来源抢首波**。`dialUpstream` 原来对整份候选 `sortByLat`，`builtinFor` 的兜底族 `20.205.243.x` 建连只要 205ms、回的却是 400，于是每轮都夺魁。新增 `sortHintGroup`：只有开头「属于本轮 hint 实测」那一段参与时延重排，兜底族与 DNS 解析值固定段后。
- **改法二：坏边缘记忆 60s → 10min**（`ipFailTTL`）。旧值 60 秒一到，同一条坏边缘凭速度回来，前台表现就是每次开主站先吃一次 Bad Request。
- **改法三：两处重放循环**。①协议级错误（400/405/501 与主域根路径 4xx）重放由 1 次改 3 次、每条当场进失败表；②`RoundTrip` 失败（含首响应超时）也进换边缘重放，新增 `ResponseHeaderTimeout=5s` —— 实测 `185.199.108.133` 对 `objects.githubusercontent.com` 握手 233ms、之后一字节不回，旧口径直接挂到 12–20s。
- **判据与实现对齐（§2 缺陷当场改）**：`hint.sh` v5.0.3 已把 v6 参与条件改成「有出口即参与、由 ghrp 反代承接出站」，但 `tools\check.local.ps1` 第 12 项仍只认 `hint_v6_exit && hint_v6_managed`。门改为显式两段（`hint_v6_managed` 或 `GHRP_ENABLE=1` 承接口径），判据新增第三分支认可新形态、其余形态仍 FAIL。
- **套件同步**：`tools\check.ps1` 26→28（`tools\sync-to-module.ps1`），`verify.ps1` 对齐骨架同版。
- **自证（设备 192.168.1.60，v5.0.5 装机 + 热重启）**：11 域经回环全非 000 —— github 200/0.90、api 200/0.33、codeload 301/0.50、uploads 302/0.50、raw 301/0.57、avatars 302/0.58、objects 404/3.71、release-assets 404/0.55、githubassets 404/1.00、gist 302/0.74、gistusercontent 404/1.57；`verify.sh` 24 项全 OK、退出码 0。

## v5.0.1 (269)
- **还原一个 10s 间歇停顿的根因（脚本层，不是二进制）**：现象是 `curl` 报 `tls=10.013s` 而 `conn=0.0007s`、随机 1/8–1/20 命中，`ghrp` 侧日志 `hello=0ms / tls=2~7ms`、慢点日志一条都没有 —— 10s 不在反代里。取证到 nat 链：`AE_OUT` 首条是 `-p tcp -m owner --uid-owner 2000 -m tcp --dport 443 -j REDIRECT --to-ports 1081`（`ghrp_out_sync` 插入，**没排除回环**）。受管域在 hosts 里指向 `127.0.0.1`，于是 uid 2000 的请求（验收里的 `su 2000 curl` 就是）先进 ciadpi，再由 ciadpi 以 root 回拨 `127.0.0.1:443` 打到 ghrp —— 白绕一圈，那 10s 就丢在这一跳。
- **改法（根因处改，不加兜底）**：`ghrp_out_sync()` 的跳转条补 `! -d 127.0.0.0/8`；插入前先按 `--uid-owner <uid>` 删掉同一链上**不带**该排除的旧条（否则旧条排在前面照旧命中，改了等于没改）。`ghrp_out_purge()` 的口径不变（按 uid / comment 清）。
- **借 §3.3 对标仓的严格域口径**：`Yoolk233/FastGithubForAndroid` `app/src/main/java/fastgithub/android/Config.kt`（blob SHA `0d9bbefcb12182819f67ccba3f0ec20ec928e333`）里 `isStrict()` 明确 github.com / api / gist 这类网页型主域「必须真的返回过 200~399，否则界面显示已加速、网页 404」；搬过来落在 `strictRoot()`：只对根路径 `/` 收紧，`4xx` 也按坏边缘处理（非根路径的 404 仍是正常业务答案）。同一仓 `Engine.kt`（SHA `77cf7338e03f0a5b781cd1aadc93d2c95b94cb49`）的 `ipBlacklist` 与按域候选池，补 `20.27.177.115` 进 `azFam`。
- **自证**：待装机复测填入。

## v5.0.0 (268)
- **第二个真缺陷（竞速之后暴露出来的）**：竞速只判到 TLS 握手为止，而「握手成功 ≠ 这条边缘真在服务这个域」。实测 `20.6.7.16` 对 `github.com` 握手 209ms 拿到竞速第一，回给前台的却是 `400 Bad Request`（证书合法、`X-Frame-Options` 等都是 GitHub 真实响应头）。上一版因此出现 `github.com / api / uploads` 连续两轮 `http=400 0.10s` —— 快，但是错的。
- **改法：坏边缘护栏 + 就地重放**。`ServeHTTP` 拿到响应后判：主域（github/api/codeload/uploads/gist）回 `400/405/501` → 该 IP 记进失败表 60s、清掉偏好位（下一轮竞速不让它进首波），并对**无请求体**的请求清空闲连接后换一条边缘重放一次（有体的 POST 不重放，宁可原样返回，不能重复提交）。`404` 不算坏边缘（仓库/文件不存在是正常业务答案）。`coreHost()` 认 Host 头带端口的情形。
- **自证（设备 18443 独立实例，uid 2000，带端口与不带端口两种 Host）**：11 域 11 通——github.com 200/2.02s、api 200/0.26s、codeload 301/0.25s、uploads 301/0.29s、raw 200/3.60s、avatars 404/1.76s、objects 404/0.68s、release-assets 404/0.70s、assets 404/1.27s、gist 302/0.29s、gistusercontent 301/2.45s；同轮日志竞速胜者 0.25–0.55s。附带查清一条**测试口径坑**：`Host: api.github.com:18443` 会让上游回 400，验证时必须用裸域名 Host，否则会把「测法错」记成「模块坏」。

## v4.9.9 (267)
- **根源检索（§3.3 三档结论：借鉴重写）**：`creazyboyone/FastGithub` 的 `FastGithub.DomainResolve/IPAddressService.cs`（commit SHA `95ad36fbe91e65cef619ae4d2bd35209f9f308c9`）给出的解是**对全部候选并行拨号**（`Task.WhenAll` 一次性发起、每条 5s 超时、按实测时延排序并按 IP 缓存 5 分钟），而我们一直是「串行最多 3 条、每条 3s」。另查 `rndnaame/nfqws-menu` 的 `hosts`（SHA `28aaf4d9ceabc924e040bd11108ab15477363882`）与 `chepi228/zapret` 的 `lists/hosts-flowseal.txt`（SHA `669ae25f1dcd51a4037266b4dc2cb4e111ba997a`）：它们把 GitHub 资源域**整体写成 `2606:50c0:8000::154` 这族 v6**，与我们实测的 v6 稳态活位同族——说明「资源域稳态在 v6」不是本机偏见。
- **为什么不能照抄 TCP 探针**：FastGithub 的阻塞面在 TCP（连不上即死），本网络是 SNI 层——同一 IP `sni=raw` 得 404/1.26s、`sni=github.com` 得 000/8s（实测 `185.199.108.133`）。纯 TCP 探活会把「TCP 通但 TLS 死」判成活位，所以判活口径必须落在 **TLS 握手**。结论：**借鉴其并发模型、改写判活层**。
- **改法：并发 TLS 竞速（删串行预算）**。`maxTry=3` 与「逐条 3s 顺序试」整体删除，改为 `raceUpstream`：一波 `raceN=4` 条候选**同时建连 + TLS 握手**，首个握手成功者胜出并立即 `cancel` 其余（迟到连接一律 `Close`，防泄漏）；首波全失败再进第二波（`raceWaves=2`，候选上限 8）。同时新增 `lat` 表（`latTTL=10min`）记实测握手耗时，`sortByLat` 把快位排前、没实测过的新位夹中间（首位仍保留上次胜者），口径对齐 FastGithub 的按时延选路。
- **改后自证（设备 18443 独立实例，零 hint、纯内置、uid 0）**：raw 404/0.80s、objects 404/0.79s、release-assets 618/3.79s、avatars 404/1.14s、gistusercontent 404/0.74s、githubassets 404/1.13s、codeload 301/0.79s；日志逐条留证「竞速 4 条取最快 386ms／446ms／409ms／359ms／380ms／442ms／519ms」。改前同场景（串行 3×3s）raw 与 release-assets 为 12s 000——**首撞死亡不再等于整域判死**。
- **顺带纠正上一版口径**：v4.9.8 记录里「v4 Fastly 只剩 v6 一条路」应改为「v4 呈间歇可用」——本轮同 IP 复测 `sni=raw` 已通（404/1.26s），故 v4/v6 双族都进首波，谁快谁胜，不再押注单族。

## v4.9.8 (266)
- **根因（选路顺序，不是候选数量）**：`resolve` 原顺序是「`cliHint` → 内置兜底」，而 `maxTry=3` 是**跨两份清单合计**。Fastly 族域在真机上 hint 往往只给 1 条 v4，内置 v6 排在它后面，于是 3 次预算被「hint v4（死）+ 内置首条 v4（死）」吃光，唯一可用的 v6 轮不到 → 现场表现为 raw / release-assets 12s 后 000。实测二次验证：`verify.sh` 第一轮 11/11，第二轮 raw 与 release-assets 变成 `FAIL http=000 12.0s`，而 `hint-all` 里 raw 押的正是 `185.199.110.133`。
- **Fastly 族实测取证（决定改法）**：① v4 直连（root 身份、`nofrag` RETURN 命中）`raw@185.199.110.133` / `@185.199.108.133` 均 `000/8s`；② 临时把这两条 v4 用 `-I OUTPUT 1` 指给 ciadpi(1081) 以 uid2000 复测，仍 `000/10s`——**v4 分片这条路在本网络也救不回来**；③ v6 `2606:50c0:8000::154` 同一时刻 `404/6.0s` 可用。结论：这两族只剩 v6 一条稳定路，把 v4 hint 排前面等于自废预算。
- **改法：族级顺序分治**。新增 `isFastlyFamily(host)`（raw/objects/release-assets/avatars/gistusercontent/githubassets）。这两族改为「内置 v6 家族优先 → 其余内置 → hint 后置」，其余域维持「hint（本轮实测）优先 → 内置」。判据是「hint 的 v4 死位不能再挤掉可用家族」。
- **改后自证（注入死 v4 hint 模拟现场）**：`-hint "raw.githubusercontent.com 185.199.110.133;release-assets.githubusercontent.com 185.199.108.133;github.githubassets.com 185.199.108.215"` 下三域全部建连：raw 301(6.35s)、release-assets 404(4.75s，日志 `上游 2606:50c0:8000::153 建连`）、assets 404(1.12s，日志 `上游 2606:50c0:8003::215 建连`）。改前同条件下 raw / release-assets 为 000。
- **首撞耗时说明**：4–6s 是「前面几条候选落在当刻死位、逐个超时后换位」的代价；换位成功后同域在 `resTTL=10min` 内走 `pref` 置顶的快路。v4 Fastly 在本网络呈**间歇可用**（同一 IP 前一刻 000、后一刻可建连），因此不能靠单族单 IP 定生死，多族候选 + 轮换才是稳态来源。

## v4.9.7 (265)
- **v4.9.6 包作废原因（装机现场抓到的两处二进制缺陷，均已修）**：装机后 `ghrp_start` 报 `ERROR ghrp 未监听 443 或进程未留住（pid=）`，`ghrp.log` 只停在「hint 载入 6 个域名」，之后无声消失。
- **缺陷 A：降权顺序错，uid 2000 绑不了特权端口**。v4.9.6 把 `demote()` 放在 `net.Listen()` 之前，443 是特权端口，`bind` 必然 EPERM。现役进程的真实口径是「root 先绑 443 → 再降到 uid 2000 → CapEff=0 只做转发」。改为 `net.Listen` 成功后再 `demote`，顺序与在役一致；`-init/-probe/-roots/-table` 自检口仍不降权。
- **缺陷 B：`fatal` 只写 stderr，设备上等于无声**。`ghrp_start` 的调用是 `>/dev/null 2>&1`，任何致命错误都进黑洞，事后只能靠「pid= 空」反推死因（本轮就是被这个坑耽误）。`fatal` 改为**同时落 stderr 与 `-log` 那份日志**，判据可自证。验证：占住 443 后起第二个实例，`t3b.log` 留下 `FATAL 监听失败: listen tcp 127.0.0.1:443: bind: address already in use`，rc=1。
- **v6 段族按域排热度序**：usercontent 族 `8000→8002→8001→8003`、assets 族 `8003→8002→8000→8001`（设备池实测命中分布），继续与 v4 族交错。改后 raw 首撞耗时由 6.86s 降到 0.65s。
- **真机 443 口径复测（uid2000、零 hint、纯内置）**：11 域 11 通。github.com 200(4.18s 首撞)、api 200(0.92s)、codeload 301(2.72s)、uploads 301(0.96s)、raw 301(0.65s)、avatars 404(6.67s 首撞)、objects 404(0.78s)、release-assets 404(0.64s)、githubassets 404(1.08s)、gist.github.com 302(1.41s)、gistusercontent 404(0.66s)。首撞慢的都是「首候选落在当刻死位」，换位后即通；稳态连接复用不再付这份代价。
- **装机口径留案**：`magisk --install-module` 在设备不重启时只把新包解到 `/data/adb/modules_update/<id>`，`/data/adb/modules/<id>` 仍是旧件（现场实测 `module.prop` 已变、`bin/ghrp` 未变）。按 §15 不重启，改为把 `modules_update` 侧新件同步进 `modules` 侧再热重启 `service.sh`；下次重启时 Magisk 自会完成换装。

## v4.9.6 (264)
- **根因（二进制层，非 IP 抖动）**：资源/静态域的稳态边缘在本网络是 **IPv6**（`2606:50c0:8000-8003::133/153/154/215`），而现役 `bin/ghrp` 内置兜底表只有 v4 段族，`resolve` 在无 hint 可用时只能试 v4。现场 iptables 侧证据：`185.199.0.0/16` 与 `151.101.0.0/16` 的 443 被 `ghsni-nofrag` 显式 `RETURN`（不走 ciadpi 分片、纯直连），v4 Fastly 直连正是被 SNI 阻断打成 `context deadline exceeded` 的那条路；v6 段无任何 nat 规则、同样纯直连却能通。这解释了「只有资源域不行」——它们的唯一活路是 v6，而二进制不认 v6。
- **真源入仓**：现役 `bin/ghrp` 是仓外蓝本改造后摘掉内置表的产物，仓里没有源码，下次谁也无从重建。本轮把蓝本 `main.go`/`go.mod` 复制进 `src/ghrp/`（`build.ps1` `excludeDirs` 已排除 `src`，不进包），并新增 `src/ghrp/build-src.ps1` 作为唯一编译入口（`CGO_ENABLED=0 GOOS=linux GOARCH=arm64`、`go vet` 先行、产物 ELF/体积判据），杜绝「改了 Go 装的还是旧二进制」。
- **改造 1：`-uid` 真降权**。原蓝本 `-uid` 只是收参不动作；新增 `demote(uid)`，顺序 `Setgroups([])→Setgid→Setuid` 并核 euid，位置放在 `loadCA` 之后、`net.Listen` 之前（CA 私钥 0600 只有 root 能读；`-init/-probe/-roots/-table` 自检口仍以 root 跑）。装机实测 `Uid/Gid=2000 2000 2000 2000`、`CapEff=0`、`CapBnd=000001ffffffffff`，与现役同值。
- **改造 2：根池加载（第二个真缺陷）**。首轮测试 5 域全 502、日志 `x509: certificate signed by unknown authority`；对照现役 `-roots`=146、测试件=0。根因是 Android 无 `/etc/ssl` 那套路径，CGO 关闭后 `x509.SystemCertPool()` 为空，而模板早把系统根拷进 `ca/store`，蓝本却只读系统池。新增 `loadRoots(storeDir)` 合并「系统池 + 逐文件读 `ca/store`（PEM 优先、兼容 DER）」，在 `loadCA` 之后立刻装好，`-roots/-probe/服务` 三入口共用；顺带修掉 `-probe` 在装池之前就拨号的时序缺陷。改后 `-roots`=146，与现役一致。
- **改造 3：内置兜底表 11 域 + v6 段族**。内置表从写死 5 域改为运行期展开：`fstNets`(185.199.108/109/110/111 + 151.101.1/64/128/192)、**`fst6Nets`(2606:50c0:8002/8000/8001/8003)**、`coreNets`(140.82.112/113/114/116/121)、`azFam`(20.205.243[166/168/165/161/160] / 20.247.166[64/65] / 20.6.7[16/17] / 20.27.177[113/116])；`expand`/`expand6`/`expandFam`/`builtinFor` 按域出候选。资源域 `weave(expand6(fst6Nets,[154,153]), expand(fstNets,[133,153,154]))`、静态域 `weave(expand6(fst6Nets,[215,153]), expand(fstNets,[215,153]))` —— v6 与 v4 **交错排序**，`maxTry=3` 预算内两族各能试到一次，不会因某族整体不可用把另一族挤出预算。另新增 `-table` 自检口打印 11 域兜底条数，判据可自证、不靠猜。
- **纯内置零 hint 复测（设备 uid2000，127.0.0.1:18443 独立实例，与现役并存）**：**11 域 11 通**。github.com 200(1.56s)、api 200(1.85s)、codeload 301(0.75s)、uploads 301(0.77s)、raw 301(0.62s)、avatars 302(0.65s)、objects 404(6.87s，首候选失败后换位)、release-assets 404(0.73s)、github.githubassets 404(0.88s)、gist.github.com 302(0.75s)、gist.githubusercontent 404(0.74s)。对比 v4.9.5 的 8 通 3 不通（objects/release-assets/gist.github.com 无稳态活位），本轮三个缺口全部补齐，且不依赖任何脚本 hint。
- **影响面**：新增 `src/ghrp/main.go`、`src/ghrp/go.mod`、`src/ghrp/build-src.ps1`；替换 `bin/ghrp`（7,274,790B → 6,291,616B，SHA256 `d52699b29eff4c16cd1d42686f3a16d2338958ad7a336c26cf23f16bbb7a9229`）。脚本层（`lib/ghrp.sh` 调用契约、`config.conf` 段族/末位族、hint 探针阈值、域名清单、负缓存 TTL）一律未动。

## v4.9.5 (263)
- **装机复测（PKR110 / SDK 35，uid2000 分片路径，v4.9.4 代码重打包）**：11 域 8 通 3 不通。通：github.com 200(0.77s)、api 200(0.34s)、codeload 301(0.28s)、uploads 302(0.31s)、raw 301(0.12s，v4.9.4 的 502 本轮修好)、avatars 302(0.22s)、release-assets 404(0.38s)、gist.github.com 302；不通：objects 502(3.01s)、github.githubassets 000(12.0s)、gist.githubusercontent 000(12.0s)。
- **objects 现场取证**：`-hint` 仅喂入 1 条 `151.101.64.133`，ghrp 日志「上游 151.101.64.133:443 握手失败：context deadline exceeded → 全部候选失败（1 个）」；首撞抖动超时后无第二候选可回退。
- **二进制内置兜底取证（strings 全量扫现役 `bin/ghrp`，7,274,790B）**：无任何内置 IP 段字面量（185.199. / 151.101. / 20.205. / 140.82. / 2606:50c0 零命中），仅有一行域后缀归属表 `github.com,githubusercontent.com,githubassets.com,github.dev,ghcr.io`；上游地址 100% 来自脚本 `-hint`（按域）/ `-seed`（全局自有段）。`-seed` 按设计只收自有段 origin（20. / 140.82.），Fastly 共享段不进全局 seed——origin 不应答 release blob 类 CDN 请求，不掺是对的。
- **留案（不越界动）**：① 二进制内置 IP 兜底与「hint 域映射失败回退 seed/他段」逻辑待取回 android 现役真源对齐后再补，现役二进制与 win fork 逐字对不上，不拿 fork 重编覆盖现役 `bin/ghrp`；② negcache 段前缀重复畸形键 `185.199.185.199.111.133` 本轮已过期清除、未复现，来源（DoH 记录或模板拼接）待下轮抓 cand 定位；③ 剩余 3 域本轮分片路径无「双枪都过且 ≤3s」稳态活位，属链路层抖动，判活口径维持 R2/R3 不放宽。

## v4.9.4 (262)
- **P1 根因：装机后 ghrp 落成 0644、缺执行位直接起不来（现场复现 rc=1）**。取证：模块目录 `bin/ghrp` 权限 `-rw-r--r--`（0644），同目录 `ciadpi` 是 `-rwxr-xr-x`（0755）；`ghrp_start` 返回 1、进程留不住，手动 `chmod 0755` 后才拉起。链条：`build.ps1` 打包可执行位判定 `$isExec` 只认 `.sh$` 与 update-script，bin 下无扩展名二进制一律落 100644；`service.sh` 只对 ciadpi 补 `chmod 755`，ghrp 缺运行时兜底；`customize.sh` 也未对 ghrp/ciadpi 显式 `set_perm 0755`。
- **P1 改法（三处兜底对齐，不叠单点补丁）**：`build.ps1` `$isExec` 正则纳入 `^bin/(ghrp|ciadpi)$` 判 100755（cert-helper.dex 由 app_process 加载、不直接执行，保持 0644）；`customize.sh` `set_permissions` 内显式 `set_perm bin/ghrp 0755`、`set_perm bin/ciadpi 0755`（system_file 标签）；`service.sh` ciadpi 补权旁补 `chmod 755 "$MODDIR/bin/ghrp"`。断言 18 锁三处在役。
- **R1 根因：候选清单顺序截断，151.101 PoP 段整组见不到探针**。`hint_build` 候选按「DoH + 模板」生成顺序排列，`HINT_POOL_MAX=10` 顺序截断；185.199 四段占满前 10 条，151.101 四个 PoP 段排在截断外，分片活位 `151.101.192.133` 这类进不了池（现场：objects 押死位 `.108.154` 000/3.15，活位 `.109.154` 404/1.09；release-assets 押 `.111.133` 000/3.69，活位 `.109.154` 404/1.33；gist-user 整行缺池）。模板本身段前缀∪末位族已铺全，问题在入探截断不在模板。
- **R1 改法：段间 round-robin 入探**。`lib/hint.sh` 新增 `hint_balance()`：v4 按 /24 前缀、v6 按第三组分桶，origin 自有段（`20.`/`140.82.`）优先不参与轮换，其余组按轮次交错输出；`hint_build` 候选去重后先过 `hint_balance` 再判空走 cover_fallback。样本验证：origin 居首，前 9 条覆盖全部 8 个 Fastly 段，151.101 四段全部入探。断言 19 锁定义与调用在役。
- **R1-补：负缓存死位不占候选槽**。原实现 `neg_is_bad` 只在探针循环跳过，候选槽位在写入循环就计数占满；60s 内已探死的 `.133/.153` 仍排在前面占满 `POOL_MAX=10`，未探过的 `.154/.215` 顺移不进来（objects 负缓存末位只有 133/153、无 154/215 可证）。改法：cand 写入循环在 `_hb_pn` 计数前先 `neg_is_bad "$_hb_x $_hb_ip"` 过滤，死位不占槽，槽位让给未探段/末位；某域槽位让空后由补救轮 meta `/32` 补位兜底。断言 21 锁过滤在计数之前。
- **v4.9.4 装机复测（PKR110 / SDK 35，uid2000 分片路径）**：11 域 8 通 3 不通。通：github.com 200、api 200、codeload 301、uploads 302、gist.github.com 302、avatars 302(2.39s)、release-assets 404(0.65s)、gist.githubusercontent 301(10.88s)；不通：raw 502(3.13s)、objects 000(12.0s)、github.githubassets 000(12.0s)。分片直探矩阵：objects `.111.154` 首枪 404/2.65s、二枪 000/3.35s；raw `.111.154` 双枪 000；`.109.154` 4.78–5.00s 超 3s 阈值。双枪复测证实被第二枪剃掉的正是「此刻通、几秒后超时」的抖动样本，R3 双枪口径成立；本轮分片路径下 objects/raw/githubassets 无「双枪都过且 ≤3s」的稳态候选，属 IP 链路层抖动，模块侧造不出稳态地址。
- **R4 末位族漏 .215**：`HINT_V4_LAST_UC`（usercontent 族）原值 `133 153 154`，缺 `215`，与 config 注释「133/153/154/215 都可能活」不符；前序矩阵 `.215` 在 objects/release-assets/gist-user 偶有活位。`config.conf` 与 `lib/hint.sh` 默认值同步改为 `133 153 154 215`。断言 20 锁 215 在族内。
- **对标复测（§3.3，结论仍为借鉴重写、不可原样搬）**：`creazyboyone/FastGithub` `DomainResolve/IPAddressService.cs`（SHA `95ad36fb…`）口径为只做 TCP 连接测速（`connectTimeout=5s`），全部 IP 并行 `Task.WhenAll` 按耗时升序，连上即保留、慢节点排后不删；无 TLS 双枪、无 3s 软阈值淘汰，TLS/响应留到运行期逐 IP 回退时验；`MAX_IP_COUNT=3` 仅用于日志对比，返回数组不截断。本仓 ghrp 运行期口径（win fork 源码取证）：`dialPerIP=3s`、`maxTry=3` 逐 IP 回退、`ipFailTTL=60s`、`TLSHandshakeTimeout=10s`。两者进程模型不同（.NET 进程内测速 vs Android Magisk sh + uid2000 curl，证书自证必须保留），不照搬。
- **复测后保留未动（不放宽）**：R2 `hint_tls_once` 用 `HINT_STABLE_TO=3s` 作准入闸，超 3s 整候选淘汰——慢但通（code/ssl 正常）的边缘被误杀（现场 `151.101.192.133` shot1 301/0.72s、shot2 000/3.00s；`.109.153` 两枪 4.76/5.00s；`.109.154` 4.78–5.00s）；R3 `hint_score` 双枪第二枪失败即出局。本轮双枪复测：`.111.154` 首枪 2.65/1.93s、二枪即 000，被剃的正是抖动样本，R3 口径成立；这两条与前序 #112/#57 定型的「双枪、阈值稳定」口径及断言 13 一致，不越界放宽。另：negcache 出现段前缀重复的畸形键 `185.199.185.199.111.133`（DoH 记录或模板拼接产生），来源待查；现役 `bin/ghrp` 内置表与 win fork 仍逐字对不上，二进内置兜底层缺口待取到 android 现役真源再补，不拿 fork 重编覆盖。
- **影响面**：`build.ps1`（isExec 正则）；`customize.sh`（bin 二进制 set_perm）；`service.sh`（ghrp 运行时补权）；`config.conf`（UC 族加 215）；`lib/hint.sh`（默认值同步 + `hint_balance` + `hint_build` 接入 + 死位不占槽）；`tools/check.local.ps1`（断言 18/19/20/21）；`features.md`（上游选路段轮换/末位/负缓存槽位 + 反代守卫权限兜底句）。探针阈值、域名清单、负缓存 TTL 不变。

## v4.9.3 (261)

- **根因：反代 ghrp 是被哨兵自己反复重启，不是 OOM/崩溃**。现场取证：dmesg 无 `Killed process ghrp`，ghrp RSS 约 12MB；模块日志 07:32→12:23 一串 pid 轮换，全部来自「上游连续 2 轮陈旧→强制重建池并热重启 ghrp」。巡检坏域统计：asset/static 资源域 154 次（raw 47、githubassets 28、objects 21、release-assets 20、avatars 20、gist.githubusercontent 18），core 控制面仅 18 次（其中 16 次属两轮 11/11 全灭）。守卫把被链路封死、换池救不回的资源域不通，与控制面故障混在同一计数，连续 2 轮就整池重建、`kill -9` 重启 ghrp；重启窗口端口没释放干净时还出现 `started pid=` 空（进程没留住）。
- **改法 A：守卫分级判据**。`ghrp_health_guard` 新增 `_hg_is_core` / `_hg_mark_bad`：致命 streak 只累计 `DOM_CORE`；asset/static 不通只记「资源域不通（不触发重建）」观察日志，不进计数、不触发整池重建。回归 `config.conf:143`「分组不触发换 IP/节点」与早先 C 组口径。`DOM_CORE` 为空（配置漂移）时保守判为致命，不漏控制面故障。
- **改法 B：启动存活复核**。`lib/ghrp.sh` `ghrp_start` 成功判定由「端口监听」收紧为「端口监听 + `pidof ghrp` 非空」双齐备；端口残留/旧 socket 误判不再记 started，进程没留住返回 1 记 ERROR。
- **改法 C：v4 模板候选面从「钉死 .133」改为「段前缀 ∪ 末位族」铺全**。根因：`hint_v4_tmpl` 旧实现把 185.199 各段统一补 `.133` 一个末位，且只认 185.199 段、未并入 151.101 PoP；实测 `.133` 位本链路全灭，活位是 `.153/.154/.215` 与 151.101 组，候选面只剩死位，双枪探针全灭、资源域在 `hint-all` 整行缺池（现场：hint-all 仅 core 5 域，6 个资源域无行；ghrp `-hint` 同缺）。配置拆为单一真源：`HINT_V4_FASTLY_NETS`（段前缀：185.199 四段 + 151.101 四个 PoP）、`HINT_V4_LAST_UC`（usercontent 族 133/153/154）、`HINT_V4_LAST_ASSETS`（assets 族 153/154/215）；模板按域类取末位族、段前缀取「本轮 A 记录反推 ∪ 内置全量」去重铺开，活不活仍由 `hint_score` 双枪判定，模板不判生死。`tools/check.local.ps1` 断言 14 同步：三配置在役、模板消费新变量并含 151.101、无 `printf ... .133` 写死末位、无「记录优先」不对称分支。
- **保留未动（非模块缺陷 / 暂不越界）**：stock 内核无 `ip6tables nat` 表，v6 无法纳管进分片，维持 v6 门判据；现役 `bin/ghrp` 内置地址表与取回的 win 仓 fork 源码逐字对不上（二进制内抓不到内置 GitHub/Fastly IP 串），源码基线未对齐前不拿 fork 重编覆盖现役二进制，二进内置兜底层缺口留待取到 android 现役真源后补齐。均不叠兜底。
- **取证更正（推翻早期「v4 Fastly 整段链路层全封」判定）**：两轮 root 裸连、带正确 SNI 的矩阵实测（185.199.108–111 × 末位 133/153/154/215；151.101.1/64/128/192 × 同末位），每个资源域都有 1–3 个 TCP+TLS 握手成功的活边缘（appconnect>0，回 200/301/302/404）；活位在 133/153/154/215 间随 PoP 与时间抖动，并非整段不可达。早期「root 裸连同 IP 也 000」只对被掐的 `.133` 位成立。
- **影响面**：`sentinel.sh`（守卫分级 + 两个判定函数）；`lib/ghrp.sh`（启动双复核）；`config.conf`（旧 `HINT_V4_EDGE` 拆为 `HINT_V4_FASTLY_NETS` / `HINT_V4_LAST_UC` / `HINT_V4_LAST_ASSETS`）；`lib/hint.sh`（`hint_v4_tmpl` 重写为段前缀∪末位族，默认值同步）；`tools/check.local.ps1`（断言 14 重写）；`features.md`（反代陈旧守卫一行 + 上游选路 v4 候选口径）；域名清单与探针阈值不变。
- **检索出处（§3.3）**：守护范式参照 `pantha704/snap-daily` `phone/keepalive.sh`（SHA `4fbf4bae…`，LICENSE MIT `f2cca960…`）与 `ardo-zapp/jacktor-audio` `service.sh`（SHA `476bdcd3…`）的 `pidof/pgrep` 判活拉起；分级口径沿用本仓 `DOM_CORE/ASSET/STATIC` 既有分组，未搬外部代码。
- **跨仓对标（§3.3 资源域解法核查，结论：借鉴重写受限、不可原样搬）**：
  - `zhidiansata/gitport-github`（HEAD `2a70924752c5c7ac2912c32307fa59be9bad63ca`，Apache-2.0，Rust+BoringSSL，仅 Windows）：`src/pool/route.rs`（`f604232e…`）IP 表按实测延迟排序、失败游标前移；`src/robot/hands.rs`（`6a333524…`）/`probe.rs`（`8716ea6c…`）下载域多候选并发竞速首胜即收；release/大文件另走内置 10 家公共镜像链竞价淘汰。运行期多 IP 竞速依赖其源码在手的 Rust 代理进程，本仓回源 `bin/ghrp` 是无源码预编译二进制、启动吃内存快照、运行期不重读磁盘候选，该钩子接不进去；镜像中继路线与本仓「不经第三方、本机回环」既定约束冲突（任务 #25 已连根删除第三方承载），不采纳。
  - `creazyboyone/FastGithub`（fork 自 `dotnetcore/fastgithub`，HEAD `f5425ec6750463f64f6b01d15d8010e0b53f94c4`，MIT，C#/.NET）：纯净 IP 解析 + 测速绑最快 IP + 本地 MITM `127.0.0.1:38457`，声明不翻墙、无镜像中继。源码核对：`DomainResolve/IPAddressService.cs`（SHA `95ad36fb…`）并行 TCP 测速、时延排序、坏 IP 缓存；`DomainResolve/DomainResolver.cs`（SHA `b64b550d…`）内存字典周期测速刷新；`Http/HttpClientHandler.cs`（SHA `61310bb5…`）`ConnectCallback` 枚举候选 IP **逐个建连、失败当场换下一个**，`ConnectAsync` 内 `SslStream` 出向 SNI 可切域名/随机/IP、证书策略按域配。前两层（解析优选/测速）与本仓 hint 思路对等；多出的是「建连时代码级逐 IP 回退 + 出向 TLS/SNI 可控」，这两点依赖其源码在手的 .NET 代理进程，本仓回源 `bin/ghrp` 为无源码二进制、无对应钩子。FastGithub 候选同样只来自 DNS，资源域拿不到自有段；候选全灭时它也抛「找不到任何可成功连接的 IP」，并不能突破 IP 层整段封锁。语言/运行期（.NET 桌面服务 vs Android Magisk sh）口径不兼容，不可原样搬。
  - `docmirror/dev-sidecar`（25.5k，LICENSE MPL-2.0 SHA `a612ad98…`，Electron/Vue + mitmproxy，core 为 vendor 子模块未展开）：DNS-IP 优选 + MITM；MPL-2.0 文件级 copyleft，且技术栈不可移植。
  - 中继类（`Aethersailor/cf-ghproxy-worker`、`taurusxin/ghproxy-go`、`gh4rib/SniProxy` dnsmasq+VPS 等）：请求落第三方 VPS/Worker 回源，绕过本机被封链路；与本仓约束冲突，仅留档不借鉴。
  - 检索词留档：仓库 `github proxy acceleration`、`github fastly sni bypass reverse proxy`、`FastGithub`、`dev-sidecar github accelerator`、`rchi FastGithub`；代码 `githubusercontent fastly ip pool proxy select`；Issue `raw.githubusercontent.com release-assets avatars timeout blocked China fastly`、`github raw release download slow unavailable proxy mirror`（Issue 语义索引 0 命中）。


## v4.9.1 (259)
- **根因：用户库只写了旧版路径，而且只装一次**。火狐只认 `AndroidCAStore` 里 `user:` 前缀的条目，该条目来自用户库目录；现版 Android（含本机 SDK 35）用户库是 `/data/misc/user/<id>/cacerts-added`，`/data/misc/keychain/cacerts-added` 是旧版 Conscrypt 的路径。现场实测：`keychain/cacerts-added/ab6d7867.0` 存在（462B，12-14 21:40 写入），而 `/data/misc/user/0/cacerts-added` 为空——官方 `installCertificate` 只落了 legacy 一处，火狐枚举 per-user 目录拿到空集，前台继续报「证书颁发者未知／未妥善发送中间证书」（`release-assets.githubusercontent.com` 直链）。
- **第二层根因：证书不是一装永逸，但代码当它是一装永逸**。`ff_trust` 注释写「条目落在持久分区，登记一次即可、重启后仍在，不挂常驻自愈循环」，实际用户库目录会被系统在重启、切换用户、清凭据时重建；只靠开机跑一次，之后整段时间都是假绿（`present=1` 与根指纹戳都对，per-user 却空）。
- **改法（唯一真源重构，不叠补丁）**：把 `service.sh` 里的 `ff_trust` 整体迁进 `lib/fftrust.sh`（该文件本就是火狐信任层唯一实现），由 `lib/env.sh` 统一载入，`service.sh` 不再本地定义。拆成三件：
  - `ff_ca_dirs`：列出 per-user 与 legacy 两处用户库目录，两处都写；
  - `ff_ca_audit`：查三处——`present=1` 能枚举 alias、每个用户库目录都有与 `ca.der` 一致的证书、火狐 Fenix(`shared_prefs`) 与 Gecko(`user.js`) 开关都为 true；缺项名打到 stdout；
  - `ff_ca_install`：官方 store 登记 → 同一张 CA 补进两处用户库 → `chown` 跟随目录 + `chmod 644` + 有目录标签就 `chcon` 沿用、没有才 `restorecon -RF` → 写火狐两处开关 → 落根指纹戳，任一步失败返回 1。
  - `ff_trust` 变成幂等巡检入口：audit 全过只记一行不重复登记，有缺项才补装、补装后再 audit 并如实记结果；进程快照对账（火狐启动早于登记就 force-stop 让它下次启动拿新信任集）原样迁入保留。
- **巡检调度**：`service.sh` 开机调用一次（原位置不变），`sentinel.sh` 每轮按 `ST_CERT_EVERY`（默认 900s，开关 `ST_CERT=1`）复用同一入口。只做 1 次 `app_process` + 目录 `md5sum` + `grep`，稳态开销可忽略。
- **借鉴出处（§3.3 检索）**：`manhgdev/RootCAInjector` 的 `post-fs-data.sh` / `service.sh` 给出「per-user + legacy 两处都写、权限跟随目录、`restorecon -RF` 自适应上下文」；其没有周期巡检（只做文件变化监听与 zygote 轮询），周期巡检按本模块哨兵既有结构自建。
- **影响面**：`lib/fftrust.sh`（新增证书层 4 个函数）；`lib/env.sh`（统一载入）；`service.sh`（删除本地 `ff_trust` 与 `HELPER`/`CA_PEM`/`CA_STAMP` 定义，调用点不变）；`sentinel.sh`（新增周期块）；`config.conf`（新增 `ST_CERT` / `ST_CERT_EVERY`）；`features.md`（用户库信任口径 + 新增证书巡检一行）；`tools/check.local.ps1`（新增 5 条断言：三件套在两处目录、无 service 本地定义、哨兵周期、不硬编码标签、配置在役）。

## v4.9.0 (258)
- **根因 A（v6 出站未被纳管，属既有缺陷、非上版引入）**：v4 出站靠 `iptables nat OUTPUT` 的 188 条 `REDIRECT` 送进 `ciadpi:1081` 分片，v6 出站没有任何等价手段——内核缺 `ip6table_nat`，无法把 v6 重定向进分片链路。实测 `ip6tables -t nat -S` 返回 `can't initialize ip6tables table 'nat': Table does not exist`，同机 `iptables nat OUTPUT` 有 188 条重定向、`ip6tables nat OUTPUT` 空。后果：v6 候选是裸连，SNI 抽样下「探针此刻通、几秒后死」——raw 的 `8001::154` 两轮都 301（0.55~0.73s），同刻 `8000/8002::154`、`8001::153` 全 000 3.002s；ghrp 取用 `8001::154` 时日志 `dial tcp [2606:50c0:8001::154]:443: i/o timeout`。而旧池里 raw / release-assets 两条候选全是 v6，整域因此 502。
- **改法 A：新增纳管门 `hint_v6_managed`**，判据只看 `ip6tables -t nat -S OUTPUT` 能否执行；`_hb_v6` 由 `hint_v6_exit && hint_v6_managed` 共同决定。stock 内核上 v6 不再参与候选生成，自动降级为 v4 单族；某域 v4 全灭时留空交 `-seed` 与哨兵 `ghrp_health_guard` 重建，不拿管不到的值顶位。出处：`2dust/v2rayNG` `RootProxyManager.kt` 原生注释 *Most stock kernels have no ip6tables nat table: skip cleanly instead of failing*，其对 v6 只有 TUN（hev-socks5-tunnel）或 `ip6tables filter REJECT` 黑洞两条路，不存在 ip6 nat REDIRECT 写法；本模块不引 TUN、不黑用户其它应用的 v6，故只能「管不到就不进池」。
- **根因 B（候选准入两族不对称，模块真缺陷）**：`hint_v6_tmpl` 是「本轮记录号 ∪ 内置 `HINT_V6_EDGE` 全量」，`hint_v4_tmpl` 却是「记录非空就只用记录，内置仅记录为空时兜底」，且 `hint_doh_one` 对 A 应答只 `head -n 2`。现场：raw 的 DoH A 回 111/108/109/110 四条，本轮实得网段只剩两条，另两段（109/110）永远进不了候选；而同刻 109 正是最快那条（301/0.570s ssl=0），110 是最差那条。等于把候选面交给上游回包顺序。
- **改法 B：`hint_v4_tmpl` 与 v6 口径对齐**——本轮 A 记录里的 `185.199.X` 段 ∪ 内置 `HINT_V4_EDGE` 全量，按段号去重后统一补 `.133`；`sort -u` 去重，不再有「记录优先」分支。
- **改法 C：双枪确认（抖动剔除）**：新增 `hint_tls_once`，`hint_score` 改为 1 次 TCP 预筛 + 2 次完整 TLS 复核（两枪间隔 2s，同目标共 3 次连接，落在 §16「同目标 2 秒内不重复、每分钟 ≤4 次」预算内），两枪都过才写 score、取较快耗时；单枪通过一律视为抖动样本不进池。这条针对的正是「探针在池子底部通过、ghrp 取用时已死」的来源。分片搬到用户态的方向（`OutlineFoundation/outline-sdk` `transport/tlsfrag`，Apache-2.0）经核实需要 Go 源码，而本仓库 `src\` 无任何 `.go`、`bin/ghrp` 是预编译二进制（见 v4.7.x 条目），重写超出本次范围，故本次只在判据层把「管不到的族、抖动的值」挡在池外。
- **影响面**：`lib/hint.sh`（新增 `hint_v6_managed`、`hint_tls_once`，改 `hint_v4_tmpl`、`hint_score`、`_hb_v6`）；`tools/check.local.ps1` 新增 4 条断言（纳管门、双枪、模板对称、族别配额）；`features.md` 上游选路口径补齐；`tools/toolchain.manifest.json` 纳入索引（`build.ps1` 回源真源，此前未跟踪触发 §8）；config 与阈值不变。

## v4.8.8 (256)
- **根因：候选准入沿用上一轮成功记录，本轮已死的 IP 仍占主池前排**。现场证据：avatars 候选 `2606:50c0:8000::154` 排池首，本轮直连 code=000、3.002s 超时，好值缓存却记 0.507s、仅 42 秒前探活成功。四层放行死候选：① 好值缓存命中 GOOD_TTL(300s) 直接复用旧耗时，跳过 TCP 预筛与 TLS 复核；② 主池不足 HINT_DEPTH_MIN 时从 spare 档（证书自证过、本轮响应/耗时不过）补位后排；③ 本轮构建为空沿用旧 hint-all；④ ghrp 上游是启动时内存快照，运行期不重读磁盘。
- **准入口径改为只认本轮实测**（借鉴 FastGithub `IPAddressService.GetAddressesAsync`：历史+新解析合并集合全部并行真连，连不上的滤掉，时延缓存不决定生死；思路借鉴、按 Android sh / uid 2000 / `--resolve` 重写，未搬代码）：两级判据 TCP 443 预筛 → 完整 TLS 复核（证书自证 + 响应码 + 耗时），本轮未通过的候选不沿用旧记录、不做次优补位；好值档（good_get/good_set/good_clear/good_gc/GOOD_DIR/GOOD_TTL）整档删除，spare 档（spare_set/get/clear/gc/SPARE_DIR/SPARE_TTL）与 depth_min 补位整段删除；限流拒绝分支只跳过、不写 score、不 neg_mark；负缓存键纠正为「域+IP」不跨域复用。深度缺口由哨兵 `ghrp_health_guard` 周期巡检、连续陈旧后重建池喂新快照补上。
- **同步骨架新判据后暴露并清零两类历史遗留**：`common/functions.sh` 7 处 shell `[ "x" == "y" ]` 改 POSIX `=`；`ghrp.log` 两处 `chmod 666` 改 `chown 2000:2000` + `0600`（ghrp 以 uid 2000 降权回写，other 位不许写）。
- **骨架 23b 方言判据修正误伤**：旧逐行正则把跨行 awk 程序体内合法的 `==`/`function`、标记串里的 `<<<` 误判为 bashism。改为引号状态机逐字符扫描、状态跨行延续，引号内屏蔽为空格；`selftest-check.ps1` 补 `ExpectNot` 负向分支与「awk 程序体不误伤」探针，20 探针全命中、0 漏检。
- **影响面**：`config.conf` 退役 `HINT_DEPTH_MIN`/`GOOD_TTL`；`service.sh` 去掉 good_gc/spare_gc 启动回收；`features.md` 上游选路口径对齐；设备上旧 `goodcache/`、`sparecache/` 目录新代码不再读写，卸载随 `/data/adb/ghsni` 整目录清除。

## v4.8.6 (254)
- **根因：`service.sh` 的 mkdir 单实例锁失效，三个实例同时在跑，ghrp 被反复重建，443 出现拒绝窗口**。
  现场：02:34 验收功能 26 项中 2 项失败（`sentinel.sh` 实例数 2、`raw.githubusercontent.com` 000 12s），
  原地复测 7 项失败（raw/avatars/objects 全 000、耗时 0.0007~1.403s）；02:36:38 抓到
  `ps` 里 25017 / 27391 两份 `sh service.sh` 并存，02:35:50 的锁文件里 pid=9673 也是活的
  `sh service.sh`（还挂着 `ghrp -addr 127.0.0.1:443` 子进程）；同一时刻 `/proc/net/tcp` 有
  `0100007F:01BB` 监听、`ghrp.log` 有成串「启动参数 … hint 载入」重建行——000 是重建窗口里的
  拒绝连接，不是 443 没起、也不是证书问题。
- **锁的两个真漏洞**：① EXIT trap 写死在共享路径 `ghsni-svc.lock(.d)` 上、不校验持有者，先退出的
  实例会把活实例的锁删掉，新实例于是又进得来（trap 还会被子 shell 继承，任一子进程退出同样删锁）；
  ② `mkdir` 成功到 `echo $$` 之间有几毫秒空窗，这期间目录在、`ghsni-svc.lock` 无内容，后来的实例
  判成「残锁」直接 `rm -rf` 再抢。sentinel.sh 在 v3.9.1 已经因同一类野锁问题改成 PID 选主
  （注释里记着实测 3 个哨兵并存），`service.sh` 一直没跟上，属旧机制残留。
- **改法**：① `service.sh` 退役 mkdir 锁与 trap，改「按 PID 选主」——扫同模块 `service.sh`，比我
  pid 小且活着就 `exit 3`，比我大的（重复/残留）直接 `kill -9` 接管，锁文件不再产生；
  ② `fallback.sh` 去掉 `SVCLOCK` 变量与目录判据，改为看 `service.sh` 进程在不在；
  ③ `deploy.ps1 -Start` 先停实例再拉起（选主语义下老实例活着时新实例必 `exit 3`，不先停就装完仍是
  旧代码），并把进程回读扩到 ciadpi / sentinel / ghrp 三件，缺一即抛错。
- **只按绝对路径认进程是第二个真漏洞**：`deploy` 用 `sh $MODDIR/service.sh`，哨兵重拉和手工热加载
  常用 `cd $MODDIR && sh ./service.sh`，命令行里只有 `./service.sh`。按 `"$MODDIR/service.sh"` 精确
  grep 会完全看不见它们——实测手动连开两次，30392 / 30946 两份并存，选主一次都没拦（日志里没有
  「已在运行」行）。改法：新增 `lib/proc.sh` 做归属判定唯一实现（命令行含 `service.sh`，且绝对路径
  等于本模块、或相对路径 + `/proc/<pid>/cwd` 等于本模块，自己除外），`service.sh` 选主、`fallback.sh`
  的 guard 前置判断、`service.sh --stop` 全部走它；`deploy -Start` 改调 `service.sh --stop`，不再自己
  `pkill`（两处各写一份归属判据必然漂移，且 `pkill` 同样匹配不到相对路径起的实例）。
- **验收端第三个缺陷：触发后「立刻复测」把重启窗口量成 000**。本模块启动要重建上游池再起 ghrp，
  秒级窗口里 443 是拒绝连接（耗时 0.7~1.7ms），复测反而从 7 项 000 涨到 11 项 000，结论永远红。
  改法：`verify.ps1` 新增 `Wait-ReverseListen`，触发后轮询 `/proc/net/tcp{,6}` 里
  `:01BB 00000000:0000 0A` 直到监听就绪（上限 30 秒），就绪才复测；超时照样判失败并把「30 秒内回环
  443 未监听」写进结论，不静默跳过。

## v4.8.5 (253)
- **火狐前台 unknown CA 的根因是登记时序，不是证书本身**：现场互相印证——模块根 ECDSA P-256 /
  `CA:TRUE pathlen:1` / KU 含 Certificate Sign、`subject_hash_old=ab6d7867` 与文件名一致、叶子
  链深 1、Windows `openssl verify` 返回 `0 (ok)`；系统库两条轨（`/system/etc/security/cacerts` +
  `/apex/com.android.conscrypt/cacerts`）都 bind 自 `/adb/ghsni/ca/store`、stock 146 份齐全；
  Fenix `pref_key_allow_third_party_cert_roots=true`、Gecko `user.js` 两行都在；helper
  `status` 输出 `present=1 / alias=user:ab6d7867.0`，以 uid 10387 直读
  `/data/misc/keychain/cacerts-added/ab6d7867.0` 也成功（DAC 与 SELinux 均无拒绝）。唯一对得上
  现象的是 `ghrp.log` 里成串 `remote error: tls: unknown certificate authority`，即火狐主动发
  `unknown_ca`——它枚举的是旧信任集：企业根只在 NSS 初始化时导入
  （`mozilla-firefox/firefox` `security/manager/ssl/EnterpriseRoots.cpp` →
  `GatherEnterpriseCerts`，JNI 走 `EnterpriseRoots::GatherEnterpriseRoots`），运行中的进程不会
  重新枚举；手机重启后 `service.sh` 先登记、火狐后启动，错误随即消失——这条实测把根因钉死。
  改法（`service.sh` `ff_trust`）：① 幂等门改为「helper `status` 能枚举出 `present=1` **且**根部
  md5 与 `ca/.installed` 时间戳一致」才跳过，不再用「文件存在」当已就绪；② 登记成功写
  `ca/.installed`（根指纹），换根即失效重登记；③ 登记后做进程快照对账：火狐进程启动时间
  早于登记文件落盘时间，就 `am force-stop org.mozilla.firefox`，让它下次启动读新信任集——
  这是唯一根治手段，进程内没有注入点；④ 删掉 `LEGACY_DIR=/data/misc/user/0/cacerts-added`
  及其按 hash 清残留的整段（那是旧版裸拷路径的兼容分支，SDK35 上 provider 根本不扫它）。
  `uninstall.sh` 同步删掉同一目录的清理行，口径一致。
- **验收假绿（资源域之外的第二个假绿点）**：`verify.sh` 9.1 只验「alias 能被枚举出来」，helper
  又是 system 身份自验，于是「登记成功但火狐进程仍是旧快照」这种情况被判 OK，前台照红。
  9.1 后新增 9.1.1「火狐进程快照」：读 `FF_PKG` 的 pid、比对 `/proc/<pid>` 的 mtime 与
  `ca/.installed` 的 mtime，火狐启动早于登记就判 FAIL 并直接给出「结束该进程后重开火狐」；
  火狐未运行时判 OK（下次启动必读当前库）。判据不靠 `Start-Sleep` 等待、不靠重启设备。
  对照来源：`mozilla-firefox/firefox`（MPL-2.0）`security/manager/ssl/EnterpriseRoots.cpp` 的
  Android 分支；第三方脚本 `dmitryshelomanov/lenswire`（无 LICENSE，仅借鉴思路）装完 CA 后
  显式 `am force-stop` 目标浏览器的做法与本轮判据同向。落地方式：借鉴重写，未搬任何代码。

## v4.8.4 (252)
- **验收连通性手抄三域、资源域漏探（缺陷 A，假绿根因）**：`verify.sh` 连通段只写死
  探 `github.com` / `raw.githubusercontent.com` / `gist.github.com`，落地层虽遍历全清单，
  连通性却没跟上——其余 8 域（api/codeload/uploads/avatars/objects/release-assets/
  githubassets/gist.githubusercontent）不探，资源域 502 时验收照样全绿。
  改法：连通段改为从 `GHRP_DOMAINS` 派生逐条实测，口径 2xx/3xx 通；4xx 只在资源域
  （usercontent/githubassets）算正常（根路径本就 404），主域 4xx/5xx/000 判 FAIL；
  汇总一项「全域连通」。`features.md` 三个代表域验收项合并为「全域连通」。
- **反代上游快照陈旧、资源域整域 502（路线三，二进制边界内根治）**：现场矩阵钉死——
  v6 Fastly PoP 在本网络间歇阻断、可用集合 30s 内轮换，探针复核 000 全是 3.0s 建连超时、
  `ssl_verify_result=0`（非证书问题），探针口径没有误杀。机制根因：ghrp 上游是启动时
  `-hint`/`-seed` 喂入的内存快照，二进制运行期不重读磁盘；快照里那条 PoP 抖坏后手里
  没有新鲜备选，单候选一抖即整域 502（日志「全部候选失败（1 个）」）。
  改法（不重写二进制、不兜底直连）：
  ① 启停唯一实现抽到 `lib/ghrp.sh`（`ghrp_allow_suffix` + `ghrp_start`），开机拉起与哨兵
  热重启共用同一份参数拼法；② `lib/hint.sh` 新增 `hint_refresh`：强制重建池落盘（绕过
  缓存 TTL 沿用旧快照的分支），清好值长留缓存重新实测、负缓存保留不重复打刚探死的域；
  ③ 哨兵新增 `ghrp_health_guard`：周期经本机回环反代逐域实测，连续 `ST_GHRP_FAILS` 轮
  仍有域不通，就 `hint_refresh` 重建池并只热重启 ghrp 喂新快照，不重拉 ciadpi/规则
  （主路径自愈归 fallback/revive_guard，两处不抢动作）；刷新按 `ST_GHRP_RETRY_EVERY`
  节流防崩溃循环。配置：`ST_GHRP_EVERY=120`、`ST_GHRP_FAILS=2`、`ST_GHRP_RETRY_EVERY=300`、
  `ST_GHRP_TO=8`。
  残留限制（已在代码注释写明）：ghrp 二进制不支持运行期重载上游，换节点必须重启进程，
  这一下有断连窗口；无断连的活动池实时选路要换选路实现。对照 GitHub 现成方案：
  `shiftwinting/FastGithub`（内存活动池 + DNS 层每次请求实时挑健康最快 IP + 后台全扫/复扫）、
  `djylb/upstream`（Go 上游池库，主动/被动健康检查 + 运行期增删成员不重启）都是活动池
  模式，前提是选路方每次能查活动池；本模块 ghrp 是预编译二进制、不可重写，故本轮只在
  边界内做触发式刷新，活动池路线留待选路层可改时再迁。
- **快照深度退化成 1 条、单个 PoP 抖动即整域 502（本轮主修）**：`hint_build` 每域只从
  `score` 里取「整条链路通过」的候选，没有「证书已自证、但本轮响应码/耗时不过」这一档；
  任何一轮抖动后某域可能只剩 1 条通过，快照深度退化成 1，而 ghrp 运行期不重读磁盘，
  那条 PoP 一抖就整域 502 到 `HINT_CACHE_TTL` 到期或哨兵重建。现场证据：`hint-all` 里
  `release-assets` / `avatars` / `gist`（raw 侧）都只剩 1 条，日志「全部候选失败（1 个）」。
  改法（分层池，不放松证书门）：`hint_score` 在证书自证已过、响应码/耗时不过的分支落
  spare 备用档（`SPARE_TTL=120`），`hint_build` 每域主池深度小于 `HINT_DEPTH_MIN`（新配置，
  默认 3）时按 spare 实测耗时升序补位。顺序仍主池在前，ghrp 逐个尝试，前面的活着补位
  付不出代价；投毒/伪造地址在证书自证那一步就出局，进不了 spare。
- **v6 出站未纳管 ciadpi（缺陷 C）定案：不可修，如实记录**。只读排查结论二元化——
  ①代码层：运行时规则全部 `iptables`（v4），全仓 `.sh` 零 `ip6tables` 调用，
  `lib/cover.sh` 网段正则只认 v4 CIDR，ciadpi 监听钉在 `-i 127.0.0.1`、`-p 1081`；
  ②设备层：`ip6tables -t nat` 报 `Table does not exist`、`/lib/modules` 无 `*nat*`，
  即内核缺 `ip6table_nat`，补规则必无效；③上游层：`hufrea/byedpi` 的 `proxy.c` 确实
  先 `SO_ORIGINAL_DST` 再 `IP6T_SO_ORIGINAL_DST`，支持 v6 原目标解析，但前提是包能经
  nat/redirect 进来，且源码没有 TPROXY 分支。故 v6 当前不纳管不是漏写规则，是内核硬约束；
  现有 v6 故障（`i/o timeout`，全程无 RST、无 `ssl_err`）是 PoP 可达性问题，与 SNI、证书、
  分片均无关，纳管 v6 分片也治不了。残留限制如实写明：v6 只作反代上游候选，不受分片接管。
- **验收 IPv6 判据假绿（缺陷 C 连带）**：`tools\verify.ps1` 原来只要脚本里出现
  `ipv6|ip6tables|disable_ipv6|ENABLE_V6` 字样就判「已接管 v6」。对本模块是双错——
  既没真接管出站，本案也不存在客户端 v6 绕过（受管域 hosts 恒指 `127.0.0.1`，浏览器
  根本不解析 AAAA）。改为区分两种合法形态：真接管（`ip6tables` 增删规则 / `disable_ipv6`
  写 1）与纯反代落地（受管域落地到本机回环），都不满足才 WARN。
- `tools\check.local.ps1` 新增第 15 段（验收覆盖全清单）与第 16 段（巡检链路：启停收口
  到 lib/ghrp.sh、hint_refresh/ghrp_health_guard 定义与挂载、巡检不重拉 service.sh、
  四项配置在役），第 17 段（快照深度下限：`HINT_DEPTH_MIN` 在役、spare 三件套齐、
  `hint_score` 失败分支真的落 spare、池选择真的引用它、service.sh 真的回收）；seed_get
  调用点判据随启停平移改挂 lib/ghrp.sh。
- 影响面：`verify.sh`、`features.md`、`sentinel.sh`、`lib/hint.sh`、`lib/ghrp.sh`（新）、
  `lib/env.sh`、`service.sh`、`config.conf`、`tools/verify.ps1` 与私有判据；不涉及
  ghrp 二进制、CA 与分片层。

## v4.8.3 (251)
- **候选池被清洗成空（根因）**：`hint_get` 用 `printf '%s'` 落盘，整池是「一行未终止」的文本；
  `_pu_clean_hint` 用 `while read` 消费，读到无换行的最后一行时 `read` 返回非 0，循环体一次都不执行，
  `_tmp` 为空后被 `mv -f` 覆盖——池直接变 0 字节。现场：`wc -lc` 为 `0 1356`（有内容、0 行），
  跑一次 `purity_reconcile` 立刻变 `0 0`，再 `hint_get` 重建回 1572 字节、仍是 0 行。
  后果是每个整点哨兵清洗一次就把池清空，下次 `service.sh` 重启 ghrp 拿空池，
  只能回落自解析的投毒值，前台表现为资源域全部打不开。
  改法：`hint_build` 输出改为每域一行、`hint_get` 落盘带行尾换行；`_pu_clean_hint` 读到 0 行
  判为读失败，保留原池不覆盖并报 ERROR（空读不是"清洗成功"）。
- **主站/资源域 400（根因）**：`hint_score` 判据本身按「域 + IP」成立
  （现场实测 `20.205.243.161`：uploads 302、github.com 400、codeload 400，判据对三域都正确回 rc=1），
  但 `_hb_dir/score` 只记「IP 耗时」，第 483 行 join 又只按 IP 匹配，等于把 uploads 那一条
  "通过"广播给了 github/api/codeload/gist 四个池——161 就这样进了主域候选，ghrp 选中即透传 400。
  改法：探活不再按 IP 去重复用结论，改为逐「域 × IP」探活；`score` 落三字段（域 IP 耗时），
  join 键同步改成「域 IP」；负缓存同样从 IP 键改成「域 IP」（旧写法一个域探死会把别的域一起拉黑）。
  限流仍走 `rl_allow`：被拒只跳过、不判死，该域上一轮好值在 TTL 内就沿用。
- `tools\check.local.ps1` 新增第 14 段五条判据：`_hb_dir/ips` 不得复活、`score` 必须三字段、
  join 键必须是「域 IP」、池输出必须带行尾换行、purity 必须有 0 行拦截。实测 5 条全 OK。
- 影响面：只动 `lib\hint.sh`、`lib\purity.sh` 与私有判据，不涉及 ghrp 二进制与证书层。

## v4.8.2 (250)
- **火狐信任看护拆成独立入口**（`verify.ps1` 第 [5] 项「单实例」失败的真因）。
  现场：同时挂着 3 份 `sh /data/adb/modules/github-sni-bypass/service.sh`
  （pid 7372/21200/22607）。根因是 `ff_pref_watch()` 用 `( … ) &` 起子 shell，argv 仍是
  `service.sh`，每热重启一次就多留一个每 5 秒轮询的壳、最长留 1 小时——撞单实例判据，
  也白耗电（三份壳同时在跑 `pidof firefox`）。
  现拆为：`lib/fftrust.sh`（`ff_pref`/`ff_pref_js` 唯一实现，从 `service.sh` 整段搬走）、
  `lib/ffwatch.sh`（独立 argv 的看护本体）、`service.sh` 只 `nohup sh lib/ffwatch.sh`。
  单实例用 `/data/adb/ghsni/ffwatch.lock` 目录锁（`mkdir` 原子），锁内记 pid：
  上次被 `kill -9` 留下的死锁靠 `kill -0` 判活后清掉，不会永久挡住下一轮补写。
- `clean.sh` 停服时按命令行特征杀掉 `lib/ffwatch.sh` 残留：它不占端口，
  不会被端口/pid 检查发现，但会让空转的轮询留在后台。

## v4.8.1 (249)
- **证书挂载判据收口到火狐官方实现**（删掉自写正则，不再两套判据）。
  官方 `mozilla/gecko-dev` 的 `EnterpriseRoots.java`（blob `0aacef39…`）只做四步：
  `KeyStore.getInstance("AndroidCAStore")` → `ks.load(null)` → `isCertificateEntry(alias)`
  → `alias.startsWith("user:")` → `getEncoded()`。模块原来的 `matchUserAliases()` 另加了一层
  `^user:[0-9a-f]{8}\.[0-9]+$` 正则，等于挂载目标与挂载校验各说各话：官方认、私有口径不认时，
  `verify.sh` 会报「未枚举出 user: alias」而火狐其实能用。
  `CertHelper.gatherEnterpriseRoots()` 现按官方原文逐行搬入（仅去掉 `@WrapForJNI`，该注解类只在
  Gecko 工程内存在），并把别名一并记下用于自检输出 `roots=<n>`。
- **补 `src\helper\build-dex.ps1`**：`bin\cert-helper.dex` 之前没有任何脚本能重建，
  改了 Java 装上去的还是旧 dex，且不报错。现 javac(17) → jar → d8 一条链走完，
  中间产物落系统临时目录，不进程仓库。本次重建 dex 9264B（旧 8016B）。
- `service.sh` 的 `ff_trust()` 不再把 helper 输出丢进 `/dev/null`：失败时打
  `ERROR 证书挂载失败: ok=0 detail=…`，成功时打 `alias=… roots=…`，挂载有没有生效当场可查。
- 官方源码原文（`EnterpriseRoots.java` / `EnterpriseRoots.cpp`，MPL 2.0）落
  `src\helper\reference\`，作为口径可核对来源；`src\` 原本就不进包，不影响包体。
- `check.local.ps1` 第 13 段钉住三件事：取证书必须走官方口径、不得再出现自写 `user:` 正则、
  dex 必须可重建且体积合理、两份官方参考在册。

## v4.8.0 (248)
- **防空池回退保护**（重构后「主页能进、资源页全挂」的第二根因）。现场证据：服务启动早期
  meta/DoH 未就绪，`hint_build` 一轮为空；`hint_get` 旧逻辑只在新值非空时写盘，但空池会被
  `hint.ttl`(120s) 缓存命中放大，整段时间 `hint-all` 为 0 字节、ghrp 无上游候选；`seed_get`
  更直接，构建为空时 `rm -f` 把旧种子一起删掉，核心域也丢兜底。两处都改为：本轮结果为空但
  旧文件非空时沿用旧值，不覆盖、不删旧；只有新旧皆空才清空。
- `tcp_pre` 对 v6 候选补 `-6`：不带族别标志时 curl 可能经 v4 出口去连 v6 字面地址，连不上被
  误判出局（v6 预筛漏族别标志是资源域候选被整批淘汰的潜在原因）。
- 火狐企业根开关落地到 `user.js`（v4.7.9 代码改动随本版装机）：`prefs.js` 会被 Gecko 退出
  回写冲掉，`user.js` 是启动时强制应用、不被回写覆盖的唯一持久层，两个 profile 目录都写。

## v4.7.9 (247)
- **修复「火狐第三方根开关永远写不进去」的真因**（v4.7.8 装机后前台实证）。
  取证：`ghrp.log` 累计 **443 次 `tls: unknown certificate authority`**；
  `8uojmulc.default/prefs.js` 只有 `security.enterprise_roots.auto-enabled`，
  没有 `security.enterprise_roots.enabled` → Gecko 不采信模块 CA，资源域每个请求
  都在握手阶段被拒，浏览器重试累积成「二三十秒加载不出来」。
  根因是 `ff_pref()` 第 95 行 `pidof` 早退：用户几乎总开着浏览器，服务每次启动
  都在跑 → 整段写入含 `ff_pref_js()` 一起被跳过，`prefs.js` 从来没被写过。
- 新增 `ff_pref_watch()`：火狐运行中时挂一个后台 watcher（每 5s 一次 `pidof`，
  上限 1 小时），一旦火狐退出立刻补写 shared_prefs 与所有 profile 的 `prefs.js`。
  `ff_pref()` 的早退分支改为挂 watcher 后返回，不再「下次未运行时补写」这种永不到来的承诺。
- 设备侧已实测补写成功：`prefs.js` 第 110 行 `security.enterprise_roots.enabled = true`。

## v4.7.8 (246)
- **修复 `lib/env.sh` 被截断的致命语法错**（这是「主页能进、所有资源页进不去」的主因之一）。
  第 12 行原本是 `[ -n "$MODDIR" ] || MODDIR=$(...)`，历史改动把两行说明注释硬插进
  `||` 与命令之间，`||` 后只剩行尾注释 → 语句悬空。设备实测报错：
  `lib/env.sh[13]: ... inaccessible or not found`、`fallback.sh[207]: no closing quote`。
  后果：`env.sh` 载入即失败 → state/meta/cover/probe 整条 lib 链的变量与函数缺失 →
  服务半残、`ghrp` 起不来、只剩 ciadpi 在跑；前台表现就是主页（老连接）能进、
  资源页（需要 ghrp 新建反代）全挂。改为 `if [ -z "$MODDIR" ]; then ... fi` 闭合结构。
- 全仓 `(\|\||&&|;)\s*#` 扫一遍，仅 `common/functions.sh` 的 `case` 分支末尾注释命中，
  该写法在 `;;` 之后合法，不动。

## v4.7.7 (245)
- 好值缓存键从「IP」改为「域名 + IP」。现场证据：v4.7.6 收紧响应码后 `hint-all` 里
  `github.com` 仍首选 `20.205.243.161`（实测 400）。根因是 `good_get/good_set/good_clear`
  只按 IP 做键：161 对 `api.github.com` 回 200 就被写成「161 是好值」，`github.com` 探活
  第一级直接命中缓存、跳过响应码复核，坏边缘于是稳定排第一。
  一个 IP 能不能服务某个前端，是按域成立的（161 对 api 200、对 github 400），键必须带域名。
- `check.local.ps1` 第 12 段判据同步：三级判据断言改为 `good_get "$_hs_k"` / `good_set "$_hs_k"`，
  并把「好值键=域名+IP」写进 OK 描述，防止再退回纯 IP 键。

## v4.7.6 (244)
- 响应码判据收紧：`hint_score` 原来 2xx/3xx/4xx 一律算可用，把「对主域回 400 的坏边缘」
  也判成可用并排到候选第一。现场证据：v4.7.5 装机后 github.com 首选 20.205.243.161，
  前台与 curl 全是 400；换 20.205.243.166 立即 200。
  改为：主域（github/api/codeload/uploads/gist）必须 2xx/3xx；4xx 只对资源域放行
  （raw/objects/release-assets/githubassets 的根路径本身就是 404）。

## v4.7.5 (243)
- 撤掉 `tcp_pre` 的 `0.000*` 判假（v4.7.2 引入的回归）。现场证据：`hint-all` 被清成
  0 字节、候选池全灭，ghrp 只能回落到自解析值（日志里 gist 的候选是 `8.7.198.45` 投毒），
  前台表现为「主页能进、资源页全进不去」。
  机理：443 预筛下，落在 REDIRECT `/28`、`/32` 网段里的候选 `time_connect` 塌到 `0.000x`，
  但那不是假节点——流量被劫进 1081 后由 ciadpi 按原始目标分片出站，真实可用，只是
  连接耗时量成了环回值。判假等于把这一类可用候选整批淘汰。
  判假改回只认「完全量不到」：curl 失败时 `time_connect` 恰好是 `0.000000`。
- 预筛端口仍保留 443（v4.7.2 的收益不变：fastly 段 80 不可达、443 可达）。

## v4.7.4 (242)
- 火狐企业根开关补 Gecko 层。前台实证：装机后浏览器打开 `release-assets.githubusercontent.com`
  报「证书颁发者未知，属于自签名证书」。逐层取证：模块 CA 已在系统库（`ab6d7867.0`）、
  CertHelper 已登记 `user:ab6d7867.0`、Fenix 的 `pref_key_allow_third_party_cert_roots` 已是
  true、用模块 CA 验叶子链 `verify=0`（issuer `O=github-sni-bypass; CN=github-sni-bypass Local Root`）
  —— 链路和证书都对，缺的是 Gecko 侧 `security.enterprise_roots.enabled`。
  新增 `ff_pref_js`：遍历 `/data/data/<pkg>/files/mozilla/*/prefs.js` 幂等置该键为 true，
  保留原属主与 SELinux category；`ff_pref` 不再因 shared_prefs 缺失而早退，两层都写。
- `ff_pref` 结构修正：shared_prefs 分支改为内层条件，属主读不到只记日志不整体返回。

## v4.7.3 (241)
- v6 边缘号段改为「本轮 AAAA 记录号 ∪ 内置 8000..8003」，不再"记录非空就只用记录"。
  根因：raw.githubusercontent.com 的 AAAA 只回 8001 一个 PoP，旧写法只生成 `8001::153`、
  `8001::154` 两条，153 探活失败后候选池只剩 1 条（那一抖 raw 直接 000，实测两轮全死）；
  同段 objects/release-assets 能拿到 8000/8002/8003 号，4 条候选全过。Fastly 四个 PoP
  是同一 anycast 服务，号段必须给满才能让可用排列进候选。

## v4.7.2 (240)
- TCP 预筛端口 80 → 443（根因修复）。原 `tcp_pre` 固定探 `http://ip:80/`，实测 fastly 段
  （185.199.x / 2606:50c0）的 80 在本链路整体不可达，而 443 通（githubassets 4/4 可达、
  v6 的 8000..8003::215 四个 PoP ping 全通 RTT 219–261ms）。预筛探 80 等于把能用的候选
  在第一步全灭，候选池只剩极少数幸存者，前台就表现为「v6 明明通却总选到 v4 / 000」。
  改探 443，并加 `0.000*` 判假（环回假值 <1ms 到 GitHub 物理不可能），不让假快节点占前排。
  443 不会被劫走：REDIRECT 是按具体 /28、/32 网段匹配的，且 185.199.0.0/16、151.101.0.0/16
  有 `ghsni-nofrag` 的 RETURN 放行。
- ciadpi 参数单一真源收口：删掉 `config.conf` 里另写的一整行 `ARGS="..."`。env.sh 先载入
  config，`service.sh` 的 `${ARGS:-...}` 因此永远取不到 `ST_CIADPI_EXTRA`，改切法等于改不动。
  现在只留 `ARGS_BASE` 组装入口，出站切法唯一由 `ST_CIADPI_EXTRA` 决定（实测 `-o 1+s:1`
  已进 argv）。
- 候选配额与缓存调优：`HINT_V6_MAX` 2→4（覆盖 8000..8003 全部 PoP，压掉「先撞差 PoP 等
  6s 才回退」的 502）、`HINT_CAND_MAX` 3→4、`HINT_STABLE_TO` 2→3（v6 RTT 249ms 下完整
  TLS 常在 1s 以上，2s 会把能用但稍慢的边缘判死）、`TTL_MIN` 30→120（每半分钟一轮 40+ 次
  全量 TLS 握手纯耗电）。
- 新增 `TCP_PORT` 配置键（默认 443），预筛端口不再写死在函数里。

## v4.7.1 (239)
- 准入判据换成证书自证：`lib/hint.sh` 的 `hint_score` 增加 `ssl_verify_result` 判定，
  只有证书链验过（=0）且该域实测 2xx/3xx/4xx 才算纯净可用。投毒地址拿不出 GitHub 官方
  证书，在这一步直接出局；Fastly 承载的合法边缘（151.101/185.199）证书同为官方签发，
  不再被"段不属于 GitHub"误杀。
- 归属门降级：`hint_build` 两处 `ip_pure ... || continue` 移除，CIDR 段只由 `gh_ip_ok`
  做成本粗筛，不再当准入闸（根因：旧写法把合法边缘判不纯踢出，资源域候选枯竭）。
- 出站切法单一真源 `ST_CIADPI_EXTRA`（config.conf）：固定 `-r 1+s:4 -o 1+s:1`。
  实测 gist.github.com 的 SNI 被链路抽样 RST，只加 `-f`/`-d` 时 0/5，加 `-o`（OOB）
  后 2/5 起；其余 10 域无回归。
- `hint_cover_fallback` 纳入 gist.github.com，核心族段派生补位由 2 条提到 3 条，
  给 gist 多候选以堆通过率。

## v4.7.0 (238)
- 修归属门兼容性根因：`lib/purity.sh` 的 `_pu_v4_match` 用 `$(( 2 ** (32 - _bits) ))`
  求掩码，mksh/dash 不支持算术指数 `**`，整条 v4 CIDR 匹配报 "unexpected '*'" 返回失败，
  归属门把 20.x / 140.82.x / 185.199.x 等纯净 v4 全部误判不纯剔出候选（实测核心 v4 进不
  了池、资源域只剩 v6）。改为循环累乘求掩码，POSIX 兼容；本地单测 7 例（纯净 v4/v6 放行、
  公网他网段拒绝）全部命中。
- 新增 `check.local.ps1` 第 12 段判据：扫描 `.sh` 代码行 shell 算术 `$(( ... ** ... ))`，
  命中即 FAIL；归属门掩码必须走循环累乘。

## v4.6.9 (237)
- 借鉴 FastGithub 的候选可靠性做法，落地六条零/负功耗项：候选三级判活（好值缓存 → 80 端口
  纯 TCP 预筛 → 完整 TLS 复核）、候选缓存非对称 TTL（坏 60s / 好 300s）、每域族别配额
  （v4 至少一条、v6 最多 `HINT_V6_MAX`）、DoH 源可用性冷却、缓存周期跟随解析记录 TTL
  （夹 `TTL_MIN`..`TTL_MAX`）。盘点结论：1s 全量重排、dnscrypt-proxy 常驻、连接 10s/100s
  重建三项不搬（费电或 ghrp 无接口）。
- 修核心域补位空转缺陷：`hint_cover_fallback` 原先只在「解析清单为空」时触发，核心域有 DoH
  值却全部不过探针就永远轮不到补位，实测导致 `hint-all` 里 github/api/codeload/uploads 整行
  缺失。新增补救轮：某域零稳定候选时，仍从 meta 公告 `/32` 取址再探一次。
- 探针口径修正：`time_connect` 不能对 443 测——本模块 REDIRECT 会把 uid≠0 的 443 劫持到
  本地环回（实测 tc=0.0003，量到的是假链路）；也不可能用 root 测——root 不走 netd 的 uid
  网络绑定，v6 一律假失败 0.000000。最终口径为 uid2000 + 80 端口（不在劫持面内）。
- 判据与文档同步：`check.local.ps1` 新增第 11 段（六条借鉴 + 非对称 TTL 数值关系 + 补救轮
  共 14 条断言）；`features.md` / `README.txt` / `README.md` 口径对齐。

## v4.6.8 (236)
- 候选补位改取 meta 公告 `/32` 单地址：核心域 DoH 空/投毒时，fallback 优先取公告 `/32`
  （核心自有族 140.82 / 20.205.243 / 20.247.166 排前），只剩聚合段才取段内代表位；
  不再只猜段首 `.3` 这类握手不活的地址。
- 新增候选失败负缓存：刚探死的 IP 在 `NEG_TTL`（默认 300s）窗口内不再重复探测，探针
  成功立即解除该 IP 缓存；按 IP 跨域复用，启动时 `neg_gc` 清过期条目。
- 每域候选条数 `HINT_CAND_MAX` 2 → 3，提高 failover 命中率；目标级限流仍走唯一入口。
- 注释口径校正：`pool/` 带计数文件由 ghrp 二进制自身回写，shell 选路层不读写；判据与
  `features.md` / `README.txt` / `README.md` 同步负缓存与 `/32` 补位口径。

## v4.6.7 (235)
- 修复归属门误杀清空上游池：精确门基线原先窄于粗前缀族，把合法 Azure 后端 / Fastly
  边缘判不纯剔出，对账进一步把 hint-all / seed 清空。基线对齐粗族（`20.0.0.0/8`、
  140.82 / 143.55 / 192.30 / 185.199 / 151.101），先剔回环/私网/链路本地等保留段；
  某域或种子过滤后为空时原样保留原候选，不把上游池剔空，疑值交反代握手与证书验活出局。
- 判据与文档同步：`check.local.ps1` 补基线对齐粗族、清洗不剔空池两条断言；
  `features.md` / `README.txt` / `README.md` 归属门与对账口径对齐。

## v4.6.6 (234)
- 上游纯净度两层机制：
  - 第一层「根源避免」：新增 `lib/purity.sh`。候选进 hint/seed 前除粗前缀 `gh_ip_ok`
    外再过 `ip_pure` 权威段 CIDR 归属判定，蹭前缀的投毒值在此剔除；两个 DoH 源答案
    取交集，只在单源出现的投毒值不进池；核心域 DoH 空/投毒时从 meta 自有段取代表
    地址兜底，不靠公共 DNS 猜。
  - 第二层「定时检测」：哨兵按 `ST_PURITY_EVERY`（默认 1800s）调 `purity_reconcile`，
    把脱离权威段（官方 /meta ∪ RIPE AS36459 ∪ 基线）的残留候选剔出 hint-all/seed、
    清掉回环段，并重算 `GH_TRUST` 白名单。
- meta 门挡收紧：本地派生只反推 ASN36459 自有前缀（140.82 / 143.55 / 192.30）成 /24，
  Azure 后端与 Fastly/Edgecast 共享边缘段不再反推邻居；`meta_store` 剔回环段；
  `trust_build` 对 /25~/32 单点不放大成 /24 粗前缀。
- 套件、文档与验收同步：`check.local.ps1` 补纯净度门判据，`features.md` 补两层机制条目，
  `verify.sh` 加上游纯净静态验收。

## v4.6.5 (233)
- 落地层改为纯反代：受管域在 hosts 恒指本机回环 `127.0.0.1`，由本地 CA 终结 TLS；
  真实 v4/v6 只作为 ghrp 上游候选经 `-hint` / `-seed` 喂入，不写进 hosts，
  去掉「直连优先 / 反代兜底」的回退分层，受管流量全部经过模块。
- 退役直连选路探活层：`resolve.sh` 改为静态落地器（不探活、不等 WiFi、不做缓存验活）；
  退役 `rs-map` 历史留案池、在役守卫、第二通道与别名补足；`hosts-conf.sh` 动态规则输入
  改吃 `hint-all` + `seed` 上游候选。
- 退役 iptables 直连放行与第二通道：删除 `CIPORT2` / `ciadpi2` / `RS_CH_*` 拉起与残留清理；
  `fallback.sh` 状态收敛为 `proxy` / `off` / `purge`，主路径失效只按节流重建代理，不回纯直连。
- 清理退役配置键与死代码：config 删 `RS_SKIP` `GH_FALLBACK` `GH_AVOID` `RS_EDGE_FASTLY`
  `RS_V6*` `ST_DIRECT_*` `ST_RACE*` `CIPORT2` `RS_CH_*` `RS_ALIAS` `API_URL`；
  `probe.sh` 删 `pb_one` `pb_batch` `pb_ensure_route` `pb_drop_route` `pb_route_keep`
  `pb_ipt_lock` `pb_ipt_unlock` `pb_quic_pair_add` `pb_quic_pair_del`
  `pb_url` `pb_code_ok` `pb_group` `pb_fatal`。
- `meta.sh` 本地派生改从上游候选 `hint-all` / `seed` / 动态规则取真实 IP；回环段 `127.`
  不放大成 /24；v6 兜底派生只认 `hint-all` 里的 `2606:50c0::/32`。
- 套件、文档与面板口径同步纯反代：`check.local.ps1` 与 `features.md` 整体重写；
  `verify.sh` / `action.sh` / `run.cgi` 状态源改读 `rs-hosts` 落地计数；README、config、
  sentinel、meta 注释去掉直连选路 / 竞速 / 第二通道过时表述。

## v4.6.4 (232)
- v4/v6 同池竞速根因重构：取消 v6 独立通道与「v6 代表 vs 反代 v4」割裂 PK
  - 候选六段合并同池去重：现役 v4/v6 → DoH 现解+兄弟+边缘模板 → 池内历史 → AAAA 现解 → meta6 段派生兜底。
  - 统一由 `rs_inuse_ok` 按冒号分流探针判活（v6 走 `rs_v6_try`、v4 走 `rs_try_once`/通道两段式），
    先判活再比稳+快，活候选才进评分；死路不凭分数前置，活 v6 与 v4 同序比较。
  - v6 耗时（秒）换算毫秒与 v4 同口径比阈值；吞吐采到 0 回退耗时，活候选不被空响应体剔掉。
- 新增 `rs_v6_seg`：无 AAAA 的对象/资源域（objects / release-assets / gist.githubusercontent）
  从 meta6 权威段派生 Fastly v6 边缘兜底；守卫备选一并纳入 AAAA 与段派生候选。
- 开机缓存首验不限族别：缓存仅剩 v6 时也走 v6 探针验活，不再因取不到 v4 误判缓存失效白跑全量。
- 清理死代码：删 `rs_v6_pick`、`rs_proxy_rate`（零引用）；删零引用配置 `RS_V6_PER_DOM`、`RS_V6_MULTI`。

## v4.6.3 (231)
- 选路判据根因整改：判活与评分分离，三路（v4 直连 / v6 直连 / 反代）统一收口 `pb_code_ok` 分域判活
  - 探测路径复用 `pb_url`：raw 打 LICENSE、avatars 打 `/u/1?v=4`、release-assets 跟随 302，不再写死根路径 `/`；
    Fastly 根路径回 301/302/404 且 body 近 0 的情况不再把活边缘误剔成死路。
  - 判活按域分档：raw/avatars/api 只认 200，objects/release-assets 认 200/301/302/404，主站认 200/301/302；
    吞吐采到 0 回退耗时排序，不剔活候选。无真 body 的域整域走耗时，不量吞吐。
- v6 纳入留案 / 现役 / 守卫 / 复用整套机制，与 v4 同一套模型
  - 现役 v6 只回喂 v6 通道；v6 探通入历史池；守卫备选补 AAAA 现解；v4 候选序列按冒号滤掉 v6，
    v6 不跑 v4 探针、v4 不跑 v6 探针。
- 反代两路（耗时 / 吞吐）判活收口 `pb_code_ok`，不再笼统全认 2/3/4xx；删掉已无调用的死函数 `rs_asset_dom`。

## v4.6.2 (230)
- 加「在役地址守卫」，把「探通一次就写表、此后不管」这个模型换掉
  - 现象：全量重筛每小时一次，而在役边缘地址的有效期实测只有几十秒到几分钟；
    地址死了表里仍写着「已命中」，用户看到 `000` / 8s 超时。这是 raw/avatars 长期抖的根因。
  - 修法：新增 `rs-health`（ip 域 连败次数 最近核验秒）与 `rs_guard`。按 `RS_GUARD_EVERY`（600s）
    复核 `rs-map` 里正在使用的地址：成功刷新计数，失败降权留案，连败 `RS_GUARD_FAILS`（2）
    才在池/现解里找备选（最多试 `RS_GUARD_FIX_TRY` 条）；没有备选就保留现址、降权等下轮重筛，
    不摘行——摘行会让整域落回系统 DNS，实测 gist 摘行后 0.067s 就直接 000。
    换址后重渲染并挂载；与全量重筛同一口径只在 WiFi/以太网跑，单实例，重筛在跑时让路。
  - 哨兵：`tick` 按间隔后台拉起 `sh resolve.sh guard`，不阻塞 60 秒巡检。
- 加「反代出站自检」，修「反代在听就接管」的兜底缺陷
  - 现象：`ghrp` 出站打 Fastly(185.199/151.101) 稳定回 502；旧逻辑只要反代在听，
    没有实测地址的域就写 `127.0.0.1`，等于把这一域导向必然 502 的路径。
  - 修法：`rs_ghrp_ok` 经 127.0.0.1 实测取通（`rs_proxy_time`，5xx/000 算失败），
    结果缓存 `RS_EGRESS_TTL`（900s）；出站不通的域本轮不接管并如实记账，不写假地址。
- 修 ghrp 对 gist 必 502 的根因：hint 表从来没有 gist.github.com 这一条
  - 根因：gist 的 DoH 是 CNAME 到 github.com，取回的是主站前端地址（20.247.166.64 等），
    对 gist SNI 实测一律 000；而 `hint_build` 只吃 DoH、从不读池与现表里「已被证明能服务
    该域」的地址，于是 gist 一条候选都给不出，ghrp 回落自己解析（同样拿投毒值）→ 稳定 502。
  - 修法：新增 `hint_proven`，按「池 → 现表 → 别名域池/现表/DoH」取已证候选并排在前面；
    列表改为保序去重（原来的 `sort -u` 会把优先级打乱、再被每域 6 条上限截掉），
    仍要过 `hint_score` 实测才进 `-hint`。
- 修 hint 判活方法：`hint_score` 从 HEAD 改成带 `-r 0-1023` 的 GET
  - 实测 gist 全部候选对 HEAD 一律 RST(000)，同地址 GET 回 302；用 HEAD 当判据等于把唯一能用的地址判死。
- 修 gist 候选只给假地址：`hint_fill` 按**本域池**成功次数补足别名域到 4 条（别名池只在本域无记录时借用）
  - 现象：gist 在这条链路上时通时断（同一 IP 连续三次 000/000/302），单点探活大概率
    当场失败；探不通时 hint 只剩 DoH 给的 20.247/20.205 假地址，ghrp 必然 502。
  - 修法：别名域在探活结果之外，按池内成功次数从高到低补到 4 条真地址，
    让 ghrp 在一次请求里按序重试；仍全部失败才算失败，如实记账。
- 验收补「gist 前台」固定项：`gist.github.com` 走真实路径（不带 `--resolve`）实测，302 算通
- 修 `verify.sh` 的 `busy_phase` 长期粘住（顺带发现的真缺陷）
  - `rs-run` 原来写一次永不删除，`busy_phase` 只判文件存在 → 第一次 sync 之后永远「同步进行中」，
    解析纠正 / 反代监听 / 反代直取三条判据从此再也不会 FAIL。比没有判据更糟。
  - 修法：`busy_phase` 按文件里的 PID 判 `/proc` 是否还在；`rs_sync` 加 EXIT trap 清 `rs-run`。
- 新配置：`RS_GUARD` / `RS_GUARD_EVERY` / `RS_GUARD_FAILS` / `RS_GUARD_FIX_TRY` /
  `GHRP_EGRESS_PROBE` / `RS_EGRESS_TTL`
## v4.5.7 (225)
- 验收判据加「中间态识别」，修掉两条自伤误判
  - 现象：`tools\verify.ps1` 报 `解析纠正：5/16 条映射没落到 hosts`、`反代监听：443 没有 LISTEN`、
    `反代直取：无法实测`；而现场 `rs-map` 与 `rs-hosts` 都是 16 行、`ghrp` PID 在、
    `127.0.0.1:443` 确实是 LISTEN。
  - 根因：两条判据都在「正在变更」的窗口里读数。解析纠正比的是 `rs-map` 与 hosts 两张表，
    而 sync 一轮是分批写、每批才渲染一次；反代监听判 443，而 `verify.ps1` 触发 `service.sh`
    的动作本身就是「先 kill ghrp 再重拉」（`start_ghrp` 要等自己监听到位才返回）。
  - 修法：新增 `busy_phase`（`rs-run` 存在 / `service.sh` 或 `resolve.sh` 在跑），
    三条判据在中间态只输出「同步进行中 / 服务重启进行中，未判定」，不判 FAIL；
    非中间态照旧严格判。误判比测不到更糟——它会把真缺陷淹掉。
- `update.json` 对齐到当前版本（version / versionCode / zipUrl / sha256 / zipSize 与本地包一致）
## v4.5.6 (224)
- 第二通道从「默认路径」改回「退路」，并加通道规则摘除与每轮重建
  - 现场实测：`gist.github.com → 140.82.112.4` 走主通道（1081，`-r 1+s:4`）是 `302 1.03`；
    一旦被遗留的 `ghsni-chan` 规则劫持到 1082（`-s 2+s+n`）立刻变 `000 0.08`。
    通道的价值随网络变化翻转，把它当默认路径等于给能通的域人为加故障点。
  - 新增 `rs_chan_unrule()`：探「主通道能不能通」之前必须先摘掉该 IP 上的通道规则，
    否则探测流量照样被劫持到 1082，判出来的根本不是主通道结论。
  - `rs_pick` 顺序改为：主通道探 → 只有失败才挂通道规则再探 → 只有这时才 `rs_chan_note` 记归属。
  - `rs_sync` 每轮开头清空 `rs-chan`：它必须表示「本轮真的只能靠 1082 才通的 IP」，
    不清空就把上一轮结论当本轮事实，遗留规则会反过来弄坏主通道。
## v4.5.5 (223)
- 内容/核心域加「同族复用」候选，堵住单域 SNI 全灭时的空洞
  - 实测：同一时刻 `raw` 对 185.199.108/109/110 全 `000`，而 `objects`/`release-assets` 在同段 `.108`/`.109` 上是 `301`。
    这些域在 Fastly 上是**同一张边缘证书、同一批边缘机**，差别只在 SNI——换个 SNI 就通了。
  - 而旧逻辑里某域自己的候选全灭就判「未命中」，hosts 退回 `127.0.0.1` → 反代回 `502`，
    用户看到的就是坏的。
  - 修法：内容域与核心域都追加「兄弟域本轮实测通的地址 + 兄弟域池里留案的地址」为候选，
    仍必须当场实测才许写表（同族不等于同域，证书校验照做）。
## v4.5.4 (222)
- 受管域落地改成「实测地址优先、反代兜底」（用户前台路径修好）
  - 现象：`rs-hosts` 把 `raw.githubusercontent.com` 指到 `127.0.0.1`，用户实际拿到 `502 3.00`；
    同一时刻直连 `185.199.111.133` 是 `301 0.69`。整轮解析明明「命中」，前台却是坏的。
  - 根因：`rs_ghrp_emit` 只要反代在听就把整份 `GHRP_DOMAINS` 一律写成 `127.0.0.1`，
    而反代出站打 Fastly（185.199/151.101）实测稳定回 502。
  - 修法：按 `RS_MAP` 本轮实测结论落地——v6 直连优先、其次 v4 实测地址、
    一个都没有才整条交给反代；有 v6 时仍保留 `127.0.0.1` 一条做 RFC6724 回落。
- 验收判据改成「先真实路径、再候选排查」
  - 旧实现只用 `--resolve` 挑候选测 raw，于是 hosts 指向反代回 502 时照样判通过；
    反过来候选恰好死了又判整域失败——两边都不是用户体验。
  - 新实现：先按当前 hosts 实际去向测一遍（无 `--resolve`），过了即算过；
    没过才逐个候选排查，任一 `2xx/3xx` 也算过。
## v4.5.3 (221)
- 修 mksh 竖线展开：整轮 0 命中的真根因
  - 现场实测 Android mksh：`_x="000|0|4.00"; echo "${_x%%|*}"` → **空串**，而 `${_x#*|}` 正常。
    竖线出现在参数展开的 pattern 里会被这个 shell 吃掉，result 直接为空。
  - 后果链：`rs_try_once` 里 `_rs_c=${_rs_r%%|*}` 恒为空 → `case "$_rs_c"` 落到 `*) return 1`
    → **任何 IP（哪怕真实 200）一律判失败** → `rs-map` 全空、stage 全「未命中」、核心段 0/5。
  - 根因修法：切分改 `IFS='|' read -r a b c <<EOF`（heredoc，无子 shell、无子进程、mksh/bash/ash 通吃）。
    三处同源写法一并改净：`rs_try_once`（code|sv|time）、`rs_proxy_time`、`rs_proxy_rate`；旧写法 0 残留。
- 修核心域候选派生：`140.82.112.0.3` 这条死路
  - 旧写法 `split($0,a,"/"); print a[1] ".3"`：meta 给的是 `140.82.112.0/20` 这种 CIDR，
    `a[1]` = `140.82.112.0`，拼完变成五段 `140.82.112.0.3`，被函数末尾四段正则整批丢弃。
  - 结果：核心域候选只剩 DoH 的投毒值（实测 `20.205.243.166` / `57.155.223.240`），
    与「腾讯只当桥、解析答案不入真源」的口径正好相反。
  - 修法：按 CIDR 取前三段再拼 `.3`，并按可信度排序（`140.82.*` 优先、`20.*` 次之），
    `head -n 6` 给足候选；DoH 的 A 记录退为**补充候选**，必须当场实测才许写表。
- 内容段（Fastly）候选顺序保持：DoH 的 A → 同段补 `.133` → 内置边缘池兜底（本轮未改）。
## v4.5.2 (220)
- 分片范围收窄：Fastly 段不再走分片
  - 实测同一 IP、同一时刻：root 直连 `raw 185.199.108.133` 得 `301|sv=0`，经分片（uid 2000）得 `000|sv=1`，
    Client Hello 后即 `Connection reset by peer`；同路径 `api 140.82.114.6` 却正常 200
  - 结论：`-r 1+s:4` 对 Fastly(185.199/151.101) 有害、对 Azure(140.82) 有效；而 catch-all 把所有
    非 root 的 443 都塞进 ciadpi，等于给本来能通的地址人为加故障点
  - 新增 `RS_NOFRAG_SEG="185.199. 151.101."`：`ghrp_out_sync` 在 catch-all 之前插 `--comment ghsni-nofrag -j RETURN`，
    `ghrp_out_purge` 与 `uninstall.sh` 一并清理
- gist.github.com 救回受管清单 + 专用第二通道
  - 不再当“硬阻断域”：`RS_SKIP` 清空，`gist.github.com` 并入 `DOM_CORE`
  - 实测 `ghrp --help` 无 SNI 改写能力；`ciadpi -s 2+s+n` 能打穿：`gist→140.82.112.3` 得 `302|sv=0`
  - 新增第二实例：`CIPORT2=1082` / `RS_CH_ARGS="-s 2+s+n"` / `RS_CH_DOM="gist.github.com"`；
    `service.sh` 起独立 `ciadpi2.pid`，起不来只记 WARN、不拖累主通道
  - `resolve.sh` 加 `rs_chan_dom` / `rs_chan_rule` / `rs_chan_note`：探测前临时把该 IP 指到 1082，
    探通才写 `$GHSD/rs-chan`（`IP 端口`）；`hosts-conf.sh` 按 `rs-chan` 选目标端口
  - 通道互斥：已被第二通道占用的 IP 不给其它域用（同一 IP 只能进一个实例，否则两套分片参数互相顶掉）；
    删除逻辑同时试删两个端口，避免换端口后旧规则残留成双份
- 判据修正三条
  - `400` 单独判失败：TLS 通了但请求被拒（gist 通道稳定回 400），算“通”会选出连请求都发不出去的地址；
    只挑 400，401/403/404 仍算通
  - 静态域（`DOM_STATIC`）改按耗时判定、不量吞吐：`githubassets` 每轮 25~31s 的 5 秒测速既拖时间又排错序
  - 候选池加“非权威段不入池”：实测池里混进 `20.6.7.17` / `20.247.166.64`（后者是 DoH 投毒值），
    靠“留案下轮再审”长期存在，白吃额度占池位
- 落地口径修正
  - 核心段 0 命中也要 `rs_render` + `rs_bind`：旧判据要求本段至少探通一个域，导致 map 里明明还有
    可用 v6 与反代兜底行却一条不写，用户看到的是“主站彻底打不开”
  - 开机缓存放宽为“验通一条就算可用”：旧口径要求 `DOM_CORE` 全验通，实测 14:43:34 因缓存只剩 2 条 v6
    就整体判死、立刻白跑一轮全量
- 装机实测抓出的三个真 bug（都会表现为“改了等于没改”）
  - `185.199.` 被当成完整地址塞给 `-d`：尾点先命中 `*.*.*` 分支，iptables 静默失败，
    一条 nofrag 规则都没落，raw 依旧是 `000|sv=1`。改为先判尾点（→ `/16`）
  - nofrag 只插一次会被压到链尾：模块随后自己 `-I` 的 `185.199.111.153/32` 段规则排在它之上，
    `iptables -S` 里两条规则明明都在，raw 却照旧被分片打死。抽出 `nofrag_ensure`（删净后按
    uid0 之后重排），在 `ghrp_out_sync` 与 `dyn_apply`（唯一规则对齐点）各调一次；修复后
    `raw` → `301|sv=0`、`avatars` → `302|sv=0`
  - 池入口门挡不住投毒：`GH_TRUST` 的 `20.` 前缀把 DoH 投毒值 `20.247.166.64` / `20.6.7.17`
    一样放行，gist 的候选里前四条全是假地址。这两个值进 `GH_AVOID`
- gist 候选改为只取可信来源
  - 新增 `RS_ALIAS="gist.github.com=github.com"` + `rs_alias_of`：CNAME 到主站的域直接借
    主站已验证边缘（上一轮生效 / 池内留案 / 现解三路），不再拿 DoH 对 gist 的 A 记录当真源
  - `rs-chan` 里的 IP 排候选最前（“已命中优先”）：这类域命中面很窄（实测 7 个候选只有
    `140.82.112.4` 通，`302|sv=0`），每轮从头乱试会把唯一能用的那个也丢掉
- `verify.sh` 跟随双通道：ciadpi 实例数按 `CIPORT2` 配置认 2（没配仍只认 1），并新增 `1082` 监听判据
- 第 9 组判据补：nofrag 规则与重排调用 / 第二通道三件配置 / `rs_chan_*` / `400` 位置 /
  静态域按耗时 / 0 命中仍落地 / 缓存放宽 / 池入口过滤 / gist 回受管 / 别名候选 / 已命中优先 /
  投毒值规避 / 卸载清残留

## v4.5.1 (219)
- 解析轮改为「域级并发 + 分段落地」，修“主站能进、子域还要等一两分钟”
  - 病根两条：① `rs_sync` 是 `for` 串行，一个域做完才做下一个，实测整轮 **119.7s**
    （`raw` 28.0s / `githubassets` 25.2s / `avatars` 17.1s 排在后面）；② `rs_render` + `rs_bind`
    写在循环之后，**整轮结束才渲染一次**，所以 github.com 第 3 秒就选好了，用户却要等两分钟
  - 重构：单域逻辑抽成 `rs_domain_run`（判据与顺序一字不改），外层按 `DOM_CORE` / 资源域分两批；
    批内并发 `RS_PARA`（默认 4，与 `rl_allow` 令牌桶同量级，不放大连打），批末 `wait` 后合表
  - 资源段排序：静态域（`githubassets` / `avatars`，决定页面能否出图）在前，大文件域
    （`raw` / `objects` / `release-assets`，单个最慢）在后，用第二批并行吃掉
  - 每批结束立即 `rs_render` + `rs_bind`：核心段落地后主站即可用，资源段随后补齐；
    写表改成「临时副本 + mv」，渲染端读不到写一半的表
  - 第 9 组判据补一条：`rs_domain_run` / `RS_PARA` / `core asset` 两段 / 「段已落地并挂载」在位
- 开机缓存优先 + 卡死接管
- 新增「开机缓存优先」：关机重启后不再一上来就硬跑全量探测
  - `service.sh` 改为 `sh resolve.sh sync boot`；`rs_sync` 收到 `boot` 先走 `rs_cache_boot`
  - 缓存 = 上一轮的 `$GHSD/rs-map` + `rs-hosts`：先按缓存渲染并 bind 到 `/system/etc/hosts`，
    再对 `DOM_CORE` 每域只验缓存里的第一条（反代在听时这条即浏览器实际走的路）
  - 验活通过就把 `rs-stamp` 推到此刻，让下一轮全量顺延一整周期；不通过最多重试
    `RS_CACHE_TRIES` 次（间隔 `RS_CACHE_GAP` 秒）后转全量；缓存缺失或超过 `RS_CACHE_MAX` 直接转全量
  - 为什么必须这样：装机实测开机那一轮全量探测**全部「未命中」**——iptables 刚应用、
    反代刚起、链路还在收敛，探什么都是 000/超时，且这些假失败会被如实记进候选池拉低评分
- 修「单轮 sync 卡死会拖死整个解析」：实测有一轮卡在 `pipe_read`（子进程已退、管道写端未关）
  **二十多分钟不动**，一直占着最小 PID 位，后面每轮 sync 都被「已有更早的 sync 在跑」挡掉
  - `rs_claim` 增加第二维判据：`$GHSD/rs-run` 记「PID + 起始秒」，进程还在但已跑超过
    `RS_CLAIM_MAX`（默认 600 秒）即判定卡死，`kill -9` 收尸后接管本轮
- `check.local.ps1` 第 9 组补三条判据：缓存优先函数与 `RS_CACHE_*` 在位、
  `service.sh` 必须走 `sync boot`、卡死接管（`RS_RUN` / `RS_CLAIM_MAX`）在位

## v4.5.0 (218)
- 修 v4.4.9 的链路门控判据（装机实测暴露）：`ip route` 主表在 Android 上**一条 `default` 都没有**，
  各网络都有自己的分表（实测 `dev wlan0` / `dev Meta` / `dev rmnet_data2`），
  按「主表 default 走哪个口」判断会把 WiFi 误判成数据网络，导致整套小时级重筛永远不跑
  - 改为问 ConnectivityService：`dumpsys connectivity` 的 `Active default network` 拿 netId，
    再定位该 netId 的 `Transports:`（实测本机为 `WIFI`）
  - 保守口径：`CELLULAR` 在先判断，既计量链路一律不跑；取不到时才退回看 `wlan0`/`eth0`/`usb0`
    有没有可路由地址（只看口名，不看「接口存在」）
  - 第 9 组判据补一条：链路判定必须走 `dumpsys connectivity`，回退成路由表判法直接 FAIL

## v4.4.9 (217)
- 解析层升级为「纯净 IP 清洗」：候选池留案、每小时全量重筛、淘汰不删只降权
  - 每域一份 `$GHSD/pool/<域名>`（`IP 成功次数 失败次数 最近成功 最佳吞吐`），
    `rs_pick` 的候选序列变为「上一轮生效 → DoH 现解 + 边缘模板 → 池内历史」三层去重
  - 淘汰分层：探不通/超时记一次失败；证书链不对（`ssl_verify_result != 0`）记 `RS_CERT_W`
    （默认 3）次失败——沉得更快，但**一律不删案**，全部留在池里下轮复测。
    理由与 v4.4.7 同源：把某一时刻的观测写成永久判决，迟早被实测推翻；
    「这小时证明不了自己是 GitHub」不等于「永远不是」，劫持可能是临时的、
    本地证书库也可能当时在抖。安全上也不需要删——返回非 0 的候选永远进不了候选表
  - `rs_try_once` 改为三态返回（`0` 可通 / `2` 证书不对 / `1` 其它失败），
    并回填 `_RS_MS`（`%{time_total}` 换算毫秒），供「及格」判据使用
- 新增「优先档 / 够用即停」：某域本轮凑够 `RS_GOOD_N` 条及格候选
  （吞吐 ≥ `RS_GOOD_BPS` 且耗时 ≤ `RS_GOOD_MS`）就提前收工，剩余候选这轮不测——
  几十条候选同时竞速既拖时间也烧流量，够用时没必要继续铺开（同 CloudflareSpeedTest 的 `-dn`）
- 新增「挑战者门槛」：现役仍可用时，新候选吞吐须超过现役 `RS_CHAL_GAIN`% 才换位，
  否则保留现役在最前，避免每小时重筛变成每小时大搬家（hosts 抖动＝浏览器反复重建连接）
- 新增链路门控：全量重筛只在 WiFi / 以太网跑（判据看默认路由是否走 `wlan0`/`eth0`/`usb0`），
  数据网络直接收工沿用上一轮；要强行跑用 `sh resolve.sh sync force` 或 `RS_FORCE=1`
- `check.local.ps1` 加第 9 组判据：池三件套、证书错误按权重降权留案（且反向卡死
  `rs_pool_purge`/「永久剔除」不得再出现）、三态返回、
  WiFi 门控含 force 旁路、及格即停三参、挑战者门槛、config 七个配置项必须成套在位

## v4.4.8 (216)
- 解析目标跳过「链路层硬阻断域」：新增 `RS_SKIP`（`config.conf`），`resolve.sh` 的
  `RS_DOM` 逐域剔除。`gist.github.com` 无 AAAA 且 SNI 被阻断、ghrp 又没有 SNI 改写参数，
  解析出任何 IP 都写不出可用 hosts，留着只会每轮白探一次、日志永远停在 `10/11`
  - 这些域仍在 `GHRP_DOMAINS` 里，由 `service.sh` 派生的 `-allow` 覆盖；将来链路放开，
    把 `RS_SKIP` 清空即可，不用改代码
- `check.local.ps1` 加第 8 组判据：`RS_SKIP` 里的域必须仍受管，且 `resolve.sh` 真读它

## v4.4.7 (215)
- 纠错撤回：「20.247.* / 57.155.* 是污染段」这个前提被实测推翻。逐 IP 打
  `--resolve` 实测：`20.247.166.64` 返回 200、证书链 `ssl_verify_result=0`、0.79s；
  `57.155.223.240` 同样 200 / 合法证书 / 0.74s，两条都比当时的 `20.6.7.17`（0.31s 响应，
  但吞吐更低）可用。它们出自官方 meta（RIPE AS36459 公告的 `20.247.166.64/28`、
  `57.155.223.240/28`），是 Azure Front Door 上的真前端
  - 删除 `GH_TRUST_BLK` 硬黑名单（`config.conf` 真源 + `gh_ip_ok` 判断 +
    `dyn_wanted` 的 awk 分支），一个 IP 能不能用重新交给实测决定
  - 保留可信前缀族（`GH_TRUST` 固定基线 + `trust_build` 并入 meta 段）作前置门，
    只挡「明显不属于 GitHub 的地址」，不再做质量判断
  - `check.local.ps1` 反转三条旧判据（不得再有硬黑名单），新增「探针全链路保留
    CA 校验（无 `-k` / `--insecure`）」守卫——这才是防中间人的真判据
- 修域名分组分隔符：`DOM_STATIC` 里混用了逗号，`for` 切分后最后一个 token 是
  `github.githubassets.com,gist.github.com,gist.githubusercontent.com` 一整坨
  - 现象：解析层每轮固定 `8/9`（从 03:27 起每轮一致），`githubassets` 与两个 gist 域
    从来没被解析过；`pb_group` 也匹配不到（落到后缀兜底误判分组），
    `run.cgi` 的 `wc -w` 把 4 个域算成 2 个
  - 改为空格分隔后实测 `10/11`：`github.githubassets.com`（v6 `2606:50c0:8003::215`）、
    `gist.githubusercontent.com`（`185.199.108.133`）恢复进 `rs-map`，
    唯一没回的是已知 SNI 硬阻断的 `gist.github.com`
  - 新增第 7 组判据：分组变量不得含逗号，且并集必须与 `GHRP_DOMAINS` 11 域一一对上

## v4.4.5 (213)
- 注：本条目对「污染段」的判定已被 v4.4.7 逐 IP 实测推翻（那两条其实是合法前端），
  `GH_TRUST_BLK` 硬黑名单已在 v4.4.7 撤回；此处保留原文以留痕
- 修解析层污染段漏进 `rs-map`：`rs_pick` 原来只判「握手 / 状态码通」，污染段
  （实测 `20.247.166.64/.65`、`57.155.223.240`）会正常应答 301，于是被写成
  `github.com` / `codeload.github.com` 的生效 IP；反代一旦掉线、hosts 回落就打到假 IP
  - `resolve.sh` 载入 `lib/hint.sh`，在 `rs_pick` 消费点加唯一一道门 `gh_ip_ok`：
    不在可信前缀内的一律不探、不测速、不落表；上一轮 IP 与新一轮候选同门
  - 黑名单收成单一真源 `GH_TRUST_BLK`（`config.conf`），`gh_ip_ok` 与
    `hosts-conf.sh` 的 `dyn_wanted` 都读这一份，`20.247.*` 不再从 `20.` 前缀混进动态 /32
- 修中断残留：`rs_sync` 选主成功后先清 `rs-map.<pid>` / `rs-hosts.<pid>` 死文件
  （`rs_tmp` 异常退出不自己删，实测残留 3 个）
- `check.local.ps1` 加第 6 组判据：`resolve.sh` 载入 hint、`rs_pick` 有 `gh_ip_ok` 门、
  `dyn_wanted` 读 `GH_TRUST_BLK`、`rs_sync` 清残留、黑名单真源唯一

## v4.4.4 (212)
- 反代 seed 去写死：删除 `GHRP_SEED` 静态表，改由 `seed_get` 运行时派生——优先本轮
  `hint-all` 已探活的 GitHub 自有段 IP（`20.` / `140.82.`），冷启动从 meta 自有段取
  `.3` 补位，逐条过 `gh_ip_ok`；Fastly 共享段只留在按域 `-hint`，不进全局 seed；限量
  `SEED_MAX=4`，结果落 `STATE_DIR/seed` 随 hint TTL 缓存
- 边缘模板解析优先：v6 边缘号、v4 前缀从本轮 AAAA / A 实测记录反推；`HINT_V6_EDGE` /
  `HINT_V4_EDGE` 内置号段仅记录为空时补位
- `rs_cands` 池来源派生：资源域用 DoH 同段补 `.133`，核心域用 meta 段取 `.3`；
  `GH_FALLBACK` / `RS_EDGE_FASTLY` 降为 meta 与 DoH 双空时的末位兜底
- `resolve.sh` 补载 `lib/meta.sh`；`features.md` / `README.txt` 口径同步，登记无法动态化
  边界：域名清单无官方端点、二进制内部自解析污染 IP 无钩子可过滤、SNI 策略不在自循环内
- `-allow` 后缀去手抄副本：从 `GHRP_DOMAINS` 末两段派生（`ghrp_allow_suffix`），清单是
  唯一真源，新域进清单后缀自动跟上；删除 config 的 `GHRP_ALLOW`
- 可信前缀动态并入：`trust_build` 在 `GH_TRUST` 固定基线之上再并 meta 权威段前缀
  （v4 按掩码折点分前缀，v6 取前两组），新授权网段不改配置也能进候选与 seed

## v4.4.3 (211)
- 修 hint 同域重复候选：DoH 行与 v6 模板行带尾随空格，`sort -u` 按原始字符串未消重，
  同一 IP 在 hint 里重复下发；`cand` 落盘前按「域 IP」键再去一次重
- `build.ps1` 同步骨架留存段：dist 起手与打完各收一次，只留最近 5 个版本（R31）

## v4.4.2 (210)
- 修 `gh_ip_ok` 重复定义缺陷：`hosts-conf.sh` 后载入的宽松副本覆盖了 hint 里带
  `20.247.*` 黑名单的严格副本，污染段 `20.247.166.65` 漏进 codeload 候选
  - 删除 `hosts-conf.sh` 重复定义，唯一实现留在 `lib/hint.sh`；`check.local.ps1`
    加判据：定义点唯一且黑名单在位

## v4.4.1 (209)
- hint 选路重构为纯拼速：v4 / v6 候选进同一池，先判稳定可用（2xx/3xx/4xx 且耗时
  ≤ `HINT_STABLE_TO`），稳定候选再按耗时升序取前 `HINT_CAND_MAX`；当刻无稳定候选的域
  本轮不给上游，不补兜底
- 删除旧选路分支：族别偏置（`HINT_PREF4`）、强制跨族补槽、下发前复核循环、写死兜底
  `HINT_LAST`、全灭沿用上一轮旧值、池内补不要求复核的候选、自造 sleep 槽位限流
- v6 模板后缀补 `::153`（权威段在用）与 `::154` 并列竞速；探测超时改 `HINT_PROBE_TO=5`，
  不再用 1.5s 把握手 1.9~3.0s 的活边缘误杀
- 限流收口到唯一入口 `lib/ratelimit.sh` 的 `rl_allow <host> <ip>`：`probe.sh` 的 `pb_one`
  与 `hint_build` 接调用，拒绝只跳过不判死；`service.sh` 启动跑一次 `rl_gc` 清旧记账
- 新增 `tools/check.local.ps1` 私有判据：限流入口存在且被 probe/hint/env 引用、已删符号零残留
- `config.conf` 清理 `HINT_V6_TO / HINT_PREF4 / HINT_SCAN_MAX / HINT_REVERIFY /
  HINT_LAST / HINT_TOK_SLOT`；`features.md` 选路口径同步为稳定优先 + 同池竞速

## v4.4.0 (208)
- 本机页面对齐现有功能：补反代 443 进程/监听、11 域连通实测、IPv6 权威段、
  hint 候选条目/独立 IP/并发上限、CA 三轨信任（系统库 / 用户库 / 火狐第三方根）
- 探测域清单改读 `GHRP_DOMAINS`，并发按令牌桶封顶 5；状态表补 hint 候选 / v4 网段 / v6 网段
- `features.md` 补「IPv6 选路」manual 项，解析选路补去重探测与并发口径

## v4.3.9 (207)
- 修证书库装配顺序：原 `build_store` 直接 `rm -rf "$STORE"`，而 `$STORE` 正被 bind 挂在
  `/system/etc/security/cacerts` 与 `/apex/com.android.conscrypt/cacerts` 上，删源目录后两个挂载点
  指向 `//deleted`（mountinfo 里 root 变成 `/adb/ghsni/ca/store//deleted`），系统证书库实测瞬间归零
  - 改为装配到旁路目录 `$STORE.new`：校验张数 / PEM / md5 / SELinux 上下文全过，才「卸旧挂载 → 删旧目录
    → 迁入新库 → bind」，中间不留空窗
  - 装配失败不再直接中止：上一轮落盘的 `$STORE` 可用就沿用，只有连旧库都没有才放弃
  - `install_ca` 判据由 `mount | grep " $_tgt "` 改为「目标里有没有 `$HASH`、张数够不够」，
    只有确认是自己留下的挂载（mountinfo 根路径含 `ghsni/ca/store` 或 tmpfs）才 umount，其余情况直接 bind
  - `uninstall.sh` 两处卸载都改成 `while umount` 循环，叠过多层也能卸干净
- 11 域实测（过反代，uid2000 口径）：10 域 0.20~0.72s，`release-assets` 从 7.18s 降到 0.55s
- 定位 `gist.github.com` 的硬限制：不是 IP 也不是并发，是按 SNI 命中
  - 同 IP `20.205.243.166`：SNI=gist 被 RST（000/0.12s）；SNI=github + `Host: gist.github.com` 得 302/0.55s
  - `ghrp` 只有 `-hint`（给 IP）没有 SNI 改写参数，仓库内也无 Go 源码，因此本版不解此域，
    可用远端 SNI 改写的实现留待有源码时再补

## v4.3.8 (206)
- 权威 IP 双通道 + IPv6 段：`/meta` 直连堵死时用腾讯 DoH 打通再取
  - `lib/meta.sh` 拆成「抓取层 / 解析层」：`meta_fetch_raw`（直连）、`meta_fetch_doh`
    （上游 DoH 问出 `api.github.com` 真 IP，再用 `--resolve` 强制连它抓同一份 /meta，
    同时绕开公共 DNS 污染与模块自己写进 hosts 的 127.0.0.1 劫持）、`meta_parse4` / `meta_parse6`
    对同一份原始体一次解析出 v4 与 v6，不再为两类地址各抓一遍
  - 新增 `meta6.cidrs` 落盘 v6 权威段（`2606:50c0::/32`、`2a0a:a440::/29` 等，实测 web/api/git/
    pages/copilot 共 6 段），并入并集合并 `meta_store6`；`GH_V6_COVER` 随 `meta_load` 导出
  - 修 `meta_parse4` 的校验缺陷：原写法没去引号，`"192.30.252.0/22"` 匹配不上 v4 正则，
    计数恒为 0，导致 `/meta` 通道长期静默失败、一直退到 RIPE / 本地派生（现为 159 段）
  - 解析改走临时文件流式处理：原先把 200KB 原始体当 `printf` 参数，实测报
    `Argument list too long` 且解析结果全空
  - `meta_status` 增加 IPv6 段数与 `doh` 来源标识
  - `lib/hint.sh` 的 v6 边缘模板只认可被 `GH_V6_COVER` 背书的前缀；整域无候选时先用更长超时
    重问一轮 DoH，仍空就沿用上一版 `hint-all` 的旧值，避免 codeload 这类域整条消失
  - `config.conf` 新增 `ST_META6_KEYS` / `ST_META6_MAX` / `ST_META_DOH` / `ST_META_DOH_TO`
- 收尾对齐与套件判据修正（不动模块本体，重打不重打都不影响功能）
  - `check-all.ps1` 的 hosts 判据原先读 `$S/hosts`——那个文件名早就不存在，模块实际渲染的是
    `rs-hosts` 再 bind 到 `/system/etc/hosts`，导致正常模块被误判 FAIL。改判 `rs-hosts`，并新增
    「hosts 生效」一项直接读挂载点里的 `127.0.0.1` 段条数（文件对上但 bind 没生效时能抓到）
  - 删 `hosts 标签` 判定：源文件在 `/data/adb` 下必然是 `adb_data_file`，模块靠 bind 到
    `system_file` 的 `/system/etc/hosts` 生效，查源文件标签对结果没有意义
  - `update.json` 对齐 v4.3.8 / 206：zipUrl 指向 v4.3.8，sha256 换成包实算值，zipSize 改 2950697
- 补上火狐引擎开关那条轨：v4.3.7 只把 CA 登记进 Conscrypt 用户库（`user:` alias），但火狐 Gecko
  默认不读 Android 平台根，唯一通道是 GeckoRuntimeSettings.enterpriseRootsEnabled；Fenix 把它绑到
  SharedPreferences 键 `pref_key_allow_third_party_cert_roots`（`fenix_preferences.xml`），默认 false。
  开关不打开，登记的用户库条目引擎压根不枚举，表现为间歇不认 CA、重启后又恢复
  - `config.conf` 收口 `FF_PKG` / `FF_PREFS` / `FF_PREF_KEY` / `GHRP_FF_PREF` 常量（单一真源）
  - `service.sh` 新增 `ff_pref()`：火狐未运行时幂等把键置 true；运行中跳过（内存缓存退出回写会覆盖
    磁盘）；写入前后保留原属主/权限/SELinux 隔离 category，写完回读校验；`ff_trust()` 末尾调用
  - `uninstall.sh` 回退该键（删行回到默认 false），同样只在未运行时改、保留属主与标签
  - `verify.sh` 新增「火狐第三方根」只读验收：键值 true 才 OK，缺失/ false 判 FAIL；火狐未生成
    prefs 文件不算失败；常量从 config 读，不写死
  - 修正 v4.3.7「不碰 prefs」的过时注释：引擎开关由 `ff_pref` 写 SharedPreferences
- 瘦身重构：只保留上 GitHub 主站所需的核心链路，死分支与次要域连根清除
  - 删第三方加速表：`gh520.sh` 物理删除；`GHACC` 开关/数据源/刷新周期/全量实测过滤
    配置与 `acc`/`acc-bad` 状态文件、verify 加速表龄验收项一并清掉；候选只留官方 web 段
    兜底池 `GH_FALLBACK` 与规避名单 `GH_AVOID`，由 DoH 真实记录 + 当场实测选路
  - 删切法轮换：`desync.sh` 物理删除；`ST_DESYNC` 全套开关/预设表/限频/坏名单配置清掉，
    分片形态固定为 `ARGS` 里的 `-r 1+s:4`；哨兵不再按限速特征换切法
  - 受管域收窄到 9 个核心域（github.com / api / codeload / uploads / raw / avatars /
    objects / release-assets / githubassets）；反代后缀收成 github.com、githubusercontent.com、
    githubassets.com；剥离 gist / ssh / pipelines 及 Pages、copilot、media、camo、
    user-images、pkg-containers、collector、education、githubstatus、render 等次要域
  - 删 Pages 四段接管（`pages_rules_sync` 与 GHRP_PAGES 配置）；删 `gist.sh` 与 `GIST_TOKEN`
  - 分组只留 core / asset / static，删 blocked / services / track 三组及其短路与面板计数
  - WebUI、动作面板、设备检测套件（`check-all.ps1`）、功能清单与 README 同步收口，无残留引用
  - 删旧「窗口判死」链路残留：`probe.sh` 的 10 个死函数（`pb_fetch` / `pb_head` / `pb_stable` /
    `pb_route_gc` / `pb_log` / `pb_in_list` / `pb_win` / `pb_bad_put` / `pb_bad_has` / `pb_atomic`）
    与连带失引的 `pb_check` / `pb_alive` / `pb_slow` 一并物理删除，一直清到零引用不动点
  - 清 13 条悬空配置：`ST_GH_WIN_N|FAIL` / `ST_GH_CROSS|_DOMAIN` / `ST_GH_HEAD` /
    `ST_GH_CHECK_EVERY` / `ST_GH_FAIL_N|RECHECK|SWAP_COOL` / `GH_SWAP_TO` /
    `ST_ASSET_CANDS|MIN_KBPS`；`GH_WIN` 定义、`action.sh` 与 `run.cgi` 的 `gh-win` 面板项、
    README 状态目录与配置清单同步删
  - `RS_EDGE_FASTLY` 收口为单一真源（`config.conf`）：`resolve.sh` 不再硬抄，`verify.sh` 的
    raw 域验收路径改为只读 config，消除「验收与实际不同步」的隐患

## v4.3.7 (205)
- 证书信任补上用户库那条轨：火狐 EnterpriseRoots 只枚举 AndroidCAStore 里前缀 `user:` 的条目，
  旧版只把 CA bind 进系统库，用户库没有登记，火狐枚举不到就报 unknown CA
  - 新增 `bin/cert-helper.dex`（源码 `src/helper/CertHelper.java`）：`app_process` 加载，
    反射调 Conscrypt `TrustedCertificateStore.installCertificate`，以 system 身份写 DER
    并自验 `user:` alias；不碰 prefs、不装私钥、不加 trust-all hook
  - `service.sh` 反代启动后调 helper 把 `/data/adb/ghsni/ca/ca.crt` 登记进用户库；
    条目落持久分区，登记一次即可、重启后仍在，不挂常驻自愈循环
  - `verify.sh` 新增「用户库信任」项：helper `status` 枚举 `user:<hash>.*`，hash 读 `ca/hash`，不写死
  - `uninstall.sh` 经 helper `remove` 摘条目并按 hash 清 Conscrypt 用户库与旧错误目录残留
  - 判定与清理统一按 8 位 hash 前缀：`ca/hash` 存 provider 全名（`<hash>.<n>`），
    用户库枚举须先剥出前缀再匹配 `user:<prefix>.*`，残留清理同理；直接拿全名拼 `.` 通配，
    序号段会多要求一个点，导致已登记条目被误判未枚举、旧目录残留删不掉
- 修卸载漏解证书库 bind 的缺陷：旧版只 umount hosts，apex/system cacerts 的 bind 在本次会话残留，
  卸载后系统/浏览器仍读到被替换的库；现补 umount 两条证书库路径
- 检测套件对齐骨架 suite 25：`check.ps1` 经同步工具覆盖；顺带修骨架自身一处缺陷——
  `-LiteralPath` 下 `-Include` 不生效，代码文件枚举把 `.md/.json/.dex` 也当代码，误报零引用，
  改为在 `Where-Object` 里按扩展名白名单判定
- 设备命令统一走 base64 通道：`deploy.ps1`/`check-all.ps1` 去掉 `su -c '...'` 拼引号与 70 秒固定空等，
  改 `Dev()` 压 LF 转 base64 经 `su -c sh` 执行，选设备统一带 `-s`；`.ps1` 归一 UTF-8 BOM + CRLF
- 清零引用死函数：`service.sh` `_svc_mark`、`hosts-conf.sh` `pr_cache_age`、
  `probe.sh` `pb_judge_state`/`pb_judge`、`common/functions.sh` `prop_process`（全模块无调用点）
- 常驻进程内存看护：`fallback.sh` 的 guard 巡检读 ciadpi/ghrp 的 `VmRSS`，
  超 `ST_RSS_LIMIT_MB`（默认 256 MB）判跑飞、重建主路径；配置项缺省 0 可关闭
- description 口径改如实：`module.prop`/`README.txt` 原先写「不做 MITM、不装证书」，
  与本机回环反代终止 TLS、靠本地 CA 建立浏览器信任的实际机制不符，改为如实表述
- `update.json` 对齐 v4.3.7/205，`sha256`/`zipSize` 取本地包真值

## v4.3.6 (204)
- 关掉两处已经不产生收益的动作，并补上 `ghrp.log` 无上限增长的漏洞
  - `GHACC` 1→0：受管域在 hosts 里统一落地 `127.0.0.1`，第三方表的真实 IP 已无落表路径
    （`gh520.sh` 自己也跳过 `127.0.0.1` 行），只剩每 4 小时一轮「整表全量实测」，
    而这是模块里最大的一处连打。手动 `sh gh520.sh sync` 仍可用，拉取与过滤逻辑原样保留
  - `ST_DESYNC` 1→0：反代上游按 hint 直连，不经 ciadpi 1081，切法轮换只剩兜底价值；
    换形态恰好是「按分片指纹」最易被抓的时机。兜底要换时手动 `sh desync.sh next`
  - 新增 `GHLOG_MAX`（默认 8 MB）与 `pb_log_cap_open`：`ghrp` 长期持有日志 fd，
    mv 轮转会写旧 inode，只能原地截断。实测 2026-12-12 该文件已涨到 98 MB 无人回收
- `log_rotate` 收敛为一处驱动：主日志走 `pb_log_cap`（mv 留 `.1`），`ghrp.log` 走 `pb_log_cap_open`（截断）
- `verify.sh` 第 5 项改名「加速表」：`GHACC=0` 验「表已停用且受管域已落到 hosts」，`GHACC=1` 仍验表龄
- `features.md` 同步三行（加速表、TLS 分片、新增日志上限），README 两处行为描述改为默认关闭

## v4.3.5 (203)
- 三个不处理的域收口成明文记录，不再只是散落的注释
  - `DOM_BLOCKED` 由 `gist.github.com` 扩为 `gist.github.com ssh.github.com`
  - `ssh.github.com` 新入 blocked：2026-12-12 复测 7 个候选 IP × 443、3 个候选 IP × 22 端口，
    全部不回 SSH banner，属协议层拦截；SSH 非 TLS，也进不了 HTTPS 反代
  - `gist.github.com` 复测仍成立：解析 140.82.112.3 时首页 302/1.09s，`/discover` 与页面
    直连一律 000/≈3.1s，跟随跳转 5 次全断，按 SNI + 路径拦截，不是 IP 问题
  - `pipelines.actions.githubusercontent.com` 维持 `DOM_SERVICES_SKIP`：签名 URL 接管即坏，
    表内 IP 又属微软共享段
- 说明补到三处：`config.conf` 的分组注释、`probe.sh` 的 `pb_group` 注释、README「不处理的域」
- `features.md` 新增一行「不可解域标注」（manual），并同步 README
- `GHRP_DOMAINS` 仍 20 项，探测范围不变；本次只加分组记录与文档，不动运行逻辑

## v4.3.4 (202)
- track 组并入解析轮的探测范围：`RS_DOM` 追加 `$DOM_TRACK`，组内补 `education.github.com`
  - 这两个域走「加速表取 IP → 实测 → 写真实 IP 到 hosts」的直连通路，不进反代、不占证书
  - `education` 返回 302、`alive` 返回 404 都算探通，不再因为「非 200」被误判
- 选路改为两级：表和直连都通时按表来，表必须达到 `max(ST_MIN_KBPS, 本轮最快者 1/4)` 才保留
  - 不达标时这一轮只用直连，避免慢表 IP 长期钉住 hosts（历史 50KB/s 那条占了好几天）
  - 表是唯一探通者时仍用它，不因未达阈值把该域整段丢掉
- 明确排除 `pipelines.actions.githubusercontent.com`：表内 IP 属微软共享段，打 `/32` 会连带劫持同段其它流量
- `GHRP_DOMAINS` 不变，仍 20 项；反代面没有扩大

## v4.3.3 (201)
- 受管名单收口到 20：v4.3.2 一次加了 6 个，复核后撤掉 3 个收益倒挂的
  - 撤 `alive.github.com`：会话保活心跳，请求量极小、加速收益接近零，反而多一个能被 MITM 干扰的登录态入口
  - 撤 `education.github.com`：教育门户，实际访问频率近乎为零，纯占位
  - 撤 `pipelines.actions.githubusercontent.com`：CI 编排接口，runner 在云端，手机端几乎不经过
- 保留 `pkg-containers`（ghcr 层下载）、`github-registry-files`（Packages 文件）、`render`（notebook 与预览渲染）三项
- 名单 23→20，`GHRP_ALLOW` 仍不变；无代码改动，只动配置

## v4.3.2 (200)
- 受管名单 17→23：补 6 个一直不在管的 GitHub 自身入口
  - `pkg-containers.githubusercontent.com`：`ghcr.io` 的 blob 下载口，只管 ghcr.io 时镜像拉到 manifest 就卡在 layer 阶段
  - `github-registry-files.githubusercontent.com`：Packages（npm / Maven / NuGet）文件下载口
  - `render.githubusercontent.com`：`.ipynb` / 富文本 / STL·GeoJSON 预览渲染服务
  - `education.github.com`：教育版门户资源
  - `pipelines.actions.githubusercontent.com`：Actions 运行日志与编排接口
  - `alive.github.com`：网页端会话保活心跳
- 六项都落在既有后缀里（`github.com` / `githubusercontent.com`），`GHRP_ALLOW` 不变，无代码改动
- 代价：解析轮从 16 域变 22 域，开机与周期刷新各多约 20 秒；六项在 ghrp 异常时会与主站一同失效

## v4.3.1 (199)
- 解析选路 `RS_TTL` 1800→3600：受管域已由 hosts 指向 `127.0.0.1`、上游 IP 由反代自行解析并有失败换候选兜底，这里产出的 IP 只作 `-hint` 种子与非受管域回填，30 分钟一轮偏勤；探测本身会触发按 IP 限速，减半后探测轮次同步减半
- 加速表表龄 `GHACC_MAX_AGE` 7200→14400：上游 GitHub520 每天才更新一次，2 小时一拉纯属空跑；受管域走反代不受该表影响
- 两项都只动周期，不动失败驱动的快路径（`ST_GH_WIN_FAIL` / `ST_GH_FAIL_N` / `RS_HOLD_MAX` / 反代 10 分钟黑名单）与 `ST_INTERVAL` 哨兵轮次

## v4.3.0 (198)
- 修复装完反而上不了：装进系统证书库的是 `ca.der`（裸 DER 字节），而 Android 证书库只认 PEM；文件在、权限 644、SELinux 标签也正确，系统却静默忽略，所有经反代的域全报 `unable to get local issuer certificate`。改为装 `ca.crt`（PEM）
- `post-fs-data.sh` 增加装库前后双重校验：进库前验 PEM 头、进库后回读验 PEM 头且与 `ca.crt` 一致，任一不符立即放弃覆盖系统库，不再把无效证书铺进去
- `verify.sh` 的「根证书」项从「文件存在就算过」升级为「PEM 格式 + 与 `ca.crt` 同一张 + 证书库已挂载」，并计入失败数（原来只打印不计失败，会漏报）

## v4.2.9 (197)
- 修复反代拿不到解析结果：`-pass 1` 触发 Go flag 在第一个非 flag 参数处停止解析，`-hint` / `-seed` 从未生效；改为 `-pass=1`
- 新增启动前解析预热（`lib/hint.sh`），把受管域全部 DoH 结果经 `-hint` 交给反代，不再依赖反代自身问 DNS
- 修复反代出站落到外部代理兜底：按 uid 分流到本模块 ciadpi，api / 上传 / ghcr 不再报 unknown authority
- `github.dev`、`ghcr.io` 的出站并入本模块分片（原「切片参数不适用」是假象，真实原因是出站被外部代理劫持）
- 状态目录改 0711，反代可写日志但仍读不到 CA 私钥（0600）
- 反代直通改用自身解析，未知 SNI 直通恢复（Pages 自定义域名不再被误伤）
- 哨兵每 60s 对账反代出站规则，被外部代理模块 flush 后一分钟内自动补回
- 修路由回收空转：判据从「只看加速表」改为「加速表或解析表」，不再反复撤掉并补回同一批 /32（3 小时 519 次）
- 抢链序加 300s 节流，不再每分钟与外部模块对拉
# 版本记录

每个版本的完整说明（根因、实测数据、验证方式）随版本条目列在本文件；下方按版本列一句话结论。

- v4.2.8 — `*.github.io` 子域并入反代链：hosts 不支持通配，改按 Pages 四段（185.199.108–111.0/24）只对应用 uid（`GHRP_PAGES_UID`）重定向到 127.0.0.1:443；同时 ghrp 新增 SNI 预读与未知后缀直通（`-pass`），同段上绑自定义域名的 Pages 站退化为原样 TCP 隧道，不再被握手拒绝打挂。规则由 `lib/cover.sh` 的 `pages_rules_sync` 单点增删，卸载与 direct 兜底都会撤掉。
- v4.2.7 — 修 `github.io` 反代拒绝：`start_ghrp` 从没传过 `-allow`，一直用内置默认后缀，而默认表里没有 `github.io`。结果 hosts 把 `github.io` 指向 `127.0.0.1`、反代却在握手阶段以「域名不在允许列表」拒掉，`000/5ms`。新增 `GHRP_ALLOW` 配置项并显式传入，权属改成配置驱动；后缀匹配自动覆盖所有 `*.github.io`。
- v4.2.6 — 受管名单补图片四域（`media` / `user-images` / `camo` / `private-user-images` .githubusercontent.com）：README 图片、Issue 附件走同一条反代链路，不再落到真实 IP 直连；均落在反代既有后缀内，无需改二进制。包镜像（`pkg-containers` / `github-registry-files`）与 `api.githubcopilot.com` 仍不接管——工具自带 CA 包，指到本机会证书报错
- v4.2.5 — 受管域不再依赖解析层：反代在听就按 `GHRP_DOMAINS` 全额落地 `127.0.0.1`，某域本轮没探通也不再从 hosts 消失（实测 raw 曾因此掉线整轮 30 分钟，表现为同一链接一次通一次不通）。非受管域未命中时先沿用上一轮 IP，连续 `RS_HOLD_MAX`（默认 3）轮不通才丢弃。受管名单补 `uploads.github.com`、`release-assets.githubusercontent.com`（均落在反代既有后缀内，无需重编 ghrp）
- v4.2.4 — 加分层观测：`probe.sh` 提供 `pb_now_ms`/`stg`，service.sh 记 ciadpi 启动、反代启动、规则对账、启动全程；resolve.sh 记每域选路与整轮；desync.sh 记切法变更。日志落 `/data/adb/<id>/log/stage.log`（256KB 轮转，`STAGE_LOG=0` 关）。只记不改，选路与切换逻辑零改动
- v4.2.3 — 骨架对齐：`# suite` 2→5（check/verify/build 三件套同步）；打点从模块目录搬到 `/data/adb/<id>/run`（升级整目录替换会连带删掉，验机第 [3] 项永远读不到）；hosts 渲染去重（受管域多候选都渲染成同一行，原来每个域重复两行）；验收项「解析纠正」判据同步为「真实 IP 或 127.0.0.1 都算落表」
- v4.2.2 — 上游候选改为「握手验得过才算活」：逐个候选做完整 TLS 握手并验链，验不过当场换下一个，握不过的 IP 记 10 分钟黑名单；回环与私有地址不再进入候选（修 ghrp 自拨 127.0.0.1 的自环）；上游失败判据从「TCP 通就交差」改成「整条链路可用才交差」
- v4.1.8 — 判死改成「同一轮隔 4 秒复检、两次都死才换」，既不抖也不再等两个周期；检查周期 90 秒；候选探测超时 6 秒；装机脚本修正在装模块只落暂存区导致热重启仍跑旧代码
- v4.1.7 — 停掉模块自身的「连打」：换 IP 改成连续 2 次失败才动手、换完 300 秒冷却只记不换；主站检查周期 60→180 秒；动态 /32 规则状态未变就整段跳过，不再每分钟「先清后加」；候选探测单次超时 20→6 秒
- v4.1.6 — 采样判据抗抖动：由 2 秒 speed_download 改为 5 秒窗口内实际下载字节数（整数、不受握手占比干扰），避免短样本把慢地址判成快、把快地址判成 0
- v4.1.5 — 选路判据从「探通就用」改成「探通后测吞吐、按实测速度排序取最快」：慢地址（实测 50KB/s）不再长期占住 hosts；上一轮 IP 只作优先候选，同样要重新探通与测速，慢的当场淘汰；主站候选池扩到 10 个
- v4.1.4 — 页面按当前实现重排：每行都对应一个真功能（监听/QUIC/切法/MSS/动态/32/解析覆盖域），删掉重复字段，接口只汇总文件与内核状态
- v4.1.3 — 打开页面秒开：去掉 sleep 与 ps 轮询，开浏览器交给脱离终端的进程；页面按当前功能对齐（去掉假的 C 组失败，换成解析纠正条数/时间，状态表去掉不存在的 hosts 副本）
- v4.1.2 — 入口收敛：删掉页面里的 KSU 桥与音量键/repo/promo 跳转，只留「操作」→ 浏览器打开页面
- v4.1.1 — 修 WebUI：page/cgi-bin/run.cgi 安装后被设成 0644，busybox httpd 不当 CGI 跑，接口全 404；安装设 0755，打开页面时再补一次
- v4.1.0 — 选路改为「谁先通用谁」：三家 DoH 合并候选、单次探通即采用、旧 IP 逐条复验、失败即时重算
- v4.0.9 — 探测降频：TTL 30 分钟、快筛 2 次、候选 4 个；旧 IP 先复验再沿用
- v3.7.0 — 运行期状态收进一个目录
- v3.6.8 — 修「死 IP 之间空转」
- v3.6.7 — 修「网段更新后规则不跟随」
- v3.6.6 — 修「错钉 IP」两个根因
- v3.6.5 — 页面 CGI 改名 run.cgi + 强制补回 shebang
- v3.6.4 — 本地派生不再放大共享 CDN 段
- v3.6.3 — 补 ASN 前缀的覆盖缺口
- v3.6.2 — 修 `/meta` 解析把设备打满 CPU
- v3.6.1 — 网段自更新改为多源 + 本地兜底
- v3.5.10 — 修「资源域死 IP 永远不换」——gh_cross_ok 的对照域会回退到正在判定的那个域本身，…
- v3.5.9 — 修「外部整批清空后动态 QUIC 空窗约 60 秒」——实测 filter 与 nat 会被外部…
- v3.5.8 — 修「静态 QUIC 拦截丢失后无人补」——实测 filter 表被外部周期性清空时，带 -dyn…
- v3.5.7 — 修 C08「443 规则短命重复」——pb_ensure_route 里 `-C` 判定与 `-…
- v3.5.6 — 修「点操作后页面打不开」——httpd 与 TTL 监视器原来用裸 `&` 挂起，KSU 点完「…
- v3.5.5 — 修 C14「直连放行越位」——direct_pos() 把 `iptables -S` 的行号（…
- v3.5.4 — 修 C05「QUIC 覆盖不全」——落在 GH_CIDRS 网段外的 /32（Fastly 1…
- v3.5.3 — 入口整体搬到「操作」按钮，点开直接进浏览器页面
- v3.5.2 — 动态 /32 的插入位置从「相对最后一条 443」改回绝对锚点
- v3.5.1 — 修 `GH_CIDRS` 多行串直传 awk 导致 CIDR 归属判定全废
- v3.5.0 — 修兜底锚点漏判 `RETURN` 导致直连条被插到链尾
- v3.4.9 — 修动态 /32 插到直连放行条上面
- v3.4.8 — 修直连放行被规则重建顶成死规则
- v3.4.7 — 彻底移除 IPv6 通道，全模块只走 IPv4
- v3.4.6 — 修直连放行的两条真缺陷
- v3.4.5 — 补上更新提示的最后一环，并给直连兜底加复查
- v3.4.4 — 动态 IP 的 QUIC 不再漏、死 IP 全域共享
- v3.4.3 — 后台进程可被正常停止
- v3.3.5 — 多模块共存下不再自环
- v3.2.8 — 让「直连通、代理不通」的 IP 真正走直连。内容域的 IP 都落在 GitHub 静态网段里…
- v3.2.7 — GitHub 网段规则的插入位置
- v3.2.6 — 进程单入口
- v3.2.5 — 动态 /32 插入锚点
- v3.2.4 — 变更留痕收进同一把锁
- v3.2.3 — 函数内变量串台
- v3.2.2 — IPv6 备用通道的优先级倒置
- v3.2.1 — IPv6 在本模块里天生只能直连
- v3.2.0 — 底层收敛：状态、判活、决策各收成一个入口
- v3.1.1 — 修「内容段与主站被换到死 IP 却迟迟不换」
- v3.1.0 — 修掉直连判定缓存的并发写污染
- v3.0.9 — 修掉「判活造假」
- v3.0.8 — 修掉两条可用性缺陷
- v3.0.7 — 继续压缩连接耗时，并补上资源域自愈空档
- v3.0.6 — 压缩连接耗时（不降判定口径）
- v3.0.5 — 根治 iptables 规则重复
- v3.0.4 — 修 iptables 规则幂等缺陷
- v3.0.3 — 补两处规则缺口
- v3.0.2 — 按域名重要程度分级处理失败
- v3.0.1 — 大版本，底层分层重构（能力不减，只收敛职责）
- v2.4.0 — 分层重构（能力不减，只收敛职责）
- v2.3.0 — 新增兜底层 fallback.sh
- v2.2.8 — 修复主站有可用 IP 却一直不换
- v2.2.7 — 修复资源域被 api 的 IP 顶掉
- v2.2.6 — 修复 IPv6 段失效不自愈
- v2.2.5 — 修复 IPv6 切换被修剪的真实缺陷
- v2.2.4 — IPv6 备用通道扩容到 11 个域
- v2.2.3 — 新增 IPv6 双栈备用通道
- v2.2.2 — 修 check 双重加锁导致空转
- v2.2.1 — 修 uid 0 例外规则漏了 DNS 放行
- v2.2.0 — 修主站检查「周期比单次耗时还短」
- v2.1.9 — 撞锁日志补上持锁进程身份
- v2.1.8 — 修互斥日志重复三遍
- v1.6.8 — 修「github.com 主站死了没人管」这条盲区
- v1.6.7 — 修三处会导致「好 IP 被换成坏 IP、坏 IP 永远不换」的缺陷
- v1.6.6 — 修 MSS clamp 默认值反噬
- v1.6.5 — 分片切法轮换
- v1.6.4 — ①修加速表解析：`gh520.sh` 里跳过注释行的正则由 `^\s*#` 改为 `^[[:sp…

## build 364 修（不升版本）：gist.githubusercontent.com 从 502 到 301，36 域全通

- **现象**：36 域验收里唯一 FAIL 恒为 `gist.githubusercontent.com` 502，与链路时段无关，稳定复现。
- **根因（三处叠加，逐个证死）**：
  1. **该域被错误放进 `RS_MIRROR`**：镜像站 gh-proxy.com 对它回 `404 Not Found`（实测：`HTTP/1.1 404`，`Content-Type: text/html`）。它一进镜像名单，`hint_skip_mirror` 就跳过它的 IP 探测，池里只剩镜像行。
  2. **族内互借跳过探针**：镜像 404 后回落直连时池内无 IP，`hint_family_borrow` 从同族兄弟域借来 140.82.112.21 / 140.82.114.21 / 140.82.113.22 三条并**直接写进池**。这三条对 gist 只回 `200 + 4 字节 "OK"`（实测原始返回 `200 0.826 0 |4`），是空壳；但握手比 185.199 真边缘快，一进池就抢跑 → 请求期判空壳换边后仍空壳 → 整域 502。这与已撤销的 Go 侧 `familyCandidates` 同类：证书同族 ≠ 前端同族。
  3. **垫后来源用了候选面而非实测面**：`_hb_rest` 从 `cand`（候选全量）取地址垫后，而候选里含「本轮没测到」的地址（本域凑够 4 条成功就 break，后面的根本没上秤，既不在 score 也不在负缓存）。于是未经任何验证的地址被直接写进池。
- **修法（三处，均从根因断）**：
  1. `config.conf`：`RS_MIRROR` 删掉 `gist.githubusercontent.com=gh-proxy.com`，写清理由；该域回归普通内容域，走直连 IP，真边缘是 185.199.108–111.133。
  2. `lib/hint.sh` `hint_family_borrow` 使用处：借来的地址必须逐条过 `hint_score`（本域真握手 + 证书自证 + 空壳判据），通过才收，失败进负缓存；不再直接写池。
  3. `lib/hint.sh` `hint_build`：新增 `tried` 文件，在调用 `hint_score` 之前落「域 IP」；`_hb_rest` 改从 `tried` 取，池里每一条都必须是本轮真测过的。蜂窝「探过失败仍垫后」的原意不变。
- **验证（2026-12-21 19:2x，PKR110，WiFi）**：
  - 探针判据本身正确：`hint_score` 对三条空壳均 `rc=1`；`hint_tls_once` 对 185.199.108.133 通过（2.97s）。
  - 重建后池行：`gist.githubusercontent.com 20.217.135.1;185.199.111.133;`（不再出现 140.82 空壳）。
  - 直连真边缘：185.199.108/110/111.133 均 301（0.6s / 1.0s / 1.8s），.109 超时。
  - 经 ghrp：gist `301 / 0.274s`；`verify.sh` **全域连通|OK|36 个受管域经反代均可用**（36/36）。

## build 364 修（不升版本）：切网后档位落到慢档，第 5 项蜂窝方向从 15s 白屏恢复到 2s 内

- **现象**：五项验收第 5 项稳定失败。WiFi→蜂窝后连打三枪 `000/15.0s`、`502/14.9s`、`000/15.0s`；回 WiFi 首枪 15.0s、二枪 1.08s、三枪 0.20s。两次独立复测完全一致，不是抖动。
- **根因**：`resetLinkSample()` 在每次链路切换时把档位写死成 `linkSlow = 0`（快档）。切网那一瞬对新链路没有任何样本，于是用上一张网（WiFi）的预算去赌蜂窝：`dialPerIP 3s`、`edgeVerifyTo 2s`、`headerFast 3s`。而蜂窝上分片 ClientHello 的握手常态就超过 3s、首字节 4–6s（`headerSlow` 注释里早有实测）。日志证据链：
  - `链路切换：…rmnet…，清空连接池与选路记忆并重新选路`（19:31:14）
  - `上游失败 /: timeout awaiting response headers（冷启动=true）`、`上游 github.com 全部候选失败（16 个），已丢弃解析缓存` 每 5s 一轮
  - 直到 19:31:49 `上游失败后换边缘重放成功` 拿到 532KB 响应，才有 ≥32KB 传输样本把档位翻成慢档
  - 即「翻档要等一次成功传输，成功又要先过 3s 握手」的鸡生蛋
- **修法（一处，根因）**：`resetLinkSample()` 改为切网后落到**慢档**（`linkSlow=1`、`linkStreak=-1`）。切网后慢档自动带出 `dialPerIPSlow 5s` / `raceDialRetrySlow 2.5s` / `edgeVerifyToSlow 5s` / `headerSlow 10s` / `bpsSampleMaxSlow 20s`，一处带动全局，不改任何阈值、不加兜底。两个方向的代价不对称：误判慢只是把预算放大（预算是上限，正常边缘 200–500ms 照样立刻出结果），误判快就是整域 15 秒白屏加 502，所以无样本时必须取宽容的一侧。有两次实测快样本（`bpsFastEnough`×2）即翻回快档，WiFi 首屏几百毫秒内自然纠正，不影响原快链路体验。
- **验证**：见本次五项重测记录（第 5 项双向均达标）。

### 同版第二修：慢档收窄并发面只在「实测确认慢」之后

- 上一修让切网后落到慢档，蜂窝侧从「15s 全废 + 502」变成三枪全 200；但暴露出第二处：慢档把竞速面收窄成 `width=3`、`maxWaves=2`，16 个候选只试到 6 条。
- 现场（19:40 蜂窝→WiFi）：前 6 条恰好都不在当下可用位，慢档每条要等满 5s，13s 后整域判「全部候选失败」再靠补扫救回，首枪就绪 11.7s、总 12.4s。
- 根因：把「预算该放宽」与「能并行试几条」绑成了同一个开关。预算是上限（放宽不花钱），并发面决定多久能试到活位。
- 修法：新增 `slowConfirmed()`（`linkStreak ≤ -2`，即慢档已被实测确认）。`raceUpstream` 的 `width/maxWaves` 收窄改由 `slowConfirmed()` 决定；预算仍由 `slowLink()` 立即放宽。切网起步不再自缚并发。
