# 功能清单

这个模块对外提供哪些功能，一行一个。`check.ps1` 拿这张表核对「每个功能是否真有对应的检查」，防止新功能加上去了、`verify.sh` 还是老样子，结果一路全绿而那条功能从没被验证过。

三列含义：`verify` = 由根目录 `verify.sh` 的同名检查项保证；`lifecycle` = 由生命周期脚本的打点保证（如 `run/svc.start`）；`manual` = 只能人工确认。

| 功能 | 由谁保证 | 说明 |
|---|---|---|
| 模块在位 | verify | `module.prop` 可读、模块目录已落位 |
| 监听1081 | verify | 分片代理端口可连 |
| 规则条数 | verify | 443 重定向规则已铺开 |
| 落地层 | verify | 受管域在 `hosts` 逐条指到本机回环，v4 `127.0.0.1` 与 v6 `::1` 两条都写；反代未双栈在线时**先等就绪（`RS_LIVE_WAIT`）**，等不到就不落地，渲染出空表也拒绝落地——空表接管等于受管域一条都不经反代 |
| 全域连通 | verify | 受管清单 36 域逐条走 hosts 反代路径实测（uid 2000）；资源域 404/301/302 算正常，主域必须 2xx/3xx。含页面内资源域（camo/user-images/private-user-images/raw.github.com/render/media/viewscreen）与 usercontent 族（cloud/desktop/favicons/avatars0-5） |
| 在役地址守卫 | manual | 哨兵定时巡检主路径进程与规则：缺失即按节流重建，内存跑飞（VmRSS 超限）也重建；主路径不在时不摘规则回纯直连，只等待下一轮重建 |
| 开机拉起 | lifecycle | `service.sh` 写 `run/svc.start` / `run/svc.end` |
| 哨兵单实例 | lifecycle | 同名进程按 PID 选主，重复启动会自己退出 |
| 哨兵自检 | manual | 单实例哨兵定时巡检，进程或规则缺失时重拉 `service.sh` |
| TLS 分片 | manual | `ciadpi` 按 `-r 1+s:4` 切分 TLS 记录，只在真机访问时体现；形态固定为 `ARGS` 那一套 |
| 上游选路 | manual | 上游候选只作为 ghrp 反代回源喂入（`-hint` / `-seed`），不写进 hosts：每域先取当前网络系统 DNS 的 A/AAAA 现解（动态跟随：按活动网络取 DNS 服务器，换网立即重读，解析走 `bin/sysdns` 直发报文以绕开 hosts 劫持）与 meta6/meta 段派生的 Fastly 边缘模板，过可信前缀族 `gh_ip_ok` 门；目标级限流走 `rl_allow` 唯一入口，跨目标并发受 `HINT_PARA` 上限约束；准入只认本轮实测，两级判活 + 双枪确认——先过 443 纯 TCP 预筛（`TCP_TO`，连不上立刻出局，不再白等 TLS 超时），再过带 CA 校验的 GET 实测（前 1KB），2xx/3xx/4xx 且耗时 ≤ `HINT_STABLE_TO` 才算一枪过；同一候选同轮间隔 2s 再打第二枪（同目标共 1 次 TCP + 2 次 TLS，在 §16 每分钟 ≤4 次预算内），两枪都过才写 score、取较快耗时，单枪通过视为抖动不进池；弱稳定域（`gist.github.com`、`release-assets.githubusercontent.com`、`objects.githubusercontent.com`）例外：本机到 Fastly 边缘间歇抖动，按 3 枪任一过即入池，判据本身不变（本轮真连 + 证书自证 + 2xx/3xx/4xx），弱可用由 ghrp 竞速 + 失败表兜住；其中资产回源类域（`HINT_ASSET_EDGE_DOMAINS`：`release-assets` / `objects` / `cloud` / `viewscreen`）另有三项域级处置：解析取两源并集（单源 2 条易全落死位）、3xx 的 Location 主机必须是本域（跨域 301 是 GitHub AFD 的假活口，会 301→github.com 造成前台 404）、候选排序不抬高自有段（否则 AFD 段占满 `HINT_POOL_MAX` 把 Fastly 位挤出探针）；按耗时升序取前 `HINT_CAND_MAX`，族别不分配名额（v4/v6 同池同一把尺，谁快谁稳谁进）；A 与 AAAA 同轮解析、同一套准入（证书自证 + 纯净 + 稳定），已无族别纳管门（2026-12-18 实测 v6 裸连可用：`2606:50c0:8000::153` → 200/0.66s、`8001::153` → 200/2.97s）；v4 边缘模板段前缀取本轮 A 记录 ∪ 内置 `HINT_V4_FASTLY_NETS`（185.199 四段 + 151.101 四 PoP）全量去重，候选按段前缀分桶 round-robin 交错入探（自有段 20./140.82. 优先、不参与轮换），避免前几段占满 `HINT_POOL_MAX` 把后段 PoP 整组挤出截断；末位按域类取整族（usercontent `HINT_V4_LAST_UC` 133/153/154/215、assets `HINT_V4_LAST_ASSETS` 153/154/215），不再写死 .133；活不活由双枪探针淘汰，模板不判生死；本轮未通过的候选不沿用旧成功记录、不做次优补位；坏节点按「域×IP」进 `NEG_TTL` 短负缓存（60s 复查），探针成功即解除；负缓存死位不占本轮 `POOL_MAX` 候选槽，槽位顺移给未探过的段/末位，避免探针预算反复砸在刚证死的地址上，系统 DNS 取不到当前网络服务器时本轮不重建、沿用上一份快照；缓存周期跟随解析记录的 TTL（夹在 `TTL_MIN`..`TTL_MAX`）；每域候选池上限 `HINT_POOL_MAX`；seed 由本轮存活的自有段候选 + meta 自有段动态派生，共享段只留按域 hint；官方权威表按语义族成表（`F` 行「族→地址集」只写一次、`D` 行「域→族」写归属，族为 `core`/`api`/`pages`/`content`/`assets`/`solo`），同族多个域共用同一份地址集，`content`/`assets`/`solo` 官方 meta 无精确地址时留空、由实时解析供地址，不再逐域抄写（v5.7.3） |
| 上游纯净归属门 | manual | 第一层根源防污染：候选只来自当前系统 DNS 解析，不引入任何第三方公共 DNS；候选除粗前缀 `gh_ip_ok` 外再过 `ip_pure` 归属判定，先剔回环/私网/链路本地等保留段，再按基线（与粗族同宽）∪ meta 公告段判归属；精确门不设窄于粗族的基线，蹭前缀的外来单点在此剔除；核心域 DoH 空/投毒时优先取 meta 公告 `/32` 单地址补位，只剩聚合段才取段内代表位兜底，不靠公共 DNS 猜；核心域「有解析值但全部探死」时同样进 `/32` 补救轮再探一次，不因解析非空就跳过补位 |
| 上游纯净对账 | manual | 第二层定时兜底：哨兵按 `ST_PURITY_EVERY` 周期调 `purity_reconcile`，把脱离权威段（官方 /meta ∪ RIPE AS36459 ∪ 基线）的残留候选剔出 hint-all/seed、清掉回环/私网段，并重算 `GH_TRUST` 白名单；某域或种子过滤后为空时原样保留原候选，不把上游池剔空，疑值交给反代握手与证书验活出局 |
| 反代陈旧守卫 | manual | 哨兵按 `ST_GHRP_EVERY` 巡检 ghrp 上游快照；致命判定只计 `DOM_CORE` 控制面域，连续 `ST_GHRP_FAILS` 轮不通才 `hint_refresh` 重建池并热重启 ghrp；`DOM_ASSET`/`DOM_STATIC` 资源域不通只记观察日志、不进致命 streak、不触发整池重建（资源域被链路封死换池也救不回，混计会反复杀掉还活着的反代）。`ghrp_start` 成功须「端口监听 + `pidof` 进程」双齐备，进程没留住返回 1 记 ERROR，不再误记 `started pid=` 空；bin/ghrp、bin/ciadpi 权限三处兜底在役：打包判 100755、customize.sh `set_perm 0755`、service.sh 运行时 `chmod 755`，不致落成 0644 拉起失败 |
| 分片范围收窄 | manual | Fastly 段（`RS_NOFRAG_SEG`）绕过分片，规则排在 catch-all 之前：实测同一 IP 直连 `301`、经分片 `000`，分片本身是故障点；不分片后 `raw` 等资源域直接通 |
| 动态 /32 | manual | 接管网段之外但反代上游已在用的地址（`hint-all` + `seed`）自动补成 `/32` 规则；输入只来自本轮上游候选，仍过可信前缀族与域名后缀门，条数受 `DYN_MAX` 上限 |
| 池轮换完整性 | verify | `hint-all` 不得被「本次系统 DNS 能解析的域」整份覆盖削薄：镜像域必须逐域在池（`mirror:` 行或 IP 行都算），全量受管域只容 2 个瞬时缺口。切网瞬间解析全空时池会从 35 域掉到 14 域、`github.com` 与镜像域整块消失，缺席域改由 ghrp 自解析/seed，表现为主页资源时好时坏与加载错序；`hint_fast` 非镜像域解析为空时沿用旧池行（只补不削），镜像行首轮由 `hint_mirror_fill` 6 路并发补齐 |
| 根证书 | verify | 本地 CA 已挂进系统证书库，Chrome/系统应用才肯信任反代 |
| 用户库信任 | verify | 本地 CA 经 helper 登记进 Conscrypt 用户库（`user:` alias），writer 与 reader 同目录——本机 SDK35 实测 AndroidCAStore 只枚举 `/data/misc/keychain/cacerts-added`（Conscrypt 默认用户库根）；per-user 镜像目录只作上一版游离残留的清理轨，不作写入目标；权限走 `chown` 跟随目录 + `chmod 644` + `restorecon`/`chcon` 沿用目录标签，不硬编码 SELinux 标签 |
| 证书巡检 | lifecycle | `lib/fftrust.sh` 的 `ff_ca_audit` 查三处：`user:` alias 可枚举、legacy 用户库目录有与 `ca.der` 一致的证书、火狐两处开关为 true；`service.sh` 开机跑一次、哨兵按 `ST_CERT_EVERY`（默认 900s）周期复用同一入口 `ff_trust`，缺一处即补装并回读如实记结果——用户库被系统在重启/切用户/清凭据时重建后能自愈，不再长时间假绿 |
| 火狐第三方根 | verify | 火狐未运行时把 SharedPreferences 开关 `pref_key_allow_third_party_cert_roots` 置 true，引擎才会导入 Android 用户库根；卸载回退该键 |
| 纯反代落地 | manual | 受管域流量强制经过模块本机回环反代：hosts 同时指 `127.0.0.1` 与 `::1`（v4 与 v6 都接住，火狐的 AAAA 不会裸连 Fastly），本地 CA 终结 TLS；不做「直连优先 / 反代兜底」回退，也不把真实 v4/v6 地址写进 hosts。**例外（`RS_HOSTS_SKIP`）**：`release-assets.githubusercontent.com` 与 `objects.githubusercontent.com` 仍受管、仍由 nat 按 IP 段重定向进 ghrp，但**不写 hosts**——保留火狐解析到的真实边缘地址作原始目的（`SO_ORIGINAL_DST`），ghrp 直连该边缘，不走自选边；写 hosts 会把目的地址抹成 `127.0.0.1`，逼 ghrp 自解析成 Azure 段，实测 302→301→404 |
| 日志上限 | manual | 主日志 200KB、`ghrp.log` 8MB（`GHLOG_MAX`），统一由容量守卫处理：主日志 mv 轮转留 `.1`，`ghrp.log` 原地截断（进程长期持有 fd，mv 会让写入落到旧 inode）。ghrp 日志落 `/data/local/tmp/ghrp.log`（`GHLOG_PATH`，单一真源在 `lib/state.sh`）：`/data/adb` 是 0700 root，降权到 uid2000 的 ghrp 打不开任何该目录下的文件，放那里会在首次轮转后永久静默 |
| 动态化边界 | manual | 网段、边缘邻居、反代 seed、allow 后缀、可信前缀均运行时派生（meta 权威段 + 系统 DNS 实测记录优先，内置基线/末位表仅补位）：allow 后缀从受管域清单末两段派生，可信前缀在固定基线之上再并 meta 段前缀；但受管域名清单无官方端点可拉、ghrp 二进制内部自解析出的污染 IP 模块侧没有钩子可过滤、上游 SNI 阻断策略变化不在脚本自循环范围内 |
| 镜像同源代取 | manual | 镜像域的字节由 ghrp 自己取回后按**原域**回吐，不用 302：`github.com` 的 CSP 是 `script-src/style-src github.githubassets.com`，302 落到镜像域会被浏览器按最终 URL 拒绝执行（网络层 200、页面缺 JS/CSS）。镜像条目 `域 mirror:站@ip1,ip2;` 随池下发（ghrp 降权做不了 DNS），测不通或镜像回 ≥400 即回落直连，镜像回 3xx 只跟同站。设备实测 99 个静态资源 99 成功、首屏 8.34s |
| 反代 h2 优先 | manual | 客户端侧 ALPN 为 `["h2","http/1.1"]`，`http.Server` 设 `TLSConfig` 以触发 Go 内置 h2 注册（不设则不注册，`setupHTTP2_Serve` 会直接返回）：协商到 h2 走 h2、否则 h1，两条都可用。h1 下浏览器单域 6 并发、99 资源要 26.17s；h2 多路复用后 8.34s，主文档 0.48s |
| 实测链路分档 | manual | 快慢档只由实测正文速率决定（`noteLinkSpeed`：连续 2 次低于 256KB/s 升慢档、连续 2 次不低于降回），不看出口是 `wlan` 还是 `rmnet`——出口类型是运营商随时会改的外部事实，按它写死预算（竞速宽度、拨号/首响应预算、验首响应、停滞续取、采样门槛）会随运营商策略变化而失真。`mobile` 字段只留日志与切网清样本，切网时 `resetLinkSample` 清零档位 |
