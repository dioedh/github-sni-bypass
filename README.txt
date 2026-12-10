# GitHub SNI Bypass (ciadpi) — Magisk 模块

作者：Delete&

在手机本地跑 [byedpi/ciadpi](https://github.com/hufrea/byedpi)，用 TLS 记录分片绕过针对 `github.com` 的 SNI 阻断；同时用自己的 hosts 表解 DNS 污染。全程不占 VPN 槽、不做 MITM、不装证书。

一句话概括能力：**只接管 GitHub 自己的 IP，做分片 + 钉定 + 自动轮换 + 自检自愈，只改内存不改系统分区，卸载即还原。**

## 它现在做什么

- **只管 GitHub 的流量**。iptables 只把 GitHub 网段（由 `api.github.com/meta` 自动更新）的出站 TCP 443 重定向到本地代理，其他网站的 443 完全不碰。
- **TLS 分片过阻断**。策略 `-r 1+s:4`，在 ClientHello 的 SNI 位置切出 4 个 TLS 记录，让中间设备拼不出完整 SNI。
- **hosts 自己写自己挂**。开机把钉定写进 `/data/adb/ghsni/hosts`，bind mount 到 `/system/etc/hosts`，写后 `chcon u:object_r:system_file:s0`。
- **hosts 表自动更新**。每 2 小时拉一次加速表，补齐 `api` / `codeload` / `*.githubassets.com` 等主域；自己的钉定优先，同域名不重复写入。数据源是候选池（`GHACC_URLS`）：主源 `raw.hellogithub.com/hosts`（GitHub 加速表），拉不到或内容无效就顺序回落到 `gitlab.com/ineo6/hosts` 的 `next-hosts`（同一项目的 GitLab 镜像），再不行用 `godfather1103/github-hosts` 的第三方表，全挂才保留旧表。后两个的表结构都与主源相同，落表前照样走全量实测过滤。
- **`github.com` 的 IP 不盲信**。采纳前做两次 TLS 建连（间隔 3 秒），之后按自适应节奏复检：正常 1 小时一次，出现失败就收紧到 5 分钟；不通过就按 `GHACC_GH_FALLBACK` 顺序换，失败过的 IP 进 `/data/adb/ghsni/acc-bad`，24 小时内直接跳过。
- **表外的 GitHub IP 也管**。加速表里 release 附件（S3）、`github.blog`、pipelines、fastly CDN 这些域名指向的 IP 往往不在云端网段里，光靠网段规则等于裸连。`sync` 时把 hosts 里出现、但不在云端网段里的 GitHub 域名 IP 自动补成 `/32` 重定向规则（上限 `DYN_MAX=24` 条），hosts 一变就同步，下次重写时按新表增删。
- **切法不是焊死的**。固定的段长和顺序本身就是稳定特征，链路侧按「分片形态」做指纹时换 IP 也没用，所以内置多套切法可轮换，切换前先在临时端口试起一次 ciadpi，起不来就把这条参数拉黑（见「分片切法轮换」）。
- **外发握手改写 MSS**。mangle 表给 GitHub 各网段的外发 SYN 改写 MSS，让第一段更短、握手跨段，值和开关都在配置里（见「MSS clamp」）。
- **哨兵自愈**。进程或规则丢了自动拉起；探测连续失败自动换节点（见下一节）。
- **两个附带工具**。`gist.sh` 走 API 读写 gist（网页被按 SNI 阻断，打不开）；`clean.sh` 在模块目录被手动删掉后负责收尾。

## 原理

1. `ciadpi` 监听 `127.0.0.1:1081`（透明代理模式 `-E`）；
2. `iptables -t nat` 只把云端网段里的出站 TCP 443 重定向过来（网段条数随 `/meta` 更新），`uid 0` 提前 RETURN，防止代理自己的上游连接死循环；网段管不到的 GitHub IP 由动态 `/32` 规则补齐；
3. ciadpi 拆 TLS 记录，走原本线路发出去；
4. hosts 先于 DNS 生效，把 `github.com` / `raw` / `api` / `codeload` / `avatars` / `objects` 等钉到实测可用的 IP；
5. `dns-sync.sh` 负责组装 hosts 并挂载，`gh520.sh` 负责拉取与校验加速表；
6. `sentinel.sh` 定时看住上面所有环节。

关键路径：运行期状态全部在 `/data/adb/ghsni/` 一个目录里（`/data/adb` 下只有模块目录和它），目录内 `hosts-base`（原始 hosts 备份）、`hosts`（工作副本）、`pins`（运行时钉定）、`acc`（加速表条目）、`acc-bad`（坏 IP 记录）、`probe`（探测缓存与退避）、`linedead`（线路台账）、`log`（日志）。删目录即清空状态，卸载时自动删。

## 哨兵

`sentinel.sh` 里有三个节奏，别混在一起看：

**巡检，每 60 秒一片（分片睡眠的每一片都查一次）**

- 代理进程（`pidof ciadpi`）或 443 规则没了 → 立刻重跑 `service.sh` 拉起，不受探测间隔影响。规则检查是 15 个网段**逐条 `-C` 校验**，丢一半也会被抓到；
- 重拉带冷却 `ST_REVIVE_COOLDOWN`（默认 120 秒），服务起不来时不会每分钟反复重拉；被互斥锁挡住（`exit 3`）时只记一行日志，等另一个实例自己起；
- v1.5.4 之前这一步只在整轮探测之后做，默认 `ST_INTERVAL=3600` 意味着进程挂了最长一小时才被发现（实测杀进程后 200 秒没有任何动作）。

**探测循环，每 `ST_INTERVAL` 秒（默认 3600）**

- 整轮结束前再核对一次代理与规则（和上面的巡检同一套检查，防漏）；
- 以 `uid 2000` 请求 35KB 的 `LICENSE`，算 KB/s；响应码异常**或**速率低于 `ST_MIN_KBPS`（默认 10）都记一次失败；主目标不通时用 `ST_URL2`（默认 `https://api.github.com/`）兜一层，该轮跳过速率判定；
- **失败按类型分开处置（v1.5.5）**：`000` + ≤1.2 秒判「握手秒断」（按名字精确阻断的特征，换节点治不好，首次只排 60 秒补偿测、连续两次才进 300 秒冷却）；2.5~7.4 秒判「链路限速/慢死」（120 秒冷却，连续 `ST_DESYNC_RST` 次还会顺手换一套切法）；≥7.5 秒判「超时/黑洞」（300 秒冷却）；其余 `000` 才按普通失败累计。以前这三类混在一起，攒够 3 次就去换节点，白换还多打一轮请求。**v1.6.5 把上界从 4.2 秒放宽到 7.4 秒**：实测限速期会出现 6 秒左右的慢死，落在 4.2~7.5 之间时原来两头都不判，这类失败既不计入限速计数、也不触发切法轮换；
- 连续两轮 `rotate.sh auto` 都失败、或距上次候选发现超过 `ST_DISCOVER_AGE`（默认 6 小时），会跑一次 `rotate.sh discover`：按 `ST_POOL_SEEDS` 逐个低密度探测（间隔 `ST_DISCOVER_GAP` 默认 3 秒），可用 IP 落进 `/data/adb/ghsni/pool`，下次启动自动并进候选；种子不在云端网段里时先补一条 `/32` 再测、测完撤掉，保证测到的是「过代理」的结果而不是裸连（v1.5.6）；探测目标是真实文件 `ST_URL`、**只认 200**（根路径 301 不算可用）；坏名单只收「≤1.5 秒的干净秒断」，限速 / 超时只是这一轮不行，不会永久拉黑；跑完自己写 `/data/adb/ghsni/disc-at`，避免哨兵紧接着再跑一遍；
- 兜底连续 `ST_VIAFB_MAX` 轮（默认 3）都是 api 撑着 → 单独给 `raw` 重选钉定（`rotate.sh reprobe`），不让 api 的假象把死掉的 raw 盖住；
- 连续 `ST_FAILS` 次（默认 3）失败 → **先重拉一次代理**（`GHSNI_FAST=1 sh service.sh`），专治进程在、规则在、转发卡死；重拉后还失败才 `rotate.sh auto` 换节点，10 秒后复测；未到阈值才做 30/120 秒退避；
- 成功时顺带跑一次 `gh520.sh maybe`，判断加速表要不要刷新。

**校验 tick，自适应间隔（正常 `ST_PINCHECK_EVERY_OK` 默认 3600 秒即 1 小时，失败后收紧到 `ST_PINCHECK_EVERY` 默认 300 秒即 5 分钟；开机 45 秒先跑一次）**

- 先查 hosts：bind 还在不在、标记还在不在，不在就重写重挂。`rotate.sh verify` 用的是 `--resolve`、绕过了 hosts，所以这一步必须单独做；
- `rotate.sh verify light`：只做走代理的端到端判定（3 次 curl），不通就换。手动跑 `verify`（不带 `light`）仍是两层校验。**判死改为 3 次里过 2 次**：第一次就过只花 1 次请求，第一次不过才补测两次，两次都过也算活。单次 3 秒 RST 不再当成死节点。
- `gh520.sh check`：复检 hosts 里 `github.com` 的 IP 还活不活，不活就切候选并重写 hosts；
- 重写完顺手 `dyn_apply`，让动态 `/32` 规则跟着新的 hosts 增删（`GHACC=0` 时也会跑）；
- 顺带 `log_rotate`：日志超过 `LOG_MAX`（默认 200KB）就截到最近 400 行。

把 `ST_PINCHECK_EVERY_OK` 和 `ST_PINCHECK_EVERY` 都设 0 就退回旧行为（两项校验跟着探测走）。

单实例，pid 在 `/data/adb/ghsni/st.pid`，日志带 `[st]` 前缀。想快速验证就把 `ST_INTERVAL` 改 300。

## 分片切法轮换

**为什么加**：`-r 1+s:4` 切出来的段长、顺序、总长都是固定的。链路侧如果按「分片形态」做指纹，换 IP 一样被限，只有把形态本身换掉才有意义。所以这里准备多套参数轮着试。

**预设表**（`config.conf` 里的 `ST_DESYNC_LIST`，可增删）

| 名字 | 参数 | 说明 |
|---|---|---|
| `r4` | `-r 1+s:4` | 默认稳的那套 |
| `r2` | `-r 1+s:2` | 段更短 |
| `s1` | `-s 1+s` | 只按 SNI 拆 |
| `sf` | `-s 1+s -f 1+s -t 8` | 拆 + 乱序 |
| `rf` | `-r 1+s:4 -f 1+s -t 8` | 拆成记录再乱序 |
| `sfo` | `-s 1+s -f 1+s -t 8 -o 1+s` | 再加一层偏移 |

**子命令**

```sh
sh desync.sh show        # 看全部预设 + 当前是哪个
sh desync.sh tail        # 只输出当前切法的 ciadpi 参数（service.sh 就是用它拼 ARGS）
sh desync.sh set r2      # 手动切（不受限频）
sh desync.sh next        # 切到下一个可用的（跳过坏名单）
sh desync.sh auto 限速   # 自动选，带原因（哨兵调的就是这个，受限频）
sh desync.sh test        # 逐套起一次 ciadpi，报告哪套可用
```

**怎么保证切了不会把自己搞死**

切换前先用临时端口（`CIPORT+100`，即 1181）按新参数起一次 ciadpi，**起得来且撑过 2 秒**才算接受。不接受就把这个名字记进坏名单、保持原切法、返回码 2。所以「参数写错导致服务起不来」这件事在切换阶段就被挡住了，不会等到 `service.sh` 重拉才发现。

- 坏名单：`/data/adb/ghsni/desync` 里的 `bad <名字> <时间戳>`，TTL `ST_DESYNC_BAD_TTL`（默认 86400 秒 = 24 小时）
- 限频：两次自动切换至少隔 `ST_DESYNC_GAP`（默认 600 秒），6 小时内最多切 `ST_DESYNC_MAX`（默认 3 次）。手动 `set` / `next` 不受限频（自己负责）
- 重拉失败会回滚到原切法
- 状态文件：`cur`（当前）、`since`（上次切换）、`sw`（切换时间戳列表，用于限频）、`bad`（坏名单）

**谁去触发**：哨兵。出现「`000` + 2.5~7.4 秒」的限速态、连续 `ST_DESYNC_RST`（默认 2）次 → 换一套切法再测；`rotate.sh auto` 换过 IP 后复测仍不通 → 也换一套。

**实测**：本机 6 套参数 ciadpi 全部接受（`desync.sh test` → `可用 6 个，不可用 0 个`）。

**边界，别指望它**：如果链路是按 IP + 端口丢包（本机实测 `github.com` 四个 IP 全部 8 秒超时、ICMP 通但 443 不通），那分片、切法、MSS 都无效——这种情况下模块能做的只有「识别出来、别瞎换」，等封锁自己退。

## MSS clamp

`service.sh` 在 `iptables -t mangle` 里给云端网段加规则，把**外发 SYN** 的 MSS 改成 `ST_MSS_VAL`（默认 1024）：

```
iptables -t mangle -A OUTPUT -d <网段> -p tcp --dport 443 \
  -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1024
```

**别把值压到 256 以下**：真机 A/B 实测，MSS=60 时 `github.com:443` 洪水般 0/8 超时、抓包只见 SYN 重传无回包；去掉改写后 8/8 立即通。阈值扫描结果 —— `60/88/120/160/256` 全 0/4，`536/1024/1300/1460` 全 4/4，临界落在 256 与 536 之间。所以取 1024 留一倍余量：仍能把 ClientHello 切成两段，抗 DPI 效果不丢，又不会触发丢弃。

几个踩过的坑，写在代码里了：

- **必须带 `--tcp-flags SYN,RST SYN`**。不带的话内核直接报 `xt_TCPMSS: Only works on TCP SYN packets`，加一条都挂不上；
- **不能用 `-m tcpmss --mss` 匹配**：本机内核报 `revision 0 not supported`；
- 本机没有 nft，也没有 `iptables-nft`，所以只走 iptables 老接口。

开关与值：

- `ST_MSS=1` 打开（默认开），`0` 关掉并**撤掉全部规则**（清理逻辑在开关判断之外，改 0 再热加载就立刻归零）；
- `ST_MSS_VAL` 改值（默认 1024，别低于 536），生效后记在 `/data/adb/ghsni/mss-val`；
- `uninstall.sh` 卸载时按规则注释撤干净，`action.sh` 面板会显示「已挂 N 个网段，mss=X」。

**怎么确认真的生效**：`tcpdump -i any -n 'tcp[tcpflags] & tcp-syn != 0' -v` 抓外发 SYN，看 `options [mss 1024,...]`。本机实测 15 条规则全部挂上、抓包确认第一段 SYN 的 MSS 被改写。

## 实测可用范围

| 域名 | 状态 |
|---|---|
| github.com | ✅ 20.205.243.166 一类，200 / 0.9s |
| api.github.com | ✅ 200 / 0.3s |
| raw.githubusercontent.com | ✅ 200 / 0.9s，8 路并发全 200 |
| codeload.github.com | ✅ 301 |
| avatars.githubusercontent.com | ✅ 200 |
| github.githubassets.com | ✅ |
| gist.github.com | ❌ 按 SNI 单独拦截，页面打不开；内容走 `gist.githubusercontent.com` 或 `api.github.com/gists` |

吞吐参考（真机）：956KB 文件首次 409KB/s、第二次 115KB/s（连续拉会递减）；3 路并发 773 / 649 / 180KB/s，聚合约 1.6MB/s。小文件看着只有几 KB/s 是握手占比造成的假象。

### gist 网页打不开，用 `gist.sh` 代替

实测：7 个候选 IP、5 套分片策略全部 `000 rc=35`，出错时刻都在 0.12–0.17s（握手阶段被重置）；同 IP `20.6.7.17` 用 `SNI=github.com` 得 200、换成 `SNI=gist.github.com` 得 000——可判定按 SNI 值精确打击，分片对它无效。所以不假装能开它，给一条 API 路径：

```sh
sh gist.sh check                 # 三条通路当前状态
sh gist.sh get <id 或完整链接>    # 下载该 gist 全部文件到 /sdcard/Download/ghsni-gist/<id>/
sh gist.sh list <用户名>         # 列某人的公开 gist
sh gist.sh mine                  # 列自己的（需 GIST_TOKEN）
sh gist.sh create <文件> [描述]   # 新建 gist（需 GIST_TOKEN，默认公开）
```

`GIST_TOKEN` 写在 `config.conf`，只需要 gist 权限；也能临时 `GIST_TOKEN=xxx sh gist.sh mine`。只读的三条不需要 token。

## 安装

```sh
adb push github-sni-bypass-v1.5.1.zip /data/local/tmp/
adb shell su -c "magisk --install-module /data/local/tmp/github-sni-bypass-v1.5.1.zip"
# 或 Magisk App → 模块 → 从本地安装，选该 zip
```

安装后重启生效（模块在开机 `sys.boot_completed` 后启动）。

## 更新

**本模块不接 Magisk App 的在线检查更新**（`module.prop` 里没有 `updateJson`，所以模块页不会出现“更新”提示，也不会去拉任何远端 JSON）。要更新就自己到项目主页取：

```
https://github.com/dioedh/github-sni-bypass/releases
```

下载对应版本的 zip，在 Magisk App 里“从本地安装”覆盖即可，原有配置与状态文件（钉定、加速表、切法、MSS 值）都会保留。面板里 `sh action.sh update` 只会打印上面这个地址的入口。

## 配置

编辑 `/data/adb/modules/github-sni-bypass/config.conf`：

- `ARGS`：ciadpi 参数。v1.6.5 起它由两段拼成——`ARGS_BASE`（默认 `-E -i 127.0.0.1`，基础开关）+ `desync.sh tail`（当前切法那段，如 `-r 1+s:4`），所以要改切法请用 `desync.sh`，别直接写死 `ARGS`。
- `ST_DESYNC` / `ST_DESYNC_LIST` / `ST_DESYNC_GAP` / `ST_DESYNC_MAX` / `ST_DESYNC_RST` / `ST_DESYNC_BAD_TTL`：切法轮换开关（默认 1）、预设表、自动切换最短间隔（默认 600 秒）、6 小时上限（默认 3 次）、连续几次限速触发轮换（默认 2）、坏名单 TTL（默认 86400 秒）。
- `ST_MSS` / `ST_MSS_VAL`：MSS clamp 开关（默认 1）、改写成的值（默认 1024，别低于 536）。
- `ST_ARG_AUTO` / `ST_ARG_AUTO_SPEC` / `ST_ARG_AUTO_MODE` / `ST_ARG_AUTO_T` / `ST_ARG_AUTO_CACHE`：握手参数自适应（v1.5.10）。打开后 `service.sh` 会给 `ARGS` 追加 ciadpi 自带的 `-A t,r,s,n -L 2 -T 5 -u 3600`：检测到 torst / redirect / ssl_err 时就地换 desync 参数（`-s` / `-f` / `-o` 轮着试），试出来的参数按 IP 缓存 1 小时。默认打开；自动试参会多发几个探测请求，不确定时改 `0`。
- 网段：不再内置，由 `api.github.com/meta` 自动更新（`ST_META_AGE` 默认 6 小时，`ST_META_SEG_KEYS` 决定取哪几段）。拿不到时只按钉定 IP 逐条 `/32` 覆盖，模块仍可用，只是覆盖窄。
- `PIN_LIST`：初始钉定表。首次启动生成 `/data/adb/ghsni/pins` 后以状态文件为准；改了想生效先删状态文件。
- `HOSTS_PIN`：1 = 接管 hosts；0 = 不写 hosts，只靠分片。
- `GHACC` / `GHACC_URLS` / `GHACC_URL` / `GHACC_MAX_AGE` / `GHACC_GH_FALLBACK`：加速表开关、数据源候选池（空格分隔，按序回落）、单源兼容项、刷新间隔（默认 7200 秒）、`github.com` 兜底候选。`GHACC=0` 关掉加速表，不影响 `PIN_LIST`。
- `DYN_RULES` / `DYN_MAX` / `DYN_SUFFIX`：动态 `/32` 规则开关（默认 1）、条数上限（默认 24）、只对这些域名后缀生效（默认 `github githubusercontent githubassets ghcr.io`）。关掉就只保留 15 条静态网段。
- `ST_INTERVAL` / `ST_FAILS` / `ST_URL` / `ST_URL2`：探测间隔、失败阈值、探测目标、兜底目标。
- `ST_MIN_KBPS` / `ST_PINCHECK` / `ST_PINCHECK_EVERY_OK` / `ST_PINCHECK_EVERY` / `VERIFY_CACHE_TTL`：速率下限（0 = 关闭）、钉定自检开关、正常时的校验间隔（默认 3600 秒）、失败后的校验间隔（默认 300 秒，两项都设 0 = 跟着探测走）、verify 结论复用时长（默认 600 秒，只对手动连续调用有意义）。
- `ST_REVIVE_COOLDOWN`：进程/规则巡检发现缺失后，两次重拉之间的最短间隔（默认 120 秒，0 = 不冷却）。
- `ST_FASTLY_IPS`：只允许钉到 `raw` 域的 IP（默认 `151.101.16.133`）。这批 IP 不参与三域分散，避免 `raw` 通了就把 `avatars` / `objects` 也算通。v1.5.6 起 `151.101.*` 整段默认按 Fastly 处理（候选池里发现的 `151.101.48` / `151.101.112` 同样只钉 `raw`），这个名单只用来补充「不在该段、但同样只适合 raw」的 IP。
- `ST_FASTLY_RAWCANDS` / `ST_FASTLY_TRY_MAX` / `ST_FASTLY_CONFIRM_GAP`：raw 专用 Fastly 后备（v1.5.11）。`185.199.108~111.133` 是唯一四个可用地址（实测换尾数一律秒断），四个同时进限速就无从切换；这里默认列 12 个 `151.101.*.133`（2026-11-29 实测全部返真实文件 200），只在 185.199 全灭且非限速态时才启用，一次最多试 `ST_FASTLY_TRY_MAX` 个（默认 4），命中只改 `raw` 一条，`avatars` / `objects` 保持原钉不动。v1.6.7 起命中前要二次确认（隔 `ST_FASTLY_CONFIRM_GAP` 默认 4 秒再取一次真实文件，两次都 200 才钉）。
- `ST_DISCOVER` / `ST_DISCOVER_AGE`：候选池动态发现开关（默认 1）、最短发现间隔（默认 21600 秒 = 6 小时）。
- `ST_POOL_SEEDS` / `ST_POOL_MAX` / `ST_DISCOVER_GAP`：发现用的种子 IP（每个只打一次真实文件端到端、只认 200）、池里最多保留几个发现来的候选（默认 3）、种子之间的间隔秒数（默认 3，调小会更容易触发限速）。探测目标复用 `ST_URL`。
- `ST_VIAFB_MAX`：兜底连续多少轮就单独给 `raw` 重选钉定，默认 3，设 0 关闭。
- `ST_STALL_MAX` / `ST_IP_ROTATE_AFTER`（v1.6.7）：前者是「全部 000 且耗时 2.5~7.4s」连续多少轮才不再当限速忍（默认 2）；后者是连续换切法仍不通多少次就判 IP 死、单独 reprobe raw（默认 2）。坏 IP 和链路限速单轮长得一模一样，只能靠轮次区分。
- `LOG_MAX`：日志上限，默认 204800 字节。超了截到最近 400 行。

改完重启模块或重启手机。

## 操作

```sh
# 状态（对应 Magisk App 里模块的“操作”按钮）
adb shell su -c "sh /data/adb/modules/github-sni-bypass/action.sh"

# 音量键快捷：音量+ 打开 https://github.com/dioedh?tab=repositories、音量- 只打印链接（受 ST_KEYS 开关控制；终端里等按键不限时，非交互环境如 adb / su -c 直接跳过并返回 3，不会卡住）
adb shell su -c "sh /data/adb/modules/github-sni-bypass/action.sh keys"

# 分片切法：看全部 / 切下一个 / 指定一套 / 逐套体检
adb shell su -c "sh /data/adb/modules/github-sni-bypass/desync.sh show"
adb shell su -c "sh /data/adb/modules/github-sni-bypass/desync.sh next"
adb shell su -c "sh /data/adb/modules/github-sni-bypass/desync.sh set r2"
adb shell su -c "sh /data/adb/modules/github-sni-bypass/desync.sh test"

# 节点被封时自动挑一个能用的并重写钉定
adb shell su -c "sh /data/adb/modules/github-sni-bypass/rotate.sh auto"
adb shell su -c "sh /data/adb/modules/github-sni-bypass/rotate.sh test"
adb shell su -c "sh /data/adb/modules/github-sni-bypass/rotate.sh verify"
adb shell su -c "sh /data/adb/modules/github-sni-bypass/rotate.sh set raw.githubusercontent.com 185.199.109.133"

# 加速表：立即拉 / 看内容 / 只校验 github.com
adb shell su -c "sh /data/adb/modules/github-sni-bypass/gh520.sh sync"
adb shell su -c "sh /data/adb/modules/github-sni-bypass/gh520.sh show"
adb shell su -c "sh /data/adb/modules/github-sni-bypass/gh520.sh check"

# 模块目录被手动删除后的兑底清理
adb push clean.sh /data/local/tmp/ && adb shell su -c "sh /data/local/tmp/clean.sh"
```

## 排查

- 日志：`/data/adb/ghsni/log`
- 代理在不在：`pidof ciadpi`
- 哨兵在不在：`cat /data/adb/ghsni/st.pid`，再 `kill -0 <pid>`
- 规则在不在：`iptables -t nat -S OUTPUT | grep 443`（15 条静态，可能再加几条动态 `/32`；`/data/adb/ghsni/dyn` 就是动态那批）
- hosts 生效没：`mount | grep /system/etc/hosts`；`ls -lZ /system/etc/hosts` 标签必须是 `system_file`；`cat /system/etc/hosts` 看条目
- 解析到哪：`adb shell ping -c 1 raw.githubusercontent.com`（第一行括号里就是 IP）
- 测内容必须以非 root 身份（root 会绕过重定向）：
  `adb shell su 2000 -c "curl -s -o /dev/null -w '%{http_code}\n' https://api.github.com/"`

## 注意

- **装了 AdGuardHome 模块的，这两项千万别开**：①DNS 设置里的 **IPv6 解析**（本模组的 hosts 只有 IPv4 条目，一开 v6 解析，请求就从 IPv6 路径出去，既不走云端网段也没被钉定，GitHub 直接不通）；②拦截模式的 **强力模式**。两个一开都会造成 GitHub 打不开，不是本模组能修的。
- **别连续快速刷同一个 GitHub 链接几十次**，会触发链路层临时封锁，几分钟自愈。
- GitHub 的前端 IP（20.205.243.166 / 57.155.223.240）会轮流被临时封锁，哨兵会自动换，也可手动 `rotate.sh auto`。
- 模块只接管 TCP 443，QUIC（UDP 443）已被系统 REJECT，无需处理；ssh（22）/ git 协议（9418）不覆盖。
- `gist.github.com` 是按 SNI 单独拦截的，分片无效，页面打不开属正常。
- 换了网络（Wi-Fi 与移动数据互切）后建议跑一次 `rotate.sh test`，钉定的 185.199.x 在不同链路上表现不同。
- 候选地址 `185.199.109 / 110 / 111 / 108` 四个（按本机实测的稳定性排序），外加 `151.101.16.133`（Fastly 段）作为第五候选兜底，只在前面四个都不健康时才会轮到。**Fastly 段只钉 `raw`**：实测它对 `avatars` 一轮 200 一轮 000、`objects` 404/000，所以不参与三域分散，`avatars` / `objects` 只用 `185.199` 段。`185.199.112.133` 实测一触即断，已去掉。
- 改完 `config.conf`（含哨兵参数）需重启模块或重启手机才生效。
- **别用 `rm -rf /data/adb/modules/github-sni-bypass` 卸载**：那样 `uninstall.sh` 不执行，进程和 iptables 规则会留下。真发生了就跑 `clean.sh`，再重启。
- **别手动改 `/system/etc/hosts`**：它是 bind mount，文件级覆盖，重启后被重写。要加条目写进 `/data/adb/ghsni/hosts-base`，或把 `HOSTS_PIN` 设 0。
- 切法轮换和 MSS clamp 都只改「本机发出去的流量形态」。如果链路侧是按 IP + 端口丢包（实测 `github.com` 四 IP 全 8 秒超时、ICMP 通 443 不通），这两项都救不了，只能等封锁自己退。
- 探测用的是 `su 2000 -c`，这是 Magisk 的语法；KernelSU / APatch 下大概率失效。
- 没有 IPv6 处理，也没法排除单个应用（全局生效）。

## 测试（热加载）

改完脚本不用重启手机，PC 侧一条命令跑完整套：

```
& "C:\Users\83845\ghsni-hotload\hotload.ps1"
```

无参时按顺序做：选源（源码优先，没有再退到目录里最新的 zip）→ 推 16 个文件到 `/data/local/tmp/modsrc` → 停哨兵、按需停代理、`cmp` 只替换变化的文件 → 跑 `service.sh` → 体检 → 网络 sweep。中途失败会自动回滚到 `/data/adb/ghsni/backup-*` 并把代理恢复起来。

常用参数：

- `-Src <目录>`：指定源目录
- `-Zip <zip>`：直接测某个包
- `-Rollback`：回滚到上一次热加载前的状态
- `-NoCheck` / `-NoSweep`：跳过体检 / 跳过网络 sweep

网络类请求必须用 `uid 2000` 执行——root 命中 `uid 0 RETURN` 例外，会绕过代理，测出来的是直连。所以 sweep 的调用形式是 `su 2000 -c "sh /data/local/tmp/sweep.sh"`；写成 `su 2000 sh 脚本` 会卡在 su 的 socket 上不动，别用。

sweep 是低频版：每个域 2 次、组间停 5 秒、遇到约 3 秒的 RST 就跳过该域剩下的请求。这条链路对请求密度敏感，短时间连打十几次会把 `185.199.109~111` 打进限速态（表现是整段约 3 秒后断开，冷却 3~5 分钟才恢复），所以连打不能当稳定性测试用。

判读方式：`SUB ok=2/2` 正常；`code=000 t≈3.06s` 是限速态，不等于节点坏；汇总里的 `限速态标记=1` 说明本轮出现过限速，重测前先等几分钟。

另有独立的检测套件，跑在电脑上（PowerShell），不进模块包、热加载也不会执行它：

- `check.ps1`：总入口，按 S→R→C→U→L→W 顺序执行并汇总。`-Fast` 只跑静态段，`-SkipLive` / `-SkipWeb` 跳过真机段，`-Keep` 保留设备上的临时目录。
- `[S]` 静态与配置一致性：包清单与 `module.prop` / `update.json` 对齐、版本三段式、`config.conf` 自洽、无 BOM / CRLF、页面 DOM id 双向一致；含死代码扫描（函数定义 vs 调用点、同文件重名、跨文件重名）。
- `[R]` 历史已现问题回归：`/data/resource-cache` 不被清理脚本触碰、sed 不使用 mksh 不支持的 `\?`、加速表落表时 `api.github.com` 保留自己的钉定、`REL_URL` 404 只提示不换钉定、卸载还原 hosts、切法切换前先起临时实例校验、源码不含 token。
- `[C]` 模块间冲突（只读）：443 重定向规则的归属、1081 端口占用、其它模块是否自建 443 REDIRECT 或 bind 覆盖 `/system/etc/hosts`。
- `[U]` 逻辑单元：从生产脚本里原样抽函数，断言 `pb_code_ok` / `pb_alive` / `pb_throttle_like` / `pb_classify` / `pb_is_fastly` / `pb_url` / `gh_main_ip` / 加速表解析与拉取阈值 / 数据源标签 / 版本规则。
- `[L]` 真机连通与延迟：进程与规则、hosts、四域连通、加速表三源可达、临时文件残留与日志。
- `[W]` KSU WebUI：把页面里 `CMD_STATE` / `CMD_PROBE` 的命令原样在机上执行，逐字段校验。

跑法：`pwsh -NoProfile -File check.ps1`（电脑本地执行，临时脚本推上去跑完即删）。

## 版本

当前版本 **v3.7.0**（versionCode 140）。历史版本说明见 [Releases](https://github.com/dioedh/github-sni-bypass/releases)。

- v3.7.0：**运行期状态收进一个目录**。以前 53 个状态文件散在 `/data/adb` 根（`ghsni-pins` / `ghsni-hosts` / `ghsni-meta.*` / `ghsni-pw.<pid>` / `ghsni-dretest-<ip>` …），另有 5 个散在 `/data/local/tmp`；用户侧看着像「模块把垃圾释放得到处都是」，清理也只能靠一长串 `rm` 列表（v3.6.8 新增 linedead / lfail.* 时就差点漏写）。现在统一收进 `/data/adb/ghsni/`，文件名去掉冗余前缀（`pins` / `hosts` / `dyn` / `log` / `lfail.<域>` …），`/data/adb` 下只有模块目录与这一个状态目录，卸载与 `clean.sh` 只删这一个目录，不再有需要同步维护的列表。老设备首次启动由 `lib/state.sh` 的 `state_migrate` 一次性搬入，钉定、加速表、线路台账全部保留，不重新探测。同时补上两处历史垃圾源：`pinwatch` 的 `pw.<pid>` 工作目录在进程被 `SIGKILL` 强杀后无人回收（trap 挂不到 SIGKILL，单日实测留下 33 个），`direct_recheck` 的 `dretest-<ip>` 按 IP 无上限累积（实测 15 个）；现在由 `state_gc` 回收——进程不在即删、打点超 24 小时或该 IP 已不在直连放行名单即删，`service.sh` 启动与看门狗每 20 分钟各跑一次。

- v3.6.8：**修「死 IP 之间空转」**。raw 的 CDN 段（185.199.108~111 / 151.101.x）在这条线路上是 IP 层黑洞：root 直连 `Connection timed out`、PC 侧无模块同样不通，任何候选都打不通，而看门狗仍按「连续不通 → 重选」的规则每 20 分钟切一次（实测 6 次），每次都要打一轮候选，收益为零还有撞限速的风险。现在新增 `lib/line.sh` 线路级台账：同一域连续 3 轮重选都挑不出可用候选，就判线路级封锁，撤掉该域钉定交回 DNS，并在 `LINE_TTL`（默认 3600 秒）内不再触发重选；看门狗 `repin` 与 `doreprobe` 都在入口查台账，选到可用候选则自动清零。判封锁后仍不通，是线路本身到不了对端，模块只做分片不做隧道，这一点不再尝试绕过。
- v3.6.7：**修「网段更新后规则不跟随」**。三族规则（nat 443 / QUIC / MSS）原先只在 service.sh 启动时按当时的 GH_COVER 建一次，而 GH_COVER 是自更新的：任何短命令脚本启动时发现缓存过期都会 meta_refresh 把新网段写进缓存。实测缓存涨到 43 段，nat 仍 37 段、MSS 38 条，新段既不接管 443 也不做 MSS（等于裸连），C01/C07 因此失败。现在把三族规则收进 `lib/cover.sh` 唯一实现 `cover_rules_sync`，语义由「清空重建」改成「对账」：只补缺、只删失效，对账期间不会出现 443 全裸窗口；service.sh 启动调一次（动态 /32 并入后再 force 一次），`meta_load` 每次算出覆盖后也调一次，所以网段刷新当场生效。代理处于 direct 兜底态时自动跳过，避免把 443 指回死端口。另给启动预热加持久戳 `ghsni-warm.stamp`：日志按大小轮转会切走「预热已跑」的唯一证据，检测侧会误判成没预热。
- v3.6.6：**修「错钉 IP」两个根因**。① 看门狗重选 `reprobe api.github.com` 落到了通用 `doreprobe`，用图片段候选（185.199/151.101）给 api 选 IP；② `dyn_direct_ok` 直接探测 `https://域名/` 并把任何 2xx/3xx/4xx 都算「直连可用」。两者叠加：185.199.111.133 是 GitHub Pages，`*.github.com` 通配证书能过握手、Pages 又返回 404 的 HTML，于是被判「直连可用 0.47s」钉进 hosts，用户侧 api 全 404 而看门狗一直报正常。现在 reprobe 对 api 分流到 `api_repin`（独立候选表、只认 200），`dyn_direct_ok` 改用 `pb_url` 的真实判定 URL 并套 `pb_code_ok` 的域名语义闸，缓存命中同样复核，旧版缓存的坏结论自动失效。
- v3.6.5：**页面 CGI 改名 run.cgi + 强制补回 shebang**。MMT Extended 的 `common/functions.sh:263-265` 在装机时对 `*.sh`/`*.prop`/`*.rule` 一律执行 `sed -i "/^#/d"`，把 `page/cgi-bin/run.sh` 的 `#!/system/bin/sh` 也删了；busybox httpd 执行 CGI 靠内核 shebang，缺了就直接 404（实测带 shebang 200 / 不带 404）。现改名为 `run.cgi`（不在被处理名单里），shebang 完整保留，页面通道恢复。
- v3.6.4：**本地派生不再放大共享 CDN 段**。v3.6.3 的派生把「在用 IP 折算 /24」一刀切，实测把 `151.101.96.0/24`、`13.107.42.0/24` 也并进了覆盖——这两段是 Fastly 与 Microsoft 的共享边缘，同一个 /24 里还有大量非 GitHub 站点，放大等于把别人的 443 也劫进代理。现在对 151.101 / 199.232 / 13.107 / 4.237 / 23.215 / 152.199 六个共享段只保留逐 IP `/32`，不折算 /24。GitHub 自有段（20.x / 140.82 / 143.55 / 192.30 / 185.199）照常放大。
- v3.6.3：**补 ASN 前缀的覆盖缺口**。RIPE 的 AS36459 只广播 140.82 / 143.55 / 192.30 三段，实测缺 20.x 与 185.199.x（这两块由 Microsoft 与 Fastly 承载，不在 GitHub 自有 ASN 里），所以只靠 RIPE 会漏掉 github.com 主锚点与 githubassets 段。现在无论远端哪一级成功，都把「本地派生」的 /24 并进去：这些 /24 由正在使用的钉定 IP、hosts、动态表折算而来，纯本地、零联网，正好填在 ASN 覆盖不到的缺口上。同时把 `/meta` 超时从 10 秒放到 20 秒——200KB 响应经 ciadpi 下载 10 秒偏紧。
- v3.6.2：**修 `/meta` 解析把设备打满 CPU**。v3.6.1 装机后 `meta_status` 卡死不返回，实测是 `sed -n 's/.*"web":\[\([^]]*\)\].*/\1/p'` 在 200KB 单行 JSON 上回溯爆炸：三个 sed 进程各占 100% CPU、十几分钟不退出，设备平均负载被推到 7.0。现在改成先把 `]` 切成换行（每行只含一个数组）再取段，同一份 200KB 响应解析耗时 0 秒、得到 89 个 IPv4 段。顺带确认 `/meta` 本身是 200（不是限流），此前判断的 403 只是偶发。
- v3.6.1：**网段自更新改为多源 + 本地兜底**。实机装机首次暴露：`api.github.com/meta` 在本机出口稳定返回 `403 rate limit exceeded`——未认证配额是 60 次/小时/**出口 IP**，而运营商把整片用户放在同一个 CGNAT 出口上，配额长期被共享耗尽，所以「只认 /meta」等于永远拿不到网段（GH_COVER 恒空，网段 QUIC 与 MSS 全为 0 条）。现在按三级取：① `/meta`（最准，失败后冷却 `ST_META_COOL`=1800 秒，不再每轮白等 10 秒超时）；② RIPE Stat 的 `AS36459` 广播前缀（免认证、不受 GitHub 限流，缺点是只覆盖 140.82 / 143.55 / 192.30，缺 20.x 与 185.199.x）；③ 本地派生，把在用的钉定 IP / hosts / 动态表 IP 折算成 `/24`，完全离线。落盘改为**并集**（旧覆盖不缩水，避免某次拿到不完整列表就把覆盖砍掉）。页面「网段来源」新增 `ASN 前缀` 与 `本地派生` 两态。同时修 MSS：clamp 的目标从「网段」改为「实际被重定向的地址」，网段为空时也能压 MSS，不至于让 ClientHello 不拆段。
- v3.6.0（底层重构）：网段不再内置。GH_COVER 改由 `api.github.com/meta` 每 6 小时自动更新（新增 lib/meta.sh，三级降级：远端缓存 → 上次成功缓存 → 无网段仅按钉定 IP 逐条覆盖），配置里的 GH_CIDRS 已彻底删除；release-assets 的探测目标从「某个版本的附件 URL」改为服务根路径（404 计为活），REL_URL 及其 404 特判逻辑一并删除；所有入口脚本的路径/配置/自更新引导收敛到 lib/env.sh 单点；页面新增「网段来源」，直接显示云端条数与新鲜度，自更新失败不再静默。
- v3.5.10：修「资源域死 IP 永远不换」——gh_cross_ok 的对照域会回退到正在判定的那个域本身，取的是同一个死 IP，必然也不通，于是恒判「整链限速·本轮不换」（实测 raw 钉 185.199.110.154 / 151.101.16.133 模块侧 000 十秒超时，而模块自己从不重选）。现在对照跳过待判域，并补 github.com 作末位对照。
- v3.5.9：修「外部整批清空后动态 QUIC 空窗约 60 秒」——实测 filter 与 nat 会被外部同一时刻清掉，nat 的 443 尚未重建时 pb_quic_reconcile 从 nat 取不到任何 /32，动态那批 QUIC 只能等下一轮。现在动态 QUIC 以 `/data/adb/ghsni/dyn` 为权威来源对账（新增 pb_quic_dyn_ensure），并在 nat 无 443 时跳过孤儿清理，避免误删刚补回的规则。
- v3.5.8：修「静态 QUIC 拦截丢失后无人补」——实测 filter 表被外部周期性清空时，带 -dyn 的动态规则 30 秒内自愈，而 GH_CIDRS 的 15 条静态 QUIC 只在开机建一次，丢了就永久丢（C05/C06/E03 三项同时失败，浏览器对 GitHub 打 QUIC 一路裸奔）。现在把静态补齐并入 pb_quic_reconcile（新增 pb_quic_static_ensure，以 GH_CIDRS 为唯一来源、-C 判重），由 pinwatch 每轮对账调用，补了才记日志。
- v3.5.7：修 C08「443 规则短命重复」——pb_ensure_route 里 `-C` 判定与 `-I` 插入之间有窗口，pinwatch 与 probe 并发补同一 IP 时各插一条，规则瞬时重复（实测 60s 采样已归零，属竞态而非稳态）。改为 mkdir 互斥锁把判定+插入做成一步，插完按全规格去重兜底；锁与 ipt_uid0_sync 共用同一目录，2 秒拿不到即放行不阻塞。
- v3.5.6：修「点操作后页面打不开」——httpd 与 TTL 监视器原来用裸 `&` 挂起，KSU 点完「操作」/adb 那条 shell 一退出，子进程随进程组被回收，浏览器打开只剩“无法连接 127.0.0.1:8765”。改为 `nohup + setsid` 完全脱离（实测 PPID=1 存活、首页 200、CGI 正常）；另加 `GHSNI_NO_BROWSER=1` 只起服务不开浏览器，供自检用。
- v3.5.5：修 C14「直连放行越位」——direct_pos() 把 `iptables -S` 的行号（首行是 -P，比链内序号大 1）直接当插入位置，新插的 ghsni-direct RETURN 落在首条 443 之后，首条命中原则下永远不生效，raw 这类只能走直连的域随即 000。改为按链内序号（443 的序号 = 行号 - 1）插入，恒在 uid0 与 443 之间。
- v3.5.4：修 C05「QUIC 覆盖不全」——钉定在 GH_CIDRS 网段外的 /32（Fastly 151.101.x 这类）由 pb_ensure_route 插 443 重定向时只建了 TCP 一侧，UDP/443 没拒，浏览器照样先打 QUIC 空等再回落。现在 pb_ensure_route / pb_drop_route 把 443 与 QUIC 拦截成对增删，开机再由 pb_quic_reconcile 以 nat 实际目标为唯一来源对账一次（补缺 + 清孤儿）。
- v3.5.3：**入口整体搬到「操作」按钮，点开直接进浏览器页面**。原 KSU WebUI 整套挪进 `page/`，由 action.sh 起一个只监听 127.0.0.1:8765 的 busybox httpd 托管；页面不再依赖 ksu.exec 桥，改走 /cgi-bin/run.cgi 白名单通道，只认 state / probe / tables / fb(on|off|purge|status) 四类，其它一律拒绝，不给本机任意应用留 root 执行面。页面每 30 秒打心跳，关掉浏览器后 10 分钟内服务自毁并清 pid，不留常驻；`sh action.sh status` 仍输出原纯文本状态。webroot 已从包内删除，KSU 不再显示 WebUI 入口。
- v3.5.2：**动态 /32 的插入位置从「相对最后一条 443」改回绝对锚点**。v3.4.6 把动态 `/32` 改成插在「最后一条 443 + 1」，那是相对位置：`dyn_direct_sync` 每次先把直连条全删再重建，只要这条插入落在「直连条已删、未补回」的窗口里，它就会占到直连条将来的位置上方；直连条补回来就排在 REDIRECT 之后，C14 实测越位=1（v3.5.1 装机后第 4 轮复现，`-S` 即时快照里直连条仍在第 4 条、首条 443 在第 5 条，正好卡在窗口上）。现在动态 `/32` 也统一用 `dyn_ret_pos()`（= `max(uid0 RETURN, 最后一条 ghsni-direct) + 1`），443 规则永远落在所有直连条下方，C14 由构造保证，不再依赖调用顺序。同时修检测侧 `G07` 的误报：它把源码注释里那句 `awk -v list="$GH_CIDRS"` 当成真代码，改成跳过 `#` 开头的行。
- v3.5.1：**修 `GH_CIDRS` 多行串直传 awk 导致 CIDR 归属判定全废**。日志里 378 条 `awk: newline in string 140.82.112.0/20`——`config.conf` 的 `GH_CIDRS` 是跨行字符串，`awk -v list="$GH_CIDRS"` 把裸换行塞进 `-v` 赋值，one-true-awk 直接拒绝执行，`_cont`/`_qc` 恒为空，两个后果都实测到了：① `service.sh` 清孤儿时「落在静态网段内就保留」这一步永远不成立，`185.199.x.215` 这类落在 `/22` 里的钉定 /32 被当孤儿删掉（静态条数掉到 14，C01 因此报缺 1 条）；② `quic_pin_ips` 把每个 /32 都判成「网段外」，对已经在静态网段里的 IP 重复补 UDP/443 REJECT（443 规则 34 条、QUIC 拦截跟着虚高）。根治：新增 `cidr_flat()`（换行 → 空格、压缩重复空白），两处 awk 统一 `-v list="$(cidr_flat)"`；新增静态断言 `G07`，源码里再出现 `-v list="$GH_CIDRS"` 直接判失败。
- v3.5.0：**修兜底锚点漏判 `RETURN` 导致直连条被插到链尾**。v3.4.9 的兜底 `awk` 只按 `owner UID match 0` 取最大行号，可 443 的 REDIRECT 规则在 `-L` 列表里显示的是 `! owner UID match 0`（取反形式），于是「最后一条 443」被当成了锚点，三条直连放行条被插到第 39/40/41 条（链尾），C14 越位=3、直连兜底仍然失效。根治：兜底分支补上 `/RETURN/` 约束并改成与 `redir_anchor()` 逐字同语义的 `max(uid0 RETURN 行, 最后一条 ghsni-direct 行) + 1`，无锚点时返回 0 让调用方跳过。G06 断言同步升级为「兜底分支必须同时含 `owner UID match 0/ && /RETURN/` 与 `/ghsni-direct/`」，只按 owner 匹配会被直接判失败。② `C01` 判据从「静态恒等于 15 条」改成「配置里 15 个 443 目标逐个必须有规则」（`NETMISS`）：原恒等式在 rotate/pinwatch 撤旧补新的瞬间会少一条，且钉定 IP 被 `dyn_apply` 接管后静态/动态会互相转移，恒等式本身不成立。
- v3.4.9：**修动态 /32 插到直连放行条上面**。v3.4.8 装机后复测 C14 又报「直连放行排在 443 之后」，抓到罪魁是一条动态 `/32` REDIRECT（`20.233.83.145`）被插到了第 4 条、把 `ghsni-direct` 的 RETURN 压到第 5 条。根因是 `hosts-conf.sh` 的 `dyn_ret_pos()` 在「本文件被单独 source、`redir_anchor()` 不存在」的兜底分支里仍取「uid0 行 + 1」：`gh520.sh` / `rotate.sh` / `sentinel.sh` / `dns-sync.sh` 都只 source 本文件，所以这条兜底才是**常走的主路**，v3.4.8 只改了委托分支等于没修到。现在兜底改成与 `redir_anchor()` 同语义的 `max(uid0 行, 最后一条 ghsni-direct 行) + 1`（单次 `-L --line-numbers` 快照内取 max），G06 断言同步升级为「委托分支 + 兜底分支都必须避让直连条」。② 检测口径两处：`C14` 的行号改成同一次 `iptables -S` 快照内取（原来分子分母两次独立采样，规则重建瞬间会假报越位）；`B07` 实例计数只认 argv 恰好是 `sh <脚本>` 且 cwd 属于模块的进程（原来 `ps|grep -F` 会把执行采集脚本的 `sh -c "…"` 自己数进去，稳态单实例被报成 2）。③ 装机一致性口径：`A06/A07` 不再比对 `README.md`——Magisk 装机过程会把它剥掉（包内 9046 B 在、`modules_update` 里没有，两次复现），运行期只需要 `README.txt`，包内全量仍由 `G04` 按 21 条校验。
- v3.4.8：**修直连放行被规则重建顶成死规则**。C14 实测抓到「直连放行条排在 443 之后」：`prio_guard` 整批删掉 443 再重建时，插入锚点取「最后一条 443 + 1」，443 全没了就退回 uid0+1，正好落在直连条之前，把 `ghsni-direct` 的 RETURN 顶到 REDIRECT 下面——iptables 首条命中，这条 RETURN 就永远命中不到，直连兜底静默失效（窗口最长 30 秒，等到下一轮 `direct_align` 才自愈）。根治：新增 `redir_anchor()` 作为 443 的唯一插入锚点，取 `max(uid0 行, 最后一条 ghsni-direct 行) + 1`，`pb_ensure_route` / `service.sh` 静态重建 / `sentinel.sh prio_guard` / `dyn_ret_pos` 四处全部改成调它，并加静态断言 G06 防再自算行号。② 看门狗重复拉起：旧实例识别只匹配绝对路径，而历史实例 argv 是 `sh ./pinwatch.sh`，识别不到就每次启动多拉一份；改为按「同名脚本 + 工作目录在本模块」识别，并用绝对路径 `exec` 拉起。

- v3.4.7：**彻底移除 IPv6 通道，全模块只走 IPv4**。起因：本机没有全局 IPv6（只有 `fe80::`），`objects.githubusercontent.com` 等域被钉到 `2606:50c0:8000::154` 后，应用先走 AAAA、等 Happy Eyeballs 超时才回落，表现为「GitHub 打不开/转圈」。做法是删干净而不是加开关：`config.conf` 删掉 `ST_V6` / `PIN_LIST6` / `ST_V6_EVERY` 整段；`sentinel.sh` 删掉 `v6_guard` / `v6_try_pool` / `v6_selfheal` 与巡检调用；`rotate.sh` 删掉 `v6_failover` 与两处调用；`probe.sh` 删掉 `pb_one` / `pb_head` / `pb_judge` 里的方括号 `-6` 分支与「v6 以直连为准」分流；`hosts-conf.sh` 删掉 `PIN_LIST6` 白名单合并、avatars 走 v6 时暂停对齐、raw/分散保留 v6 钉定三段，并在写 hosts 前无条件剔除状态表里所有含 `:` 的钉定（含历史遗留）。效果：任何域都只会拿到 IPv4，不再有死 v6 路径可用。

- v3.4.6：**修直连放行的两条真缺陷**。① 规则重建会把 `ghsni-direct` 放行条挤到 443 重定向之后——iptables 是首条命中生效，挤到后面就是死规则，直连兜底等于没生效。现在 `direct_apply` 每次校验位置，掉到 443 之后就地删掉重插回最前。② 撤放行时若被规则重建打断，会留下「名单已空、规则还在」的孤儿条，长期挂在链上。新增 `direct_prune`，看门狗启动时把所有不在名单里的 `ghsni-direct` 规则回收。

- v3.4.5：**补上更新提示的最后一环，并给看门狗加直连兜底**。① `module.prop` 里从来没有 `updateJson` 字段——仓库里的 `update.json` 一直在维护，但没有任何地方读它，装机的 Magisk / KSU 永远不会提示新版本。现在加上 `updateJson=https://cdn.jsdelivr.net/gh/dioedh/github-sni-bypass@main/update.json`，直接用 jsDelivr 拉取：实测同一时刻 `raw.githubusercontent.com` 连续 5 次 10 秒超时全 000，jsDelivr 两次都 200（0.5–1.0 秒），不走 raw 这条抖动的链路。② 看门狗原来只有「换 IP」一条路，实测 `release-assets` 钉在 `185.199.110.154` 时走模块 000/15 秒、同 IP 直连 404/0.6 秒、真实包直连 206/18.6 秒能下完，而看门狗把 185.199.108~111 四个 IP 轮换一遍仍全 000——卡在这个域的分片握手，不在 IP，换 IP 只是换个坑还会把好 IP 记进坏名单。现在换 IP 之前先判「分片不通、直连可用」，成立就把该 IP 加进直连放行名单（`ghsni-directset`，规则注释 `ghsni-direct`），保持钉定不变；每 `ST_DIRECT_RECHECK`（默认 1800 秒）复查一次，分片恢复就自动撤掉放行，避免长期降速。开关 `ST_DIRECT_RESCUE=1`。

- v3.4.4：**动态 IP 的 QUIC 不再漏、死 IP 全域共享**。全量检测抓到两处：① 443 规则 30 条，`ghsni-quic` 只有 23 条——开机时补过 UDP/443 拦截，但运行期 `dyn_apply` 新冒出来的动态 IP（Fastly 185.199/151.101、S3 52.217/16.15、13.107 等）从没补过，浏览器对这些域直接打 QUIC 就绕开了模块，表现为「资源/发布页偶发打不开」。现在 `dyn_quic_sync` 跟着 443 规则成对增删，关开关与卸载时一起清。② 实测 5 个资源域同时钉在 `185.199.111.154`，该 IP 网络侧整段失效（root 直连也 000），每个域各等 2 轮才换、还可能被选回同一个 IP。看门狗确认失败后把该 IP 记入全局坏名单 `ghsni-pool-bad`（`rotate.sh` 干净候选全不通时才重测），一次失败全域名受益；名单 200 行上限轮转。
- v3.4.3：**看门狗可被正常停止**。`trap` 原本只挂 `cleanup`（EXIT/INT/TERM 同一处理），收到 TERM 清完临时目录又回到主循环，`kill` 不掉、只能 `-9`；现在 TERM/INT 明确 `exit 0`，卸载与重启不再留孤儿进程。- v3.4.2：**看门狗真正跑起来**。① 网络判断改为 `ip route get 1.1.1.1`：Android 的默认路由在 per-network 表里，主表看不到 `default`，原判据恒假、整轮被跳过（实测看门狗进程在、日志只有一行启动、从不探测）。② 加「整链不通就不换」保护：一轮里 5 个以上钉定域全是 000 时判为网络抖动，本轮只记日志不换 IP，避免把可用 IP 换掉、把好节点记进坏名单。- v3.4.1：**看门狗改测 TLS，不再只看 TCP**。实测存在「TCP 443 建得上、TLS 直接被掐」的钉定 IP：TCP 探测恒绿，看门狗永不动作，用户侧照样 000。现在 7 个钉定域并行走真实代理链路（`su 2000` + curl）取响应码，2xx/3xx/4xx 均算通，000 才计失败，阈值 2 次、冷却 180 秒；单轮约 4~5 秒，周期 30 秒。- v3.4.0：**治「钉定 IP 死了没人换」**。实测 github.com 钉在 20.26.156.215 期间该 IP 整段不可达（同刻 20.205.243.166 直连与经模块都是 200/0.4s），但哨兵把主站按「旁路，不参与钉定判定」跳过、520 定向校验最长要等一次同步（2 小时），窗口内主机名全 000——这就是「页面打不开、等半天也不行」。新增钉定看门狗 `pinwatch.sh`（`ST_PINWATCH=1`）：每 30 秒对每个钉定域做一次 TCP 443 建连（2 秒超时，最省资源），连续 2 次建不上立刻单域重选，并给该域 180 秒冷却防抖；无默认路由（飞行模式/掉网）时只看不动。卸载同步停看门狗并清 `ghsni-pwfail-*` / `ghsni-pwcool-*` 状态。- v3.3.9：**治「页面转圈」的等待成本**。① 超时 `ST_ARG_AUTO_T` 从 5 秒压到 1 秒：握手被静默丢弃时只能靠超时发现，而 `-T` 是逐参数串行等待，5 秒 × 4 套候选最坏 34 秒才放弃（实测 github.com 钉定 IP 走到 33.8 秒才返回 000，浏览器侧就是一直转圈），压到 1 秒后整条链路 4~5 秒收敛。② 新增启动预热（`ST_WARMUP=1`，可关）：ciadpi 的 `-A` 结果按 IP 缓存，但冷启动缓存是空的，用户第一次访问某个钉定 IP 要现场试参；现在规则就绪后后台把 16 个常用域各打一发（`ST_WARMUP_T=8`），提前把可用参数写进缓存，用户点击直接命中。- v3.3.8：**把「偶发打不开」从机制上消掉**。两个根因、两处对应修复：① 浏览器走 QUIC（UDP/443）时完全不经过本模块——Fastly 段通告 h3，Chrome/Firefox 先用 QUIC，被按 SNI 阻断就空等数百毫秒到数秒再回落 TCP，叠加 TCP 侧失败就是「有时候页面/资源打不开」。现在对 `GH_CIDRS` 与动态 `/32` 的 UDP/443 直接 REJECT（`ST_QUIC_REJECT=1`，可关），浏览器立刻回落 TCP，全部回到分片路径，且不影响其它网站的 QUIC。② 固定一套切法存在概率性 RST：同一策略多数连接能过，少数在 ClientHello 后 0.06s 被重置（日志实测 raw/api/release-assets 反复 1/3 失败），而切法轮换要等哨兵下一轮才动。现在默认打开 ciadpi 的 `-A` 自动试参（`ST_ARG_AUTO=1`），失败就地换参数重连、按 IP 缓存，把概率问题收敛成重试必成；与切法轮换重新分工：`-A` 管连接内、轮换管基线，不再互相覆盖。卸载同步清理 `ghsni-quic` 规则。- v3.3.7：**探测侧省时间**。① `pb_one` / `pb_head` 对 `blocked` 组直接短路返回 000：这类域换 IP 与分片都无解，以前每轮要打满 8~10 秒超时才判死，全链校验、520 同步、面板巡检都被它拖着；结论与超时等价，故不再真发请求。② 全链校验并发度 `GHSNI_VERIFY_CONC` 从固定 3 提到 5（新配置项，可回退）：6 条钉定原来分两批、被最慢的 release-assets 拖到 6~8 秒，现在一批跑完约 3 秒。③ 顺带把 blocked 组从探测路径里摘干净，gist 那条 10 秒等待不会再出现在任何一轮巡检里。- v3.3.6：**两处根治 + 一处降级标注**。① 优先级维护判据从「nat OUTPUT 首行是不是 uid 0 例外」改为「带 `! --dport 53` 的 uid 0 例外恰好一条」。旧判据取首条 `-A OUTPUT` 比对，而 googledirect 常年在第 1 行放 `-A OUTPUT -j GSNI_NAT`，首行永远不是本模块规则 → 每 63 秒清插一次（单日实测 76 次），白抢 xtables 锁并刷日志；v3.3.5 起 443 规则全带 `! --uid-owner 0`，这条 RETURN 只是双保险、位置无关，故判据改为查规格与条数。② 新增 `DOM_BLOCKED` 分组：`gist.github.com` 从 A 核心移出。两次取证确认它按 SNI 值精确拦截（同 IP 换 SNI 即 200→000/RST，7 个候选 IP × 5 套分片全灭，root 直连同样 000），换 IP 与分片都无解，归入「不钉定、不算失败、不触发换 IP」，内容走 `api.github.com/gists` 与 `gist.githubusercontent.com`（自带 `gist.sh`）。WebUI 增加「SNI 拦截组」计数。③ 卸载补清 `ghsni.log.1` / `ghsni.log.t`，此前会残留 200 KB 以上。
- v3.3.5：**多模块共存下不再自环**。443 重定向规则全部加 `-m owner ! --uid-owner 0`，root 出站永不匹配本模块规则；实测 googledirect 升级后约每 30 秒把 uid0 放行顶到 30 行之后，旧版会整段失效（20 个 GitHub 域只剩 6 个通），现在链序被怎么重排都不影响功能。检测侧 C04 判据同步由「顺序」改为「root 免疫」。
- v3.2.8：让「直连通、代理不通」的 IP 真正走直连。内容域钉定的 IP 都落在 GitHub 静态网段里，静态规则照样把 443 拽进代理，于是直连探测 200、用户侧 000（实测 raw 代理 5s 超时、同 IP 直连 200）。现在直连探测通过的钉定 IP 会在 uid0 放行之后插一条带 `ghsni-direct` 标记的 RETURN 绕开 REDIRECT；名单存 `ghsni-directset`，每轮按标记全删重建，关掉动态规则或卸载时一并清掉。
- v3.2.7：修 **GitHub 网段规则的插入位置**。`service.sh` 原来写死「插到位置 2」，前提是 uid0 放行在第 1 行；本机 gsnishaper 在 nat OUTPUT 链首插了 `GSNI_NAT`，放行规则被挤到第 2 行，于是我们的规则全插到放行之前，root 流量也被拽进代理，直连/代理探测互相踩（C04 报「8>=2」，同刻 L01/L02 代理 000 而直连正常）。现在每条都插在放行规则紧后面，找不到锚点就跳过。
- v3.2.6：补上**进程单入口**。`service.sh` 拉起哨兵前先按本模块路径清掉还活着的旧实例。原来只是 `sh sentinel.sh &`，重启脚本/热加载/手工 `sh service.sh` 叠加会留下旧实例，实测同刻两个（pid 2588 与 6671），表现为 pidfile 不符、日志双写、两套判定并发改钉定。
- v3.2.5：修**动态 /32 插入锚点**。`dyn_ret_pos` 找不到 uid0 放行规则时原来默认返回 1，重建规则表的空窗里 /32 会被插到放行之前形成自环；现在无锚点返回 0 并跳过，且每条插入前重新取锚点。
- v3.2.4：把**变更留痕收进同一把锁**。`pin_log` 原来在释放锁之后调用、临时文件固定名，并发写者互相截断、`mv` 抢走对方的临时文件。现在留痕在锁内、临时文件按 pid 唯一。验证：12 路并发重选、240 次采样 0 次读不到、留痕无丢失。

- v3.2.4：把**变更留痕也收进同一把锁**。`pin_log` 原来在释放钉定锁之后才调用，且临时文件固定名 `ghsni-pinlog.new`，并发写者互相截断、一个 `mv` 走另一个的临时文件，表现为「pinlog 里看不到某次切换」、读侧偶发读不到文件。现在留痕在锁内完成，临时文件按 pid 唯一；钉定表写临时文件同样改为 pid 唯一名。验证：12 路并发重选下 240 次采样 0 次读不到、留痕无丢失、锁无残留。
- v3.2.3：修**函数内变量串台**。sh 没有局部变量，函数里写的变量就是调用方的同名变量：`dyn_direct_ok` 用 `_dt` 存临时文件名，而 `rotate.sh` 用 `_dt` 存「最快直连耗时」，于是日志打出「直连可用 `/data/adb/ghsni/direct.18007s`」，选优比较的其实是路径名，退化成永远取第一个候选。现在该函数内部一律 `dd_` 前缀，并加静态断言 S13 防回归。

- v3.2.3：修**函数内变量串台**。sh 没有局部变量，函数里写的变量就是调用方的同名变量：`dyn_direct_ok` 用 `_dt` 存临时文件名，而 `rotate.sh` 用 `_dt` 存「最快直连耗时」，于是日志打出「直连可用 `/data/adb/ghsni/direct.18007s`」，选优比较的其实是路径名，退化成永远取第一个候选。现在该函数内部一律 `dd_` 前缀，并加静态断言 S13 防回归。
- v3.2.2：修 **IPv6 备用通道的优先级倒置**。原来「钉定不通或慢于 3s 就先切 IPv6」，且 v6 只探一次、2xx/3xx/4xx 就算活；本机 v6 的实况是 ICMP 通、TLS 一分钟内被掐，于是单次 301 判活、钉上去几十秒后 000、再换下一段 v6，形成无限轮换，而同刻 v4 代理完全可用（实测 raw 200@1.0s、github 200@0.9s、api 200@0.4s）。现在 v6 降为最后兜底：先按 v4 候选完整选优，v4 确实全灭才试 v6；v6 候选必须两次连续通过才允许钉定，单次可用但复测失败的直接跳过并留日志。

- v3.2.1：修 v3.2.0 判活统一带出来的一个语义冲突。**IPv6 在本模块里天生只能直连**（内核没有 nat6、ciadpi 读不到 IPv6 的原始目的地址），而 v3.2.0 让所有判定都走「代理路径」，于是 v6 钉定恒判 000，健康节点被反复判死、在几个 v6 段之间来回换（实测 raw 在 `8002` / `8003` 间反复）。现在按地址族分流：v4 走「代理判定 + 直连对照」，v6 一律以直连为准；检测 L 组同步区分，v6 钉定的域不再把「代理 000」记成模块缺陷。

- v3.2.0：**底层收敛：状态、判活、决策各收成一个入口**。起因是一次代码审计——全模块 15 个脚本 4632 行里，钉定表有 20 处调用点、来自 5 个脚本改写，而写函数内部没有锁；判活有 25 处 curl，一半走代理、一半走直连；「什么时候换 IP」散在 rotate / gh520 / sentinel / service 四处各判一套。这三件事是所有怪现象的土壤，不是个别 bug。改动：① **状态单入口**——`hosts_set_one` / `hosts_set_spread` / `pin_del` / `write_hosts` / `dyn_apply` 共用一把 mkdir 锁（带残锁判定：持锁者死在 mkdir 与写 pid 之间也能自愈），读改写与落盘在一次事务内完成；新增 `ghsni-pinlog` 变更留痕（域名、旧值、新值、pid，200 行上限轮转）。② **判活单入口**——`probe.sh` 新增 `pb_judge`：代理路径是唯一判据，直连只作对照并在日志里区分「直连可用/代理不通」；`rotate.sh` 的 `e2e_alive` 不再因直连 200 就判健康。③ **决策单入口**——哨兵的 IPv6 候选选择与回切统一委托 `rotate.sh reprobe`，只保留「判定该换」的职责，不再自己挑段。④ 动态 /32 规则改为「先按集合全删、再各插一条」，修掉并发 `-C` + `-I` 造成的重复规则（实测 13.107.42.16 等出现双份）。⑤ 检测套件同步加 3 项静态/运行断言：钉定表只有 hosts-conf 一个写入口、判活口径已统一、钉定锁无残留（81 → 84 项）。

- v3.1.1：**修「内容段与主站被换到死 IP 却迟迟不换」**。① 内容域（raw/avatars/objects）重选时，当前钉定不通或慢于 3 秒就先试同域 IPv6，再试 v4——实测内容段 v4 会按 IP 轮换封锁（110.154 死、109.154 通、几十秒后又换），同刻 IPv6 稳定 200@1.0~1.6s；`PIN_LIST6` 补上 `objects.githubusercontent.com`。② 主站换 IP 加快速通道：取并发测速第一名、单次 HEAD 2.5s 内通过即写入，串行兜底最多试 3 个；旧实现每个候选两次探测加 3 秒间隔串行，整轮 50~60 秒，而候选 IP 每 1~2 分钟就被 RST，跑完新 IP 也死了。`ST_GH_CHECK_EVERY` 随之 120→60。③ `verify` 发现主站不通时后台触发一次 520 同步（10 分钟限流），不再干等两小时同步周期。④ 哨兵每轮重写 pidfile，修热加载后「pidfile 指向旧 pid、实际是新进程」，停止/卸载按旧 pid 杀不掉。⑤ `clean.sh` / `uninstall.sh` 只按本模块路径匹配哨兵——原来裸匹配 `sentinel.sh`，实测会把隔壁 `/data/adb/agh-coexist` 的同名哨兵一起杀掉。

- v3.1.0：**修掉直连判定缓存的并发写污染**。① 缓存重写用的临时文件由固定名 `ghsni-direct.t` 改为按进程号隔离（`ghsni-direct.$$`）：`doreprobe` 与哨兵会并发 6 路调用 `dyn_direct_ok`，两个写者互相截断，实测把两条记录拼成一行（`… 1 200185.199.109.133 … 1 404`），坏行还会被后续写入一直带着走；② 重写时丢弃非 4 字段的坏行，读侧也只认 4 字段，历史脏数据自动收敛，不必手工删文件。
- v3.0.9：**修掉「判活造假」**。① `dyn_direct_ok` 的缓存连响应码一起存（`ip epoch ok code`），命中返回真实码，不再用 `${DYND_CODE:-200}` 伪造健康；② 新增 `force` 参数，钉定校验（`e2e_alive`）与单域重选一律强制重探，不再把 120 秒内的旧结论当证明；③ `doreprobe` 先按直连实测挑最快，代理粗筛只作后备（直连优先时段里代理屏会把可用 IP 系统性判死）；④ `try_fastly_raw` 同样直连优先，只认「经代理 200」会把唯一活路判死；⑤ 代理粗筛全灭时不再退回全量逐个三轮探测，避免把一轮哨兵拖到 40 秒以上。
- v3.0.8：**修掉两条可用性缺陷**。① `/32` 规则改插在 `uid0 RETURN` 之后（原来固定第 2 条，ciadpi 自身 root 出站被 REDIRECT 回 1081 → 自环 → 内容段一律 000@0.05s），规则位置按 `dyn_ret_pos` 现算并逐条递增；② 新增内容段直连优先（`ST_DIRECT_FIRST`）：加规则前先撤该 IP 的 `/32` 再用 `curl --resolve` 验直连，能用就不接管 443，结果缓存 `ST_DIRECT_CACHE` 120 秒；③ `e2e_alive` 前置直连判定，钉定校验与规则层口径统一；④ 单域重选改 `pb_batch` 并发粗筛 + 最快 3 个二次确认（约 5 秒）；⑤ 资源域 120 秒级自愈、raw 在 Fastly 段失败一次即换；⑥ 开机 `dns-sync.sh` 把 raw 钉 Fastly 前先做可用性校验，不通则保留原钉定并告警，不再无条件钉回坏 IP。
- v3.0.7：**继续压缩连接耗时，并补上资源域自愈空档**。① 加速表首测由逐域串行改为多域并行（`GHACC_FCONC` 默认 2，每域独立 `PB_TMP`，限速期不放大误判）；② 失败条目复测由逐条串行改为并发 3，每条仍保留重试次数与间隔；③ 钉定校验改为「并行取数、串行判定」两遍结构（`GHSNI_VERIFY_CONC` 默认 3），输出顺序与全部判定口径一字未改，实测 8 秒；④ 单域重选由 9 个候选逐个三轮 e2e 改为 `pb_batch` 并发粗筛 + 最快 3 个二次确认，从 20 秒级降到 **5 秒**；⑤ 新增资源域 120 秒级快速自愈（`ST_RES_FASTCHECK`）：raw/avatars/objects 单域不通、但对照域正常时只重选该域，不动其它域、不触发全局换节点，不再干等 1 小时窗口；⑥ raw 钉在 Fastly 段失败一次即换，不再让 raw 000 挂两小时。`gh520.sh sync` 实测 165 → 69 秒。
- v3.0.6：**压缩连接耗时（不降判定口径）**。① 开机固定 `sleep 15` 改为网络就绪探测：ping 国内公共 DNS 通即开工，最多兜底 15 秒，无网时与旧行为一致，典型省 13 秒；② 停旧代理后 `sleep 1`、起新代理后 `sleep 2` 改为条件轮询（等旧进程退出、等 pidfile 与端口就绪），典型省 2.5 秒；③ 加速表多源由逐个串行（每源 `curl -m 25`，主力源超时要空等 25 秒才换下一个）改为并发拉取、按 `URLS` 源顺序合并去重，优先级不变；④ 哨兵重拉代理后 `sleep 5` 改为等进程与端口就绪。切法参数校验的 2 秒等待、7 套切法串行实切、探测并发度与重试次数**均未改动**——这些是判定准确性所必需，压缩会把不可用切法判成可用、或在限速抖动期误换节点。
- v3.0.5：**根治 iptables 规则重复**。root 自身流量的 uid0 RETURN 例外原由 `service.sh` 与 `sentinel.sh` 各写一份，`-D` 规格漏 `! --dport 53` 删不掉、判据只看链首，被挤下去就再插一条，实测堆 2~3 条。现统一为 `probe.sh` 的 `ipt_uid0_sync()`：清光再插一条 + mkdir 锁防并发，规则表恒为 1 条。
- v3.0.4：**修 iptables 规则幂等缺陷**。`service.sh` 里 root 自身流量的 uid0 RETURN 例外，旧清理 `-D` 的规格漏了 `! --dport 53`，与实际规则对不上永远删不掉；再叠加「只看链首」的判据，被其它模块挤下去后每次启动又插一条，实测累积 3 条。改为按 `-S` 全规格清光所有本规则、再无条件插一条到链首，先清后插天然幂等。功能不变，只消除规则泄漏。
- v3.0.3：**补两处规则缺口**。① 域名分组加后缀族兜底：`pb_group()` 在显式表之后按族归属未列出的 GitHub 子域——`*.githubassets.com` 与 `*.github.io` 归静态、`*.githubusercontent.com` 与 `github.com` 子域归资产。此前这些域落到 `other` 组被当作致命失败（`pb_fatal` 对 other 返回真），`raw.github.com`、`docs.github.com`、`pages.github.io` 一抖就会触发换 IP；判断顺序在显式表之后，`avatars` 仍按静态、`raw`/`objects` 仍按资产走。② 切法表新增第 7 套 `sY`（`-s 1+s -Y`）：分片同时丢弃带 SACK 的包，让按 SACK 行为指纹的 DPI 判断失真；已在本机实测 ciadpi 接受该参数，放兜底位不参与日常轮换。其余模式（ECH、MITM/域名前置、QUIC 改写、Cloudflare 优选池）评估后不适用于 GitHub 场景，未引入。默认参数与路由方式不变。
- v3.0.2：**按域名重要程度分级处理失败**。新增域名分组表（`config.conf` 的 `DOM_CORE` / `DOM_ASSET` / `DOM_STATIC` / `DOM_TRACK`），把「哪个域挂了要当回事」从各处隐含判断改为显式配置，查询只在 `probe.sh` 的 `pb_group()` / `pb_fatal()` 一处实现。A 核心（`api`、主站、`gist`、`codeload`、`uploads`）失败必须处理；B 资产（`raw`、`objects`、`release-assets`、`media`）计入窗口失败率；C 静态（`avatars`、`user-images`、`camo`、`githubassets`）只记录状态到 `ghsni-static`，不进窗口、不进坏名单、不触发换 IP；X 遥测（`collector`、`alive`）不关注。此前 `avatars` 与 `raw` 同权，最近 6 轮挂 3 次就全局换节点——等于为一张头像把还能用的 `raw` 钉定一起换掉。WebUI 新增「域名分组 A/B/C/X」计数与四域组别标注，C 组策略显示「仅记录不换 IP」。路由方式、钉定策略、默认参数全部不变，升级无需改配置。
- v3.0.1：**大版本，底层分层重构（能力不减，只收敛职责）**。把模块里 26 种加速手段按六层归位：L1 寻址（`hosts-conf.sh` / `dns-sync.sh`）、L2 接管（`service.sh` / `fallback.sh`）、L3 传输（`service.sh` + `desync.sh`）、L4 决策（`probe.sh` + `rotate.sh`）、L5 守护（`sentinel.sh` / `fallback.sh`）、L6 接口（`action.sh` / WebUI）。同时明确核心与兜底：核心只有 TLS 分片代理、15 网段定点重定向、hosts 钉定、加速表同步、哨兵自愈五件事，IPv6 通道、Fastly 后备、MSS clamp、fallback 三态、启动失败摘规则全部是兜底，主路正常时不动作。收敛四处重复：① 健康判定只留 `fallback.sh guard` 一个入口，哨兵只在 `ST_FB=0` 时接管，消除两处同时判定与同时拉起；② `ST_ARG_AUTO` 默认 0，改参统一由 `desync.sh` 切法轮换负责；③ 判活口径统一到 `probe.sh`，`gh520.sh` 退化为薄封装；④ `REL_URL` 由「版本声明」改为「固定探测靶子」，与版本号解耦——升版本不必改它，也不会因新 Release 未上传而把 release-assets 钉定误判为死节点。另外修 `pb_batch` 被强杀后的 `.ghsni-pb.*` 临时目录残留。默认行为不变，升级无需改配置。
- v2.4.0：**分层重构（能力不减，只收敛职责）**。模块里的加速手段按六层归位：L1 寻址（`hosts-conf.sh`）、L2 接管（`service.sh` / `fallback.sh`）、L3 传输（`service.sh` + `desync.sh`）、L4 决策（`probe.sh` + `rotate.sh`）、L5 守护（`sentinel.sh` + `fallback.sh`）、L6 接口（`action.sh` / WebUI）。本轮收敛三处重复：① 代理/规则健康判定只留 `fallback.sh guard` 一个入口，哨兵不再重复判断与重复拉起（`ST_FB=0` 时才由哨兵接管，功能不丢）；② `ST_ARG_AUTO` 默认改 0，分片自适应统一由 `desync.sh` 切法轮换负责；③ 修正 `ST_GH_WIN_FAIL` 注释与实际值不一致（实为 6/2，配交叉判定）。默认行为与性能不变。
- v2.3.0：**新增兜底层 fallback.sh**（按需分流、随时回滚、尽量少改底层）。主路径不变，兜底只处理失效：① `proxy` / `direct` / `off` 三态，代理死了但 443 重定向还挂着时自动摘规则回落纯直连——否则全指到无人监听的端口会秒拒，比不通更糟；② `service.sh` 启动失败也走同一摘除逻辑；③ 哨兵每 60 秒自检，`direct` 态按 `ST_FB_TRY_EVERY`（默认 300 秒）再试拉起；④ WebUI 新增「分流模式」状态与「净空分流 / 恢复分流 / 完全还原」三个按钮，命令行 `sh action.sh fb status|on|off|purge` 同效。
- v2.2.8：**修复主站有可用 IP 却一直不换**。重启后实测 github.com 持续 00（加速表钉的 20.233.83.145 已被 RST），同一时刻 20.27.177.113 连测 3/3 都是 200/0.4s、140.82.112.3 与 4.237.22.38 也 200。根因在 gh520.sh 的 ix_gh：候选筛选是「规避名单硬跳过 + 24h 坏名单硬跳过」，20.27.177.113 正在 GHACC_GH_AVOID 里、其余候选又都在坏名单，于是「兜底候选全不可用，保留 cur」，主站永远不换。修复：候选改三级兜底（常规 → 规避 → 坏名单重测），规避与坏名单降级为优先级而非永久禁用。两处都改成同一套三级兜底，保证哨兵 120 秒巡检也能选回被降级的活 IP。
- v2.2.7：**修复资源域被 api 的 IP 顶掉**。热加载后 objects.githubusercontent.com 被钉到 20.205.243.168（api 的地址），实测 http=000 全断，正确值 185.199.109.133 则返 404 正常；同时已钉 IPv6 的 pkg-containers 被冲回 IPv4。根因：hosts_set_spread 把 doauto 的 ALIVE 列表原样当候选，而该列表遍历全部钉定域（含 api），api 的 20.205.x 于是一起被铺给 avatars/objects；分散也不区分 IPv4/IPv6。修复：分散候选只接受 185.199.* 内容段；doauto 选优挡掉非内容段（api 20.205.x、主站 20.233.x/140.82.x）；已钉 IPv6 的域整行原样保留。
- v2.2.6：**修复 IPv6 段失效不自愈**。实测 Fastly 四个 anycast 段可用性随时间漂移（raw 的 `8000` 段从可通变连续 `000`，`8003` 稳、`8001` 通、`8002` 时通时断）。原 `v6_guard` 对已走 IPv6 的域直接 `continue`，只在 IPv4→IPv6 时选一次段；钉上的段失效后该域一直 `000`，只能等 `rotate` 判死回切 IPv4，在「IPv4 已死只剩 IPv6」时等于通道断掉。新增 `v6_selfheal`：当前段仍活则不动、当前段死了在同域其它候选里重选、全都不通则删钉定回切 IPv4 默认解析并清窗口记录防震荡。
- v2.2.5：**修复 IPv6 切换被修剪的真实缺陷**。v2.2.4 扩容后实测发现：`v6_guard` 切到 IPv6 后日志报「切换成功」，但 `pins` 查不到、`hosts` 仍是旧 IPv4、实际连接仍走 IPv4。根因是 `state_init` 的修剪白名单只取 `PIN_LIST`（5 个 IPv4 域），`PIN_LIST6` 的域不在白名单，切换写入的行下一次 `state_init` 就被当遗留项删掉。修复为白名单并入 `PIN_LIST6` 域名。五个新增域实测切换后 `pins`／`hosts`／`curl remote_ip` 三处一致为 IPv6，业务正常；`check.ps1` 增加回归检查。
- v2.2.4：**IPv6 备用通道扩容到 11 个域**。上一版只收了 5 个域，实测与全网取证（5 个公共 DNS 交叉 + 官方 `api.github.com/meta` + kekylin/wzshiming hosts + 设备逐个 curl 实测）确认 GitHub 真实有 AAAA 且能连通的域共 11 个：`raw / avatars / media / user-images / raw.github.com / pkg-containers / resources / docs / github.githubassets`（尾数 154/215，`2606:50c0` 段）、`pages.github.com`（`::153`）、`pipelines.actions.githubusercontent.com`（`2620:1ec:21::16`，Azure 段）。每域给全 8000~8003 四段、探测首个可用即钉——实测 Fastly 各段并非每段每时都通（`raw.github.com`、`docs` 在 8001/8003 挂、8000/8002 通）。已排除 `gist.github.com` 的 `2001::1`（BaiduDNS 污染，实测不通）与 `github.global.ssl.fastly.net` 的 `2a03:2880`（仅 1/5 返回，不通）。同时修正 `pb_code_ok`：`pkg-containers` 根路径恒返 400、`resources` 返 308，原不在白名单会被误判死节点，已补；`v6_try_pool` 探测超时改 10s（每域 4 段，沿用默认 20s 会卡住哨兵 tick）。
- v2.2.3：**新增 IPv6 双栈备用通道**。先摸清了三道硬约束：本机内核没有 `ip6tables nat` 表，也没有 `ip6table_nat` / `nf_nat_ipv6` 模块可加载，`ciadpi` 的 `-E` 透明模式又读不到 IPv6 的 `SO_ORIGINAL_DST`——实测把 IPv6 包用 mangle MARK + 策略路由投到本地 443、让 ciadpi 接管，连接在 0.3ms 就断。所以 **IPv6 流量永远进不了 ciadpi，也就没有分片保护**，只能当直连备用通道。据此实现：`config.conf` 新增 `PIN_LIST6`（raw / avatars / githubassets / user-images / pkg-containers 五个真有 AAAA 的域，地址都在 `2606:50c0:8000~8003::/112`，尾数 `154` 或 `215`）；`sentinel.sh` 新增 `v6_guard`，每 `ST_V6_EVERY`（600s）检查一次，某域 IPv4 窗口失败达阈值时按候选顺序实测，`pb_alive` 通过才 `hosts_set_one` 切到该 IPv6 地址，候选全不通就保持 IPv4 不动；回切 IPv4 由 `rotate.sh verify` 完成（v6 地址若不可用会被判死并换回 v4 候选），不另写一套逻辑。`probe.sh` 的 `pb_one` / `pb_head` 支持 IPv6：地址含冒号时套方括号并强制 `-6`，否则裸地址被当域名解析失败、一律 000。`hosts_align_groups` 在 avatars 走 IPv6 期间暂停图片组对齐——那 11 个图片域没有 AAAA，把 IPv6 铺过去等于全断。WebUI 新增「IPv6 备用」状态项。实测数据：`::215` 段 4/4 全通（0.8s）；`::154` 段的 8001/8003 可用，8000/8002 常挂；raw / avatars 在 IPv6 上仍有间歇 SNI 阻断（同一地址换 pkg-containers 反而通），所以是"逐条实测、通才钉"，绝不整段写死。

- v2.2.2：**修 check 双重加锁导致空转**。`gh520.sh` 的 `case` 分发层已经对 `sync|maybe|check` 统一 `gh_lock` 并设 `trap` 解锁，而 `do_check()` 函数内部又调了一次 `gh_lock`——第二次必然撞上自己刚建的锁，函数立刻 `return 0`，于是**每一个 check 进程都在第一行空转退出，github.com 复检从未真正执行过**，`|| pin_tighten` 也永远不触发。现场证据：日志每 120 秒一条撞锁，撞锁者 pid 与持锁者 pid 完全相同、启动时刻也相同（同一进程撞自己的锁）。现在 `do_check()` 只调用 `do_check_locked()`，锁完全交给分发层。

- v2.2.1：**修 uid 0 例外规则漏了 DNS 放行**。原规则 `-p tcp -m owner --uid-owner 0 -j RETURN` 是无条件 RETURN 全部 root TCP，一旦占住 nat OUTPUT 链首，root 身份 App 的 TCP DNS（53）就被拦在本链之外，后面的 DNS 过滤规则永远轮不到。改为 `! --dport 53` 形式：代理自身上游连接照样绕过重定向（防死循环），但 53 端口放行。`sentinel.sh` 的 `prio_guard` 判定条件同步从「链首有没有 uid 0」升级为「链首是不是带 `! --dport 53` 的版本」，已装在手机上的旧裸规则会被自动清掉重建；`uninstall.sh` / `clean.sh` 对新旧两种规格都能删干净。

- v2.2.0：**修主站检查「周期比单次耗时还短」**。github.com 不通时，一次 check 要走 HEAD → GET 确证 → 交叉判定 → 换 IP 并发测速，实测 50~60 秒；而 `ST_GH_CHECK_EVERY` 是 30 秒，于是每分钟都会起一个新实例撞上互斥锁、直接 `exit 0`，既不更快，`|| pin_tighten` 也不会触发。周期改为 120 秒（单次的两倍余量）；撞锁日志同时按「持锁 pid + 分钟」去重，同一分钟内只记一条，避免正常互斥把日志刷满。

- v2.1.9：**撞锁日志补上持锁进程身份**。v2.1.8 之后每条互斥日志虽然只剩一行，但只记了 pid，事后没法判断占锁的是谁。现在会一并写入该 pid 的 `/proc/<pid>/cmdline`（截 90 字符），直接从日志就能看出是 `sync`、`check` 还是别的调用；这条日志同时改为只写文件不回显，不再依赖调用方的重定向方式。

- v2.1.8：**修互斥日志重复三遍**。`gh520.sh` 的 `gh_lock()` 里有一条裸 `echo` 和紧随其后的 `log`，两句说的是同一件事；而 `log()` 走 `pb_log`（写文件并回显），四个调用方又把 stdout 重定向进同一个日志文件，于是一次「另一个实例正在跑」被写成三行。现在删掉冗余 `echo`，`service.sh` 与 `sentinel.sh` 的三处调用改为 `>/dev/null 2>>"$LOG"`，stdout 由日志函数自己负责、stderr 仍进日志，每条严格一行；手动跑 `sync|check` 时终端输出照旧。

- v1.6.8：**修「github.com 主站死了没人管」这条盲区**。① `gh520.sh` 的 `do_check` 把 `000 + 2.5~4.2s` 一律判成链路限速、只进冷却不换 IP，而死 IP 的失败形态与限速完全一样（实测 `20.247.166.64` 连续 `000@3.06s`，同域换 `20.205.243.166` 立刻 `200@1.7s`），结果是 hosts 把 github.com 钉死在坏 IP 上、终身不自愈。现在按 `ST_STALL_MAX`（默认 2）连续计数，达阈值转判 IP 已死并走候选，成功即清零。
  ② `sentinel.sh` 里 github.com 的检查原来挂在 `PIN_EVERY`（默认 1 小时）的 early return 后面，四域全绿时 pincheck 不失败、间隔永不收紧，最慢要 2 小时才换 IP。现在提到 tick 开头走独立周期 `ST_GH_CHECK_EVERY`（默认 300 秒），失败即 `pin_tighten`。
  ③ `rotate.sh` 的 `verify` 新增 `gh_main_bypass`：只读探一次 github.com 主站并打印结论，不参与 `ALLFAIL`、不改钉定、不写 `cache_ok`；缓存命中分支也会打印，避免「钉定全部可用」把主站已死一起盖住。
  ④ `verify` 新增代理就绪门：`pidof ciadpi` 为空或端口未 LISTEN 时直接跳过，不判死、不换 IP。此前 `service.sh` 刚拉起、1081 还没转发的那几秒，四域全是 `000@0.0003s`，`verify` 会把 `185.199.109.133` 误换成 Fastly 段的 `151.101.48.133`（该段钉上几十秒就会死）。
  ⑤ `REL_URL` 更新到 v1.6.7 附件；`tests/30-fault.sh` 补两块：自愈判定真正校验耗时（原来标题写「上限 70 秒」却只看有没有拉起，73s 照样 PASS），等待窗口按 `ST_REVIVE_COOLDOWN + 30` 计算（原来 90 秒短于模块自己的 120 秒复活冷却，连跑会误判「完全失败」）。

- v1.6.7：**修三处会导致「好 IP 被换成坏 IP、坏 IP 永远不换」的缺陷**。
  ① `ip_in_cidrs` 判段失效：`GH_CIDRS` 是多行字符串，直接塞 `awk -v` 会 `newline in string` 报错退出、恒返回「不在网段」，于是所有候选都被当表外 IP 去补 `/32`，动态规则虚高。改为先把换行压成空格。
  ② release-assets 的 404 被当成节点死：`REL_URL` 指向已删除的 v1.5.10 附件，探测必 404 → `verify` 判「死」→ 每删一次旧 Release 就白换一次钉定。现在 404 只标记、不动钉定，并在 `verify` 输出提示；`REL_URL` 同步更新到 v1.6.6 附件。
  ③ 哨兵只换切法不换 IP：坏 IP 和链路限速在单轮里都是 `000 @2.5~7.4s`，旧逻辑只轮换切法，治不了死掉的 IP（实测 raw 能连续 6/6 全 000 挂 20 分钟不动）。新增 `ST_IP_ROTATE_AFTER`（默认 2）：连续换几次切法仍不通，判为 IP 已死，单独 `reprobe raw`。
  另外：Fastly 后备候选改为「二次确认」（`ST_FASTLY_CONFIRM_GAP` 默认 4 秒，两次都 200 才钉）；`rotate.sh` 的 verify/auto 两条限速分支都改成「连续 `ST_STALL_MAX`（默认 2）轮才转判节点坏」。新增配套测试套件 `tests/`（静态 / 单元 / 实机 / 故障注入四段）。

- v1.6.6：**修 MSS clamp 默认值反噬**——v1.6.5 把 `ST_MSS_VAL` 定成 60，真机 A/B 实测（单变量 8 次采样）：删掉该段 mss 规则 `8/8` 通、加回 60 `0/8` 通，抓包为 SYN 重传无回包；阈值扫描 `60/88/120/160/256` 全 `0/4`，`536/1024/1300/1460` 全 `4/4`，临界在 256 与 536 之间。默认改为 `1024`（留一倍余量、仍能切分 ClientHello），`service.sh` / `action.sh` 兜底值与 README 同步；改完热加载后 `github.com` 恢复 200。
- v1.6.5：①新增**分片切法轮换** `desync.sh`：6 套预设、切换前用临时端口（1181）起一次 ciadpi 校验、不接受就记坏名单 24 小时并保持原切法、自动切换限频 600 秒 / 6 小时 3 次，哨兵在连续限速或换 IP 后复测仍不通时触发；②新增 **MSS clamp**：mangle 表给 15 个网段的外发 SYN 打 `--set-mss 60`（必须带 `--tcp-flags SYN,RST SYN`，否则内核报 Invalid argument）；③限速判定区间由 2.5~4.2 秒放宽到 2.5~7.4 秒（实测有 6 秒慢死，原来落进无处理分支，既不计限速也不触发轮换）；④`desync.sh` 的 `set` / `next` / `auto` 返回码改为透出 `d_switch` 的结果（原来被脚本末尾覆盖成 0，调用方分不清「切成功」和「被校验拒绝」）；⑤`action.sh` 在非交互环境（adb / `su -c`）直接跳过音量键等待返回 3，不再卡住；⑥6 小时切换次数统计改为汇总状态文件里所有 `sw` 行，不再假设只有一行。
- v1.6.4：①修加速表解析：`gh520.sh` 里跳过注释行的正则由 `^\s*#` 改为 `^[[:space:]]*#`——模块运行时走的是 Magisk 自带 busybox awk，不认 `\s`，会让整表解析失败、每轮都退回旧表（实测卡了一整天没更新）；②按键返回码拆开：`2`=开关关、`3`=自动化跳过（`GHSNI_NO_KEY`）、`4`=getevent 不可用/没识别，自动化调用不再误报「getevent 不可用」，也不会再静默弹出浏览器。
  备注：h3/QUIC 与 IPv6 经实测在本机不可用（系统 curl 不支持 http2/http3，也解析不出 AAAA），没有做进模块；出口代理、自建反代这类需要额外汇出的方案同样不在模块职责内。

## 许可证

GPL-3.0（见 `LICENSE`）。改造后如果要分发，同样得开源。

## 自己打包

```sh
./build.sh     # 依赖 zip、sha256sum；Termux: pkg install zip coreutils
```

按固定条目顺序把 `module.prop`、各脚本、`README.md`、`bin/ciadpi` 打进 `../github-sni-bypass-<version>.zip` 并打印 sha256。

**不要用 Windows 资源管理器压缩**：不保留 unix 权限位，`bin/ciadpi` 到手机上会变成不可执行，模块直接起不来。

## 卸载

Magisk 里删除模块即可，`uninstall.sh` 会：停哨兵、杀 ciadpi、删 iptables 规则、解除 hosts bind、清所有状态文件（含加速表与坏 IP 记录）与日志。





