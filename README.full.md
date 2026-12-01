# GitHub SNI Bypass (ciadpi) — Magisk 模块

作者：Delete&

在手机本地跑 [byedpi/ciadpi](https://github.com/hufrea/byedpi)，用 TLS 记录分片绕过针对 `github.com` 的 SNI 阻断；同时用自己的 hosts 表解 DNS 污染。全程不占 VPN 槽、不做 MITM、不装证书。

一句话概括能力：**只接管 GitHub 自己的 IP，做分片 + 钉定 + 自动轮换 + 自检自愈，只改内存不改系统分区，卸载即还原。**

## 它现在做什么

- **只管 GitHub 的流量**。iptables 只把 15 个 GitHub 网段（`config.conf` 的 `GH_CIDRS`）的出站 TCP 443 重定向到本地代理，其他网站的 443 完全不碰。
- **TLS 分片过阻断**。策略 `-r 1+s:4`，在 ClientHello 的 SNI 位置切出 4 个 TLS 记录，让中间设备拼不出完整 SNI。
- **hosts 自己写自己挂**。开机把钉定写进 `/data/adb/ghsni-hosts`，bind mount 到 `/system/etc/hosts`，写后 `chcon u:object_r:system_file:s0`。
- **hosts 表自动更新**。每 2 小时拉一次加速表，补齐 `api` / `codeload` / `*.githubassets.com` 等主域；自己的钉定优先，同域名不重复写入。数据源是候选池（`GHACC_URLS`）：主源 `raw.hellogithub.com/hosts`（GitHub 加速表），拉不到或内容无效就顺序回落到 `gitlab.com/ineo6/hosts` 的 `next-hosts`（同一项目的 GitLab 镜像），再不行用 `godfather1103/github-hosts` 的第三方表，全挂才保留旧表。后两个的表结构都与主源相同，落表前照样走全量实测过滤。
- **`github.com` 的 IP 不盲信**。采纳前做两次 TLS 建连（间隔 3 秒），之后按自适应节奏复检：正常 1 小时一次，出现失败就收紧到 5 分钟；不通过就按 `GHACC_GH_FALLBACK` 顺序换，失败过的 IP 进 `/data/adb/ghsni-acc-bad`，24 小时内直接跳过。
- **表外的 GitHub IP 也管**。加速表里 release 附件（S3）、`github.blog`、pipelines、fastly CDN 这些域名指向的 IP 不在那 15 个网段里，光靠静态规则等于裸连。`sync` 时把 hosts 里出现、但不在 `GH_CIDRS` 里的 GitHub 域名 IP 自动补成 `/32` 重定向规则（上限 `DYN_MAX=24` 条），hosts 一变就同步，下次重写时按新表增删。
- **切法不是焊死的**。固定的段长和顺序本身就是稳定特征，链路侧按「分片形态」做指纹时换 IP 也没用，所以内置多套切法可轮换，切换前先在临时端口试起一次 ciadpi，起不来就把这条参数拉黑（见「分片切法轮换」）。
- **外发握手改写 MSS**。mangle 表给 GitHub 各网段的外发 SYN 改写 MSS，让第一段更短、握手跨段，值和开关都在配置里（见「MSS clamp」）。
- **哨兵自愈**。进程或规则丢了自动拉起；探测连续失败自动换节点（见下一节）。
- **两个附带工具**。`gist.sh` 走 API 读写 gist（网页被按 SNI 阻断，打不开）；`clean.sh` 在模块目录被手动删掉后负责收尾。

## 原理

1. `ciadpi` 监听 `127.0.0.1:1081`（透明代理模式 `-E`）；
2. `iptables -t nat` 只把 `GH_CIDRS` 里的出站 TCP 443 重定向过来（15 条静态规则），`uid 0` 提前 RETURN，防止代理自己的上游连接死循环；静态网段管不到的 GitHub IP 由动态 `/32` 规则补齐；
3. ciadpi 拆 TLS 记录，走原本线路发出去；
4. hosts 先于 DNS 生效，把 `github.com` / `raw` / `api` / `codeload` / `avatars` / `objects` 等钉到实测可用的 IP；
5. `dns-sync.sh` 负责组装 hosts 并挂载，`gh520.sh` 负责拉取与校验加速表；
6. `sentinel.sh` 定时看住上面所有环节。

关键路径：`/data/adb/ghsni-hosts-base`（原始 hosts 备份）、`/data/adb/ghsni-hosts`（工作副本）、`/data/adb/ghsni-pins`（运行时钉定）、`/data/adb/ghsni-acc`（加速表条目）、`/data/adb/ghsni-acc-bad`（坏 IP 记录）、`/data/adb/ghsni-probe`（探测缓存与退避）、`/data/adb/ghsni.log`（日志）。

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
- 连续两轮 `rotate.sh auto` 都失败、或距上次候选发现超过 `ST_DISCOVER_AGE`（默认 6 小时），会跑一次 `rotate.sh discover`：按 `ST_POOL_SEEDS` 逐个低密度探测（间隔 `ST_DISCOVER_GAP` 默认 3 秒），可用 IP 落进 `/data/adb/ghsni-pool`，下次启动自动并进候选；种子不在 `GH_CIDRS` 里时先补一条 `/32` 再测、测完撤掉，保证测到的是「过代理」的结果而不是裸连（v1.5.6）；探测目标是真实文件 `ST_URL`、**只认 200**（根路径 301 不算可用）；坏名单只收「≤1.5 秒的干净秒断」，限速 / 超时只是这一轮不行，不会永久拉黑；跑完自己写 `/data/adb/ghsni-disc-at`，避免哨兵紧接着再跑一遍；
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

单实例，pid 在 `/data/local/tmp/ghsni-st.pid`，日志带 `[st]` 前缀。想快速验证就把 `ST_INTERVAL` 改 300。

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

- 坏名单：`/data/adb/ghsni-desync` 里的 `bad <名字> <时间戳>`，TTL `ST_DESYNC_BAD_TTL`（默认 86400 秒 = 24 小时）
- 限频：两次自动切换至少隔 `ST_DESYNC_GAP`（默认 600 秒），6 小时内最多切 `ST_DESYNC_MAX`（默认 3 次）。手动 `set` / `next` 不受限频（自己负责）
- 重拉失败会回滚到原切法
- 状态文件：`cur`（当前）、`since`（上次切换）、`sw`（切换时间戳列表，用于限频）、`bad`（坏名单）

**谁去触发**：哨兵。出现「`000` + 2.5~7.4 秒」的限速态、连续 `ST_DESYNC_RST`（默认 2）次 → 换一套切法再测；`rotate.sh auto` 换过 IP 后复测仍不通 → 也换一套。

**实测**：本机 6 套参数 ciadpi 全部接受（`desync.sh test` → `可用 6 个，不可用 0 个`）。

**边界，别指望它**：如果链路是按 IP + 端口丢包（本机实测 `github.com` 四个 IP 全部 8 秒超时、ICMP 通但 443 不通），那分片、切法、MSS 都无效——这种情况下模块能做的只有「识别出来、别瞎换」，等封锁自己退。

## MSS clamp

`service.sh` 在 `iptables -t mangle` 里给 `GH_CIDRS` 的 15 个网段加规则，把**外发 SYN** 的 MSS 改成 `ST_MSS_VAL`（默认 1024）：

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
- `ST_MSS_VAL` 改值（默认 1024，别低于 536），生效后记在 `/data/adb/ghsni-mss-val`；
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
- `GH_CIDRS`：需要重定向的网段，默认 15 段。加速表里若出现不属于这 15 段的 IP，那条域名就用不上模块的分片。
- `PIN_LIST`：初始钉定表。首次启动生成 `/data/adb/ghsni-pins` 后以状态文件为准；改了想生效先删状态文件。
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

- 日志：`/data/adb/ghsni.log`
- 代理在不在：`pidof ciadpi`
- 哨兵在不在：`cat /data/local/tmp/ghsni-st.pid`，再 `kill -0 <pid>`
- 规则在不在：`iptables -t nat -S OUTPUT | grep 443`（15 条静态，可能再加几条动态 `/32`；`/data/adb/ghsni-dyn` 就是动态那批）
- hosts 生效没：`mount | grep /system/etc/hosts`；`ls -lZ /system/etc/hosts` 标签必须是 `system_file`；`cat /system/etc/hosts` 看条目
- 解析到哪：`adb shell ping -c 1 raw.githubusercontent.com`（第一行括号里就是 IP）
- 测内容必须以非 root 身份（root 会绕过重定向）：
  `adb shell su 2000 -c "curl -s -o /dev/null -w '%{http_code}\n' https://api.github.com/"`

## 注意

- **装了 AdGuardHome 模块的，这两项千万别开**：①DNS 设置里的 **IPv6 解析**（本模组的 hosts 只有 IPv4 条目，一开 v6 解析，请求就从 IPv6 路径出去，既不走 GH_CIDRS 也没被钉定，GitHub 直接不通）；②拦截模式的 **强力模式**。两个一开都会造成 GitHub 打不开，不是本模组能修的。
- **别连续快速刷同一个 GitHub 链接几十次**，会触发链路层临时封锁，几分钟自愈。
- GitHub 的前端 IP（20.205.243.166 / 57.155.223.240）会轮流被临时封锁，哨兵会自动换，也可手动 `rotate.sh auto`。
- 模块只接管 TCP 443，QUIC（UDP 443）已被系统 REJECT，无需处理；ssh（22）/ git 协议（9418）不覆盖。
- `gist.github.com` 是按 SNI 单独拦截的，分片无效，页面打不开属正常。
- 换了网络（Wi-Fi 与移动数据互切）后建议跑一次 `rotate.sh test`，钉定的 185.199.x 在不同链路上表现不同。
- 候选地址 `185.199.109 / 110 / 111 / 108` 四个（按本机实测的稳定性排序），外加 `151.101.16.133`（Fastly 段）作为第五候选兜底，只在前面四个都不健康时才会轮到。**Fastly 段只钉 `raw`**：实测它对 `avatars` 一轮 200 一轮 000、`objects` 404/000，所以不参与三域分散，`avatars` / `objects` 只用 `185.199` 段。`185.199.112.133` 实测一触即断，已去掉。
- 改完 `config.conf`（含哨兵参数）需重启模块或重启手机才生效。
- **别用 `rm -rf /data/adb/modules/github-sni-bypass` 卸载**：那样 `uninstall.sh` 不执行，进程和 iptables 规则会留下。真发生了就跑 `clean.sh`，再重启。
- **别手动改 `/system/etc/hosts`**：它是 bind mount，文件级覆盖，重启后被重写。要加条目写进 `/data/adb/ghsni-hosts-base`，或把 `HOSTS_PIN` 设 0。
- 切法轮换和 MSS clamp 都只改「本机发出去的流量形态」。如果链路侧是按 IP + 端口丢包（实测 `github.com` 四 IP 全 8 秒超时、ICMP 通 443 不通），这两项都救不了，只能等封锁自己退。
- 探测用的是 `su 2000 -c`，这是 Magisk 的语法；KernelSU / APatch 下大概率失效。
- 没有 IPv6 处理，也没法排除单个应用（全局生效）。

## 测试（热加载）

改完脚本不用重启手机，PC 侧一条命令跑完整套：

```
& "C:\Users\83845\ghsni-hotload\hotload.ps1"
```

无参时按顺序做：选源（源码优先，没有再退到目录里最新的 zip）→ 推 16 个文件到 `/data/local/tmp/modsrc` → 停哨兵、按需停代理、`cmp` 只替换变化的文件 → 跑 `service.sh` → 体检 → 网络 sweep。中途失败会自动回滚到 `/data/local/tmp/ghsni-backup-*` 并把代理恢复起来。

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

当前版本 **v3.0.1**（versionCode 79）。历史版本说明见 [Releases](https://github.com/dioedh/github-sni-bypass/releases)。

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
