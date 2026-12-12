# GitHub SNI Bypass (ciadpi) — Magisk 模块

作者：Delete&

在手机本地跑 [byedpi/ciadpi](https://github.com/hufrea/byedpi)，用 TLS 记录分片绕过针对 `github.com` 的 SNI 阻断；同时用自己的 hosts 表解 DNS 污染。全程不占 VPN 槽、不做 MITM、不装证书。

一句话概括能力：**只接管 GitHub 自己的 IP，做分片、443 重定向与直连放行、QUIC 拦截、MSS clamp、加速表拉取与探测、动态 /32 规则对齐，规则层定时对账自愈，只改内存不改系统分区，卸载即还原。**

## 它现在做什么

- **只管 GitHub 的流量**。iptables 只把 GitHub 网段（由 `api.github.com/meta` 自动更新）的出站 TCP 443 重定向到本地代理，其他网站的 443 完全不碰。
- **TLS 分片过阻断**。策略 `-r 1+s:4`，在 ClientHello 的 SNI 位置切出 4 个 TLS 记录，让中间设备拼不出完整 SNI。
- **hosts 自己写自己挂**。开机把加速表条目写进 `/data/adb/ghsni/hosts`，bind mount 到 `/system/etc/hosts`，写后 `chcon u:object_r:system_file:s0`。
- **hosts 表自动更新**。每 2 小时拉一次加速表，补齐 `api` / `codeload` / `*.githubassets.com` 等主域。数据源是候选池（`GHACC_URLS`）：主源 `raw.hellogithub.com/hosts`（GitHub 加速表），拉不到或内容无效就顺序回落到 `gitlab.com/ineo6/hosts` 的 `next-hosts`（同一项目的 GitLab 镜像），再不行用 `godfather1103/github-hosts` 的第三方表，全挂才保留旧表。后两个的表结构都与主源相同，落表前照样走全量实测过滤。
- **`github.com` 的 IP 不盲信**。采纳前做两次 TLS 建连（间隔 3 秒），之后按自适应节奏复检：正常 1 小时一次，出现失败就收紧到 5 分钟；不通过就按 `GHACC_GH_FALLBACK` 顺序换，失败过的 IP 进 `/data/adb/ghsni/acc-bad`，24 小时内直接跳过。
- **表外的 GitHub IP 也管**。加速表里 release 附件（S3）、`github.blog`、pipelines、fastly CDN 这些域名指向的 IP 往往不在云端网段里，光靠网段规则等于裸连。`sync` 时把 hosts 里出现、但不在云端网段里的 GitHub 域名 IP 自动补成 `/32` 重定向规则（上限 `DYN_MAX=24` 条），hosts 一变就同步，下次重写时按新表增删。
- **切法不是焊死的**。固定的段长和顺序本身就是稳定特征，链路侧按「分片形态」做指纹时换 IP 也没用，所以内置多套切法可轮换，切换前先在临时端口试起一次 ciadpi，起不来就把这条参数拉黑（见「分片切法轮换」）。
- **外发握手改写 MSS**。mangle 表给 GitHub 各网段的外发 SYN 改写 MSS，让第一段更短、握手跨段，值和开关都在配置里（见「MSS clamp」）。
- **哨兵自愈**。进程或规则丢了自动拉起；探测连续失败进入阈值处置（重拉代理 / 进冷却），并按限速特征轮换切法（见下一节）。
- **两个附带工具**。`gist.sh` 走 API 读写 gist（网页被按 SNI 阻断，打不开）；`clean.sh` 在模块目录被手动删掉后负责收尾。

## 原理

1. `ciadpi` 监听 `127.0.0.1:1081`（透明代理模式 `-E`）；
2. `iptables -t nat` 只把云端网段里的出站 TCP 443 重定向过来（网段条数随 `/meta` 更新），`uid 0` 提前 RETURN，防止代理自己的上游连接死循环；网段管不到的 GitHub IP 由动态 `/32` 规则补齐；
3. ciadpi 拆 TLS 记录，走原本线路发出去；
4. hosts 先于 DNS 生效，把 `github.com` / `raw` / `api` / `codeload` / `avatars` / `objects` 等解析到加速表里实测可用的 IP；
5. `gh520.sh` 负责拉取与校验加速表；
6. `sentinel.sh` 定时看住上面所有环节。

关键路径：运行期状态全部在 `/data/adb/ghsni/` 一个目录里（`/data/adb` 下只有模块目录和它），目录内 `hosts-base`（原始 hosts 备份）、`hosts`（工作副本）、`acc`（加速表条目）、`acc-bad`（坏 IP 记录）、`probe`（探测缓存与退避）、`dyn`（动态规则）、`gh-win`（主站窗口）、`log`（日志）。删目录即清空状态，卸载时自动删。

## 哨兵

`sentinel.sh` 里有两个节奏，别混在一起看：

**巡检，每 60 秒一片（分片睡眠的每一片都查一次）**

- 代理进程（`pidof ciadpi`）或 443 规则没了 → 立刻重跑 `service.sh` 拉起，不受探测间隔影响。规则检查是按网段逐条 `-C` 校验，丢一半也会被抓到；
- 重拉带冷却 `ST_REVIVE_COOLDOWN`（默认 120 秒），服务起不来时不会每分钟反复重拉；被互斥锁挡住（`exit 3`）时只记一行日志，等另一个实例自己起。

**探测循环，每 `ST_INTERVAL` 秒（默认 3600）**

- 整轮结束前再核对一次代理与规则（和上面的巡检同一套检查，防漏）；
- 以 `uid 2000` 请求 35KB 的 `LICENSE`，算 KB/s；响应码异常**或**速率低于 `ST_MIN_KBPS`（默认 10）都记一次失败；主目标不通时用 `ST_URL2`（默认 `https://api.github.com/`）兜一层，该轮跳过速率判定；
- **失败按类型分开处置**：`000` + ≤1.2 秒判「握手秒断」（按名字精确阻断的特征，换节点治不好，首次只排 60 秒补偿测、连续两次才进 300 秒冷却）；2.5~7.4 秒判「链路限速/慢死」（120 秒冷却，连续 `ST_DESYNC_RST` 次还会顺手换一套切法）；≥7.5 秒判「超时/黑洞」（300 秒冷却）；其余 `000` 才按普通失败累计；
- 连续 `ST_FAILS` 次（默认 3）失败 → **先重拉一次代理**（`GHSNI_FAST=1 sh service.sh`），专治进程在、规则在、转发卡死；重拉后仍失败就进冷却，等下一轮（切法轮换由限速特征触发）；未到阈值才做 30/120 秒退避；
- 成功时顺带跑一次 `gh520.sh maybe`，判断加速表要不要刷新。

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
| `sY` | `-s 1+s -Y` | 分片同时丢弃带 SACK 的包 |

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

**谁去触发**：哨兵。出现「`000` + 2.5~7.4 秒」的限速态、连续 `ST_DESYNC_RST`（默认 2）次 → 换一套切法再测。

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

**怎么确认真的生效**：`tcpdump -i any -n 'tcp[tcpflags] & tcp-syn != 0' -v` 抓外发 SYN，看 `options [mss 1024,...]`。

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
| ssh.github.com | ❌ 协议层拦截，22 与 443 端口在多个候选 IP 上都不回 SSH banner；SSH 非 TLS，走不了 HTTPS 反代，克隆请用 `https://` |
| pipelines.actions.githubusercontent.com | ❌ 归 services 组排除：artifact 上传端点，URL 带签名，接管即坏；表内 IP 又属微软共享段 |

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
adb push github-sni-bypass.zip /data/local/tmp/
adb shell su -c "magisk --install-module /data/local/tmp/github-sni-bypass.zip"
# 或 Magisk App → 模块 → 从本地安装，选该 zip
```

安装后重启生效（模块在开机 `sys.boot_completed` 后启动）。

## 更新

**本模块不接 Magisk App 的在线检查更新**（`module.prop` 里没有 `updateJson`，所以模块页不会出现“更新”提示，也不会去拉任何远端 JSON）。要更新就自己到项目主页取：

```
https://github.com/dioedh/github-sni-bypass/releases
```

下载对应版本的 zip，在 Magisk App 里“从本地安装”覆盖即可，原有配置与状态文件（加速表、切法、MSS 值）都会保留。面板里 `sh action.sh update` 只会打印上面这个地址的入口。

## 配置

编辑 `/data/adb/modules/github-sni-bypass/config.conf`：

- `ARGS` / `ARGS_BASE`：ciadpi 参数。`ARGS_BASE`（默认 `-E -i 127.0.0.1`，基础开关）+ `desync.sh tail`（当前切法那段，如 `-r 1+s:4`），所以要改切法请用 `desync.sh`，别直接写死 `ARGS`。
- `ST_DESYNC` / `ST_DESYNC_LIST` / `ST_DESYNC_GAP` / `ST_DESYNC_MAX` / `ST_DESYNC_BAD_TTL`：切法轮换开关（默认 1）、预设表、自动切换最短间隔（默认 600 秒）、6 小时上限（默认 3 次）、坏名单 TTL（默认 86400 秒）。
- `ST_MSS` / `ST_MSS_VAL`：MSS clamp 开关（默认 1）、改写成的值（默认 1024，别低于 536）。
- `ST_QUIC_REJECT`：QUIC（UDP/443）拦截开关（默认 1），浏览器立刻回落 TCP。
- `ST_META` / `ST_META_AGE` / `ST_META_URL` / `ST_META_TO` / `ST_META_SEG_KEYS`：网段自更新开关（默认 1）、刷新周期（默认 6 小时）、目标地址、超时、取哪几段。拿不到时只按加速表 IP 逐条 `/32` 覆盖，模块仍可用，只是覆盖窄。
- `ST_ARG_AUTO` / `ST_ARG_AUTO_SPEC` / `ST_ARG_AUTO_MODE` / `ST_ARG_AUTO_T` / `ST_ARG_AUTO_CACHE`：握手参数自适应。打开后 `service.sh` 会给 `ARGS` 追加 ciadpi 自带的 `-A t,r,s,n -L 2 -T 5 -u 3600`：检测到 torst / redirect / ssl_err 时就地换 desync 参数（`-s` / `-f` / `-o` 轮着试），试出来的参数按 IP 缓存 1 小时。默认打开；自动试参会多发几个探测请求，不确定时改 `0`。
- `ST_WARMUP` / `ST_WARMUP_T`：启动预热开关（默认 1）、后台打一发的超时（默认 8 秒）。
- `GHACC` / `GHACC_URLS` / `GHACC_URL` / `GHACC_MAX_AGE` / `GHACC_GH_FALLBACK` / `GHACC_GH_AVOID`：加速表开关、数据源候选池（空格分隔，按序回落）、单源兼容项、刷新间隔（默认 7200 秒）、`github.com` 兜底候选、主站规避名单。`GHACC=0` 关掉加速表。
- `GHACC_FULL_CHECK` / `GHACC_FCHECK_RETRY` / `GHACC_FCHECK_GAP` / `GHACC_SAMPLE` / `GHACC_SAMPLE_T`：写入前全量实测过滤开关、复测次数 / 间隔、抽样条数与超时（全量关闭时的回退通道）。
- `GHPROXY_JD` / `GHPROXY_JD_IPS` / `GHPROXY_ON` / `GHPROXY_URL`：jsDelivr 与自建反代兜底域名 / 固定 IP 池 / 反代开关与地址。
- `DYN_RULES` / `DYN_MAX` / `DYN_SUFFIX`：动态 `/32` 规则开关（默认 1）、条数上限（默认 24）、只对这些域名后缀生效（默认 `github githubusercontent githubassets ghcr.io`）。
- `ST_INTERVAL` / `ST_FAILS` / `ST_URL` / `ST_URL2`：探测间隔、失败阈值、探测目标、兜底目标。
- `ST_MIN_KBPS`：速率下限（0 = 关闭）。
- `ST_DIRECT_FIRST` / `ST_DIRECT_CACHE` / `ST_DIRECT_MAX`：内容段直连优先开关、直连探测结果缓存秒数、直连可用耗时上限（默认 2.5 秒）。
- `ST_RACE` / `ST_RACE_RATIO` / `ST_RACE_TTL`：直连 / 代理双路测速开关、代理快出比例以上才改走代理、结论按 IP 粘住秒数（设 0 关闭）。
- `ST_GH_WIN_N` / `ST_GH_WIN_FAIL` / `ST_GH_CROSS` / `ST_GH_CROSS_DOMAIN` / `ST_GH_HEAD`：主站窗口观察次数 / 失败阈值、交叉判定开关与对照域、高频巡检用 HEAD 开关。
- `ST_GH_CHECK_EVERY`：主站检查周期（秒），设 0 不单独探。
- `ST_FB` / `ST_FB_EVERY` / `ST_FB_TRY_EVERY`：兜底层自动降级开关、自检周期、direct 态重试拉起最小间隔。
- `ST_ASSET_CANDS` / `ST_ASSET_MIN_KBPS`：githubassets 候选与最低带宽门槛（KB/s）。
- `ST_REVIVE_COOLDOWN`：进程/规则巡检发现缺失后，两次重拉之间的最短间隔（默认 120 秒，0 = 不冷却）。
- `LOG_MAX`：日志上限，默认 204800 字节，超了截到最近 400 行。
- `ST_PRIO`：优先级维护开关。
- `DOM_CORE` / `DOM_ASSET` / `DOM_STATIC` / `DOM_TRACK` / `DOM_BLOCKED`：域名分组，决定某个域探测失败时算不算致命。
- `GIST_TOKEN`：gist 读写 token（只读不需要）。

改完重启模块或重启手机。

## 操作

```sh
# 点模块的「操作」按钮：起本机页面服务并用浏览器打开（唯一 UI 入口）
adb shell su -c "sh /data/adb/modules/github-sni-bypass/action.sh"

# 纯文本状态（诊断用，不开页面）
adb shell su -c "sh /data/adb/modules/github-sni-bypass/action.sh status"

# 分片切法：看全部 / 切下一个 / 指定一套 / 逐套体检
adb shell su -c "sh /data/adb/modules/github-sni-bypass/desync.sh show"
adb shell su -c "sh /data/adb/modules/github-sni-bypass/desync.sh next"
adb shell su -c "sh /data/adb/modules/github-sni-bypass/desync.sh set r2"
adb shell su -c "sh /data/adb/modules/github-sni-bypass/desync.sh test"

# 加速表：立即拉 / 看内容 / 只校验 github.com
adb shell su -c "sh /data/adb/modules/github-sni-bypass/gh520.sh sync"
adb shell su -c "sh /data/adb/modules/github-sni-bypass/gh520.sh show"
adb shell su -c "sh /data/adb/modules/github-sni-bypass/gh520.sh check"

# 兜底层：查看状态 / 恢复代理 / 净空 / 完全还原
adb shell su -c "sh /data/adb/modules/github-sni-bypass/action.sh fb status"
adb shell su -c "sh /data/adb/modules/github-sni-bypass/action.sh fb on"
adb shell su -c "sh /data/adb/modules/github-sni-bypass/action.sh fb off"
adb shell su -c "sh /data/adb/modules/github-sni-bypass/action.sh fb purge"

# 模块目录被手动删除后的兜底清理
adb push clean.sh /data/local/tmp/ && adb shell su -c "sh /data/local/tmp/clean.sh"
```

## 排查

- 日志：`/data/adb/ghsni/log`
- 代理在不在：`pidof ciadpi`
- 哨兵在不在：`cat /data/adb/ghsni/st.pid`，再 `kill -0 <pid>`
- 规则在不在：`iptables -t nat -S OUTPUT | grep 443`（静态网段 + 可能再加几条动态 `/32`；`/data/adb/ghsni/dyn` 就是动态那批）
- hosts 生效没：`mount | grep /system/etc/hosts`；`ls -lZ /system/etc/hosts` 标签必须是 `system_file`；`cat /system/etc/hosts` 看条目
- 解析到哪：`adb shell ping -c 1 raw.githubusercontent.com`（第一行括号里就是 IP）
- 测内容必须以非 root 身份（root 会绕过重定向）：
  `adb shell su 2000 -c "curl -s -o /dev/null -w '%{http_code}\n' https://api.github.com/"`

## 注意

- **装了 AdGuardHome 模块的，这两项千万别开**：①DNS 设置里的 **IPv6 解析**（本模块的 hosts 只有 IPv4 条目，一开 v6 解析，请求就从 IPv6 路径出去，既不走云端网段也没被接管，GitHub 直接不通）；②拦截模式的 **强力模式**。两个一开都会造成 GitHub 打不开，不是本模块能修的。
- **别连续快速刷同一个 GitHub 链接几十次**，会触发链路层临时封锁，几分钟自愈。
- 模块只接管 TCP 443，QUIC（UDP 443）已被系统 REJECT，无需处理；ssh（22）/ git 协议（9418）不覆盖。
- `gist.github.com` 是按 SNI 单独拦截的，分片无效，页面打不开属正常。
- 切法轮换和 MSS clamp 都只改「本机发出去的流量形态」。如果链路侧是按 IP + 端口丢包（实测 `github.com` 四 IP 全 8 秒超时、ICMP 通 443 不通），这两项都救不了，只能等封锁自己退。
- 改完 `config.conf`（含哨兵参数）需重启模块或重启手机才生效。
- **别用 `rm -rf /data/adb/modules/github-sni-bypass` 卸载**：那样 `uninstall.sh` 不执行，进程和 iptables 规则会留下。真发生了就跑 `clean.sh`，再重启。
- **别手动改 `/system/etc/hosts`**：它是 bind mount，文件级覆盖，重启后被重写。要加条目写进 `/data/adb/ghsni/hosts-base`。
- 探测用的是 `su 2000 -c`，这是 Magisk 的语法；KernelSU / APatch 下大概率失效。
- 没有 IPv6 处理，也没法排除单个应用（全局生效）。

## 测试（热加载）

改完脚本不用重启手机，PC 侧一条命令跑完整套：

```
& "C:\Users\83845\ghsni-hotload\hotload.ps1"
```

无参时按顺序做：选源（源码优先，没有再退到目录里最新的 zip）→ 推文件到 `/data/local/tmp/modsrc` → 停哨兵、按需停代理、`cmp` 只替换变化的文件 → 跑 `service.sh` → 体检 → 网络 sweep。中途失败会自动回滚到 `/data/adb/ghsni/backup-*` 并把代理恢复起来。

常用参数：

- `-Src <目录>`：指定源目录
- `-Zip <zip>`：直接测某个包
- `-Rollback`：回滚到上一次热加载前的状态
- `-NoCheck` / `-NoSweep`：跳过体检 / 跳过网络 sweep

网络类请求必须用 `uid 2000` 执行——root 命中 `uid 0 RETURN` 例外，会绕过代理，测出来的是直连。所以 sweep 的调用形式是 `su 2000 -c "sh /data/local/tmp/sweep.sh"`；写成 `su 2000 sh 脚本` 会卡在 su 的 socket 上不动，别用。

sweep 是低频版：每个域 2 次、组间停 5 秒、遇到约 3 秒的 RST 就跳过该域剩下的请求。这条链路对请求密度敏感，短时间连打十几次会把 `185.199.109~111` 打进限速态（表现是整段约 3 秒后断开，冷却 3~5 分钟才恢复），所以连打不能当稳定性测试用。

判读方式：`SUB ok=2/2` 正常；`code=000 t≈3.06s` 是限速态，不等于节点坏；汇总里的 `限速态标记=1` 说明本轮出现过限速，重测前先等几分钟。

另有独立的检测套件，跑在电脑上（PowerShell），不进模块包、热加载也不会执行它：

- `check.ps1`：总入口，按静态段执行并汇总。`-Fast` 只跑静态段，`-SkipLive` / `-SkipWeb` 跳过真机段，`-Keep` 保留设备上的临时目录。
- `check-all.ps1`：静态层 + 动态层（真机运行时）。`-StaticOnly` 只做静态层；`-Serial` 指定设备；`-MaxAge` / `-DomTimeout` / `-SrcTimeout` 调表龄与超时。

跑法：`pwsh -NoProfile -File check.ps1`（电脑本地执行，临时脚本推上去跑完即删）。

## 许可证

GPL-3.0（见 `LICENSE`）。改造后如果要分发，同样得开源。

## 自己打包

```sh
./build.ps1            # 依赖 zip、sha256sum；Termux: pkg install zip coreutils
```

按固定条目顺序把 `module.prop`、各脚本、`bin/ciadpi` 打进 `../github-sni-bypass-<version>.zip` 并打印 sha256。

**不要用 Windows 资源管理器压缩**：不保留 unix 权限位，`bin/ciadpi` 到手机上会变成不可执行，模块直接起不来。

## 卸载

Magisk 里删除模块即可，`uninstall.sh` 会：停哨兵、杀 ciadpi、删 iptables 规则、解除 hosts bind、清所有状态文件（含加速表与坏 IP 记录）与日志。
