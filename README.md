# GitHub SNI Bypass (ciadpi) — Magisk 模块 v1.6.1

作者：Delete&

在手机本地跑 [byedpi/ciadpi](https://github.com/hufrea/byedpi)，用 TLS 记录分片绕过针对 `github.com` 的 SNI 阻断；同时用自己的 hosts 表解 DNS 污染。全程不占 VPN 槽、不做 MITM、不装证书。

## 它现在做什么

- **只管 GitHub 的流量**。iptables 只把 15 个 GitHub 网段（`config.conf` 的 `GH_CIDRS`）的出站 TCP 443 重定向到本地代理，其他网站的 443 完全不碰。
- **TLS 分片过阻断**。策略 `-r 1+s:4`，在 ClientHello 的 SNI 位置切出 4 个 TLS 记录，让中间设备拼不出完整 SNI。
- **hosts 自己写自己挂**。开机把钉定写进 `/data/adb/ghsni-hosts`，bind mount 到 `/system/etc/hosts`，写后 `chcon u:object_r:system_file:s0`。**不向 AdGuardHome 写任何东西，不依赖任何其他模块**。
- **hosts 表自动更新**。每 6 小时拉 `https://raw.hellogithub.com/hosts`（GitHub520 项目发布的实时表），补齐 `api` / `codeload` / `*.githubassets.com` 等主域；自己的钉定优先，同域名不重复写入。
- **`github.com` 的 IP 不盲信**。采纳前做两次 TLS 建连（间隔 3 秒），之后按自适应节奏复检：正常 1 小时一次，出现失败就收紧到 5 分钟；不通过就按 `GH520_GH_FALLBACK` 顺序换，失败过的 IP 进 `/data/adb/ghsni-520-bad`，24 小时内直接跳过。
- **表外的 GitHub IP 也管**。自动表里 release 附件（S3）、`github.blog`、pipelines、fastly CDN 这些域名指向的 IP 不在那 15 个网段里，光靠静态规则等于裸连。`sync` 时把 hosts 里出现、但不在 `GH_CIDRS` 里的 GitHub 域名 IP 自动补成 `/32` 重定向规则（上限 `DYN_MAX=24` 条），hosts 一变就同步，下次重写时按新表增删。
- **哨兵自愈**。进程或规则丢了自动拉起；探测连续失败自动换节点（见下一节）。
- **两个附带工具**。`gist.sh` 走 API 读写 gist（网页被按 SNI 阻断，打不开）；`clean.sh` 在模块目录被手动删掉后负责收尾。

## 原理

1. `ciadpi` 监听 `127.0.0.1:1081`（透明代理模式 `-E`）；
2. `iptables -t nat` 只把 `GH_CIDRS` 里的出站 TCP 443 重定向过来（15 条静态规则），`uid 0` 提前 RETURN，防止代理自己的上游连接死循环；静态网段管不到的 GitHub IP 由动态 `/32` 规则补齐；
3. ciadpi 拆 TLS 记录，走原本线路发出去；
4. hosts 先于 DNS 生效，把 `github.com` / `raw` / `api` / `codeload` / `avatars` / `objects` 等钉到实测可用的 IP；
5. `dns-sync.sh` 负责组装 hosts 并挂载，`gh520.sh` 负责拉取与校验自动表；
6. `sentinel.sh` 定时看住上面所有环节。

关键路径：`/data/adb/ghsni-hosts-base`（原始 hosts 备份）、`/data/adb/ghsni-hosts`（工作副本）、`/data/adb/ghsni-pins`（运行时钉定）、`/data/adb/ghsni-pins-520`（自动表条目）、`/data/adb/ghsni-520-bad`（坏 IP 记录）、`/data/adb/ghsni-probe`（探测缓存与退避）、`/data/adb/ghsni.log`（日志）。

## 哨兵

`sentinel.sh` 里有三个节奏，别混在一起看：

**巡检，每 60 秒一片（分片睡眠的每一片都查一次）**

- 代理进程（`pidof ciadpi`）或 443 规则没了 → 立刻重跑 `service.sh` 拉起，不受探测间隔影响。规则检查是 15 个网段**逐条 `-C` 校验**，丢一半也会被抓到；
- 重拉带冷却 `ST_REVIVE_COOLDOWN`（默认 120 秒），服务起不来时不会每分钟反复重拉；被互斥锁挡住（`exit 3`）时只记一行日志，等另一个实例自己起；
- v1.5.4 之前这一步只在整轮探测之后做，默认 `ST_INTERVAL=3600` 意味着进程挂了最长一小时才被发现（实测杀进程后 200 秒没有任何动作）。

**探测循环，每 `ST_INTERVAL` 秒（默认 3600）**

- 整轮结束前再核对一次代理与规则（和上面的巡检同一套检查，防漏）；
- 以 `uid 2000` 请求 35KB 的 `LICENSE`，算 KB/s；响应码异常**或**速率低于 `ST_MIN_KBPS`（默认 10）都记一次失败；主目标不通时用 `ST_URL2`（默认 `https://api.github.com/`）兜一层，该轮跳过速率判定；
- **失败按类型分开处置（v1.5.5）**：`000` + ≤1.2 秒判「握手秒断」（按名字精确阻断的特征，换节点治不好，首次只排 60 秒补偿测、连续两次才进 300 秒冷却）；2.5~4.2 秒判「链路限速」（120 秒冷却）；≥7.5 秒判「超时/黑洞」（300 秒冷却）；其余 `000` 才按普通失败累计。以前这三类混在一起，攒够 3 次就去换节点，白换还多打一轮请求；
- 连续两轮 `rotate.sh auto` 都失败、或距上次候选发现超过 `ST_DISCOVER_AGE`（默认 6 小时），会跑一次 `rotate.sh discover`：按 `ST_POOL_SEEDS` 逐个低密度探测（间隔 `ST_DISCOVER_GAP` 默认 3 秒），可用 IP 落进 `/data/adb/ghsni-pool`，下次启动自动并进候选；种子不在 `GH_CIDRS` 里时先补一条 `/32` 再测、测完撤掉，保证测到的是「过代理」的结果而不是裸连（v1.5.6）；探测目标是真实文件 `ST_URL`、**只认 200**（根路径 301 不算可用）；坏名单只收「≤1.5 秒的干净秒断」，限速 / 超时只是这一轮不行，不会永久拉黑；跑完自己写 `/data/adb/ghsni-disc-at`，避免哨兵紧接着再跑一遍；
- 兜底连续 `ST_VIAFB_MAX` 轮（默认 3）都是 api 撑着 → 单独给 `raw` 重选钉定（`rotate.sh reprobe`），不让 api 的假象把死掉的 raw 盖住；
- 连续 `ST_FAILS` 次（默认 3）失败 → **先重拉一次代理**（`GHSNI_FAST=1 sh service.sh`），专治进程在、规则在、转发卡死；重拉后还失败才 `rotate.sh auto` 换节点，10 秒后复测；未到阈值才做 30/120 秒退避；
- 成功时顺带跑一次 `gh520.sh maybe`，判断自动表要不要刷新。

**校验 tick，自适应间隔（正常 `ST_PINCHECK_EVERY_OK` 默认 3600 秒即 1 小时，失败后收紧到 `ST_PINCHECK_EVERY` 默认 300 秒即 5 分钟；开机 45 秒先跑一次）**

- 先查 hosts：bind 还在不在、标记还在不在，不在就重写重挂。`rotate.sh verify` 用的是 `--resolve`、绕过了 hosts，所以这一步必须单独做；
- `rotate.sh verify light`：只做走代理的端到端判定（3 次 curl），不通就换。手动跑 `verify`（不带 `light`）仍是两层校验。**判死改为 3 次里过 2 次**：第一次就过只花 1 次请求，第一次不过才补测两次，两次都过也算活。单次 3 秒 RST 不再当成死节点。
- `gh520.sh check`：复检 hosts 里 `github.com` 的 IP 还活不活，不活就切候选并重写 hosts；
- 重写完顺手 `dyn_apply`，让动态 `/32` 规则跟着新的 hosts 增删（`GH520=0` 时也会跑）；
- 顺带 `log_rotate`：日志超过 `LOG_MAX`（默认 200KB）就截到最近 400 行。

把 `ST_PINCHECK_EVERY_OK` 和 `ST_PINCHECK_EVERY` 都设 0 就退回旧行为（两项校验跟着探测走）。

单实例，pid 在 `/data/local/tmp/ghsni-st.pid`，日志带 `[st]` 前缀。想快速验证就把 `ST_INTERVAL` 改 300。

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

`module.prop` 的 `updateJson` 指向本仓库 `main` 分支的 `update.json`；发新版改 `version` / `versionCode`（必须递增）与 `zipUrl`，并在 Releases 里挂上对应 zip，Magisk App 的模块页就会提示更新。

## 配置

编辑 `/data/adb/modules/github-sni-bypass/config.conf`：

- `ARGS`：ciadpi 参数，默认 `-r 1+s:4`（稳）。更激进可试 `-s 1+s -f 1+s -t 8`（略快，但高频使用更容易触发临时限速）。
- `ST_ARG_AUTO` / `ST_ARG_AUTO_SPEC` / `ST_ARG_AUTO_MODE` / `ST_ARG_AUTO_T` / `ST_ARG_AUTO_CACHE`：握手参数自适应（v1.5.10）。打开后 `service.sh` 会给 `ARGS` 追加 ciadpi 自带的 `-A t,r,s,n -L 2 -T 5 -u 3600`：检测到 torst / redirect / ssl_err 时就地换 desync 参数（`-s` / `-f` / `-o` 轮着试），试出来的参数按 IP 缓存 1 小时。默认打开；自动试参会多发几个探测请求，不确定时改 `0`。
- `GH_CIDRS`：需要重定向的网段，默认 15 段。自动表里若出现不属于这 15 段的 IP，那条域名就用不上模块的分片。
- `PIN_LIST`：初始钉定表。首次启动生成 `/data/adb/ghsni-pins` 后以状态文件为准；改了想生效先删状态文件。
- `HOSTS_PIN`：1 = 接管 hosts；0 = 不写 hosts，只靠分片。
- `GH520` / `GH520_URL` / `GH520_MAX_AGE` / `GH520_GH_FALLBACK`：自动表开关、数据源、刷新间隔（默认 21600 秒）、`github.com` 兜底候选。`GH520=0` 关掉自动表，不影响 `PIN_LIST`。
- `DYN_RULES` / `DYN_MAX` / `DYN_SUFFIX`：动态 `/32` 规则开关（默认 1）、条数上限（默认 24）、只对这些域名后缀生效（默认 `github githubusercontent githubassets ghcr.io`）。关掉就只保留 15 条静态网段。
- `ST_INTERVAL` / `ST_FAILS` / `ST_URL` / `ST_URL2`：探测间隔、失败阈值、探测目标、兜底目标。
- `ST_MIN_KBPS` / `ST_PINCHECK` / `ST_PINCHECK_EVERY_OK` / `ST_PINCHECK_EVERY` / `VERIFY_CACHE_TTL`：速率下限（0 = 关闭）、钉定自检开关、正常时的校验间隔（默认 3600 秒）、失败后的校验间隔（默认 300 秒，两项都设 0 = 跟着探测走）、verify 结论复用时长（默认 600 秒，只对手动连续调用有意义）。
- `ST_REVIVE_COOLDOWN`：进程/规则巡检发现缺失后，两次重拉之间的最短间隔（默认 120 秒，0 = 不冷却）。
- `ST_FASTLY_IPS`：只允许钉到 `raw` 域的 IP（默认 `151.101.16.133`）。这批 IP 不参与三域分散，避免 `raw` 通了就把 `avatars` / `objects` 也算通。v1.5.6 起 `151.101.*` 整段默认按 Fastly 处理（候选池里发现的 `151.101.48` / `151.101.112` 同样只钉 `raw`），这个名单只用来补充「不在该段、但同样只适合 raw」的 IP。
- `ST_FASTLY_RAWCANDS` / `ST_FASTLY_TRY_MAX`：raw 专用 Fastly 后备（v1.5.11）。`185.199.108~111.133` 是唯一四个可用地址（实测换尾数一律秒断），四个同时进限速就无从切换；这里默认列 12 个 `151.101.*.133`（2026-11-29 实测全部返真实文件 200），只在 185.199 全灭且非限速态时才启用，一次最多试 `ST_FASTLY_TRY_MAX` 个（默认 4），命中只改 `raw` 一条，`avatars` / `objects` 保持原钉不动。
- `ST_DISCOVER` / `ST_DISCOVER_AGE`：候选池动态发现开关（默认 1）、最短发现间隔（默认 21600 秒 = 6 小时）。
- `ST_POOL_SEEDS` / `ST_POOL_MAX` / `ST_DISCOVER_GAP`：发现用的种子 IP（每个只打一次真实文件端到端、只认 200）、池里最多保留几个发现来的候选（默认 3）、种子之间的间隔秒数（默认 3，调小会更容易触发限速）。探测目标复用 `ST_URL`。
- `ST_VIAFB_MAX`：兜底连续多少轮就单独给 `raw` 重选钉定，默认 3，设 0 关闭。
- `LOG_MAX`：日志上限，默认 204800 字节。超了截到最近 400 行。

改完重启模块或重启手机。

## 操作

```sh
# 状态（对应 Magisk App 里模块的“操作”按钮）
adb shell su -c "sh /data/adb/modules/github-sni-bypass/action.sh"

# 节点被封时自动挑一个能用的并重写钉定
adb shell su -c "sh /data/adb/modules/github-sni-bypass/rotate.sh auto"
adb shell su -c "sh /data/adb/modules/github-sni-bypass/rotate.sh test"
adb shell su -c "sh /data/adb/modules/github-sni-bypass/rotate.sh verify"
adb shell su -c "sh /data/adb/modules/github-sni-bypass/rotate.sh set raw.githubusercontent.com 185.199.109.133"

# 自动表：立即拉 / 看内容 / 只校验 github.com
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
- 探测用的是 `su 2000 -c`，这是 Magisk 的语法；KernelSU / APatch 下大概率失效。
- 没有 IPv6 处理，也没法排除单个应用（全局生效）。

## 测试（热加载）

改完脚本不用重启手机，PC 侧一条命令跑完整套：

```
& "C:\Users\83845\ghsni-hotload\hotload.ps1"
```

无参时按顺序做：选源（源码优先，没有再退到目录里最新的 zip）→ 推 14 个文件到 `/data/local/tmp/modsrc` → 停哨兵、按需停代理、`cmp` 只替换变化的文件 → 跑 `service.sh` → 体检 → 网络 sweep。中途失败会自动回滚到 `/data/local/tmp/ghsni-backup-*` 并把代理恢复起来。

常用参数：

- `-Src <目录>`：指定源目录
- `-Zip <zip>`：直接测某个包
- `-Rollback`：回滚到上一次热加载前的状态
- `-NoCheck` / `-NoSweep`：跳过体检 / 跳过网络 sweep

网络类请求必须用 `uid 2000` 执行——root 命中 `uid 0 RETURN` 例外，会绕过代理，测出来的是直连。所以 sweep 的调用形式是 `su 2000 -c "sh /data/local/tmp/sweep.sh"`；写成 `su 2000 sh 脚本` 会卡在 su 的 socket 上不动，别用。

sweep 是低频版：每个域 2 次、组间停 5 秒、遇到约 3 秒的 RST 就跳过该域剩下的请求。这条链路对请求密度敏感，短时间连打十几次会把 `185.199.109~111` 打进限速态（表现是整段约 3 秒后断开，冷却 3~5 分钟才恢复），所以连打不能当稳定性测试用。

判读方式：`SUB ok=2/2` 正常；`code=000 t≈3.06s` 是限速态，不等于节点坏；汇总里的 `限速态标记=1` 说明本轮出现过限速，重测前先等几分钟。

另有三个脚本专门补「故障路径」，热加载不会自动跑它们：

- `sentinel-unit.sh`：从生产 `sentinel.sh` / `rotate.sh` / `dns-sync.sh` / `service.sh` / `hosts-conf.sh` 里抽出函数和代码块做单元测试（115 项），覆盖自适应钉定校验（收紧 / 放宽 / 幂等 / `PIN_FAIL=0` 关闭）、轮换失败退避档位 600/1800/3600、长退避不被 180s 冷却截断、失败分类（握手秒断 / 限速 / 超时 / 慢速各自归类）、Fastly 段只钉 raw（含池里发现来的 `151.101.*`，开机分散也认）、握手参数自适应接线、限速冷却逐级加长与封顶、分散尽量不撞（2 个 IP 时 raw 独占、3 个 IP 时三域各不相同、固定域占掉的 IP 也让开、Fastly 分支不预占 raw）、候选池接线与发现判定（真实文件、只认 200、网段覆盖）、raw 专用 Fastly 后备（列表完整且排除实测 000 的地址、命中只改 raw、不铺 spread、坏名单精确跳过、一次只试上限内的几个、限速超时不误记坏名单）、存活判定用真实内容（raw / avatars 必须 200、objects 仍认 301、301 不再让 raw 判活、补测用 `$d` / `$ip` 而不是拿响应码当域名）。只读、不联网、不改模块文件：`su 2000 -c "sh /data/local/tmp/sentinel-unit.sh /data/local/tmp/modsrc/sentinel.sh /data/local/tmp/modsrc/rotate.sh /data/local/tmp/modsrc/dns-sync.sh /data/local/tmp/modsrc/service.sh /data/local/tmp/modsrc/hosts-conf.sh"`。
- `probe-domains.sh`：候选 × 三个域（raw / avatars / objects）各两轮，验「同一个 IP 对三域都可用」。它自己的探测密度就不低，跑完可能把 `185.199` 段打进限速态，别和 sweep 连着跑。
- `heal-test.sh`：`kill -9` 掉 ciadpi，量哨兵多久拉回来（期望 ≤ 70 秒；200 秒没恢复就说明自愈有问题），再复检规则 / hosts / 连通：`su -c "sh /data/local/tmp/heal-test.sh"`。

## 相关仓库

同作者的另外两个项目，彼此独立、互不依赖，可以只装其中一个：

- `dioedh/github-sni-bypass-pc` — 同一套思路的 Windows 桌面版（PAC 局部代理 + WinDivert 把出站 SYN 反射成入站），不是本模块的依赖，也不共享配置文件；
- `dioedh/coloros-cloud-block` — ColorOS 云控拦截模块，跟 GitHub 加速无关。

## 版本

当前版本 **v1.6.1**（versionCode 43）。历史版本说明见 [Releases](https://github.com/dioedh/github-sni-bypass/releases)。

- v1.6.1：①`sh action.sh update` 检查更新（拉 update.json 比对 versionCode，报「已是最新/有新版本」）；`sh action.sh clean` 清探测缓存与两份坏名单，不影响代理与规则。②520 表抽样实测：每次同步随机抽 6 条打真实请求，24 小时内失败两次的条目才剔除（表剩 ≤12 条时不删），失败逐条写日志。③日志超 200KB 轮转为 `ghsni.log.1`（保留一份，不再截断丢历史）。④候选池坏名单攒到 5 条自动清空，下次发现重新试这些地址。⑤修规则泄漏：探测候选时临时补的 `/32` 用完即撤，启动时按端口统一清理历史残留（实测清掉 6 条，含会劫持非 GitHub 流量的 `151.101.*`）。⑥卸载/清理只删「指到本模块端口」的 443 规则，不再误伤用户其它代理模块；`clean.sh` 改为比 inode 才 umount，不会卸掉系统自己的 hosts 挂载点。⑦`github.com` 复检区分限速与节点死：`000 + 3 秒级`只进冷却、不换 IP、不记坏名单；新增主站网段白名单（20.x/140.82.x/4.237.x/192.30.x/143.55.x），拒绝表里混进的非主站 IP。⑧候选探测加速度门槛：`200` 但低于 `ST_MIN_KBPS`（10KB/s）判不可用（实测 `151.101.112.133` 返 200 却耗 20 秒）。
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

Magisk 里删除模块即可，`uninstall.sh` 会：停哨兵、杀 ciadpi、删 iptables 规则、解除 hosts bind、清所有状态文件（含自动表与坏 IP 记录）与日志。
