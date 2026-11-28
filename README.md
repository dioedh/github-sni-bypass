# GitHub SNI Bypass (ciadpi) — Magisk 模块 v1.4.8

作者：Delete&

在手机本地跑 [byedpi/ciadpi](https://github.com/hufrea/byedpi)，用 TLS 记录分片绕过针对 `github.com` 的 SNI 阻断；同时用自己的 hosts 表解 DNS 污染。全程不占 VPN 槽、不做 MITM、不装证书。

## 它现在做什么

- **只管 GitHub 的流量**。iptables 只把 15 个 GitHub 网段（`config.conf` 的 `GH_CIDRS`）的出站 TCP 443 重定向到本地代理，其他网站的 443 完全不碰（v1.3.5 起）。
- **TLS 分片过阻断**。策略 `-r 1+s:4`，在 ClientHello 的 SNI 位置切出 4 个 TLS 记录，让中间设备拼不出完整 SNI。
- **hosts 自己写自己挂**。开机把钉定写进 `/data/adb/ghsni-hosts`，bind mount 到 `/system/etc/hosts`，写后 `chcon u:object_r:system_file:s0`。**不向 AdGuardHome 写任何东西，不依赖任何其他模块**（v1.3.4 / v1.4.0）。
- **hosts 表自动更新**。每 6 小时拉 `https://raw.hellogithub.com/hosts`（GitHub520 项目发布的实时表），补齐 `api` / `codeload` / `*.githubassets.com` 等主域；自己的钉定优先，同域名不重复写入（v1.4.2）。
- **`github.com` 的 IP 不盲信**。采纳前做两次 TLS 建连（间隔 3 秒），之后每 15 分钟复检一次；不通过就按 `GH520_GH_FALLBACK` 顺序换，失败过的 IP 进 `/data/adb/ghsni-520-bad`，24 小时内直接跳过。
- **表外的 GitHub IP 也管**。自动表里 release 附件（S3）、`github.blog`、pipelines、fastly CDN 这些域名指向的 IP 不在那 15 个网段里，光靠静态规则等于裸连。`sync` 时把 hosts 里出现、但不在 `GH_CIDRS` 里的 GitHub 域名 IP 自动补成 `/32` 重定向规则（上限 `DYN_MAX=24` 条），hosts 一变就同步，下次重写时按新表增删（v1.4.3）。
- **哨兵自愈**。进程或规则丢了自动拉起；探测连续失败自动换节点（见下一节）。
- **两个附带工具**。`gist.sh` 走 API 读写 gist（网页被按 SNI 阻断，打不开）；`clean.sh` 在模块目录被手动删掉后负责收尾。

## 原理

1. `ciadpi` 监听 `127.0.0.1:1081`（透明代理模式 `-E`）；
2. `iptables -t nat` 只把 `GH_CIDRS` 里的出站 TCP 443 重定向过来（15 条静态规则），`uid 0` 提前 RETURN，防止代理自己的上游连接死循环；静态网段管不到的 GitHub IP 由动态 `/32` 规则补齐（v1.4.3）；
3. ciadpi 拆 TLS 记录，走原本线路发出去；
4. hosts 先于 DNS 生效，把 `github.com` / `raw` / `api` / `codeload` / `avatars` / `objects` 等钉到实测可用的 IP；
5. `dns-sync.sh` 负责组装 hosts 并挂载，`gh520.sh` 负责拉取与校验自动表；
6. `sentinel.sh` 定时看住上面所有环节。

关键路径：`/data/adb/ghsni-hosts-base`（原始 hosts 备份）、`/data/adb/ghsni-hosts`（工作副本）、`/data/adb/ghsni-pins`（运行时钉定）、`/data/adb/ghsni-pins-520`（自动表条目）、`/data/adb/ghsni-520-bad`（坏 IP 记录）、`/data/adb/ghsni-probe`（探测缓存与退避）、`/data/adb/ghsni.log`（日志）。

## 哨兵

`sentinel.sh` 里有两个节奏，别混在一起看：

**探测循环，每 `ST_INTERVAL` 秒（默认 3600）**

- 代理进程或 443 规则丢了 → 重跑 `service.sh` 拉起。规则检查是 15 个网段**逐条 `-C` 校验**，丢一半也会被抓到（v1.4.5）；
- 以 `uid 2000` 请求 35KB 的 `LICENSE`，算 KB/s；响应码异常**或**速率低于 `ST_MIN_KBPS`（默认 10）都记一次失败；主目标不通时用 `ST_URL2`（默认 `https://api.github.com/`）兜一层，该轮跳过速率判定（v1.4.5）；
- 兜底连续 `ST_VIAFB_MAX` 轮（默认 3）都是 api 撑着 → 单独给 `raw` 重选钉定（`rotate.sh reprobe`），不让 api 的假象把死掉的 raw 盖住（v1.4.7）；
- 连续 `ST_FAILS` 次（默认 3）失败 → **先重拉一次代理**（`GHSNI_FAST=1 sh service.sh`），专治进程在、规则在、转发卡死；重拉后还失败才 `rotate.sh auto` 换节点，10 秒后复测；未到阈值才做 30/120 秒退避（v1.4.7）；
- 成功时顺带跑一次 `gh520.sh maybe`，判断自动表要不要刷新。

**校验 tick，每 `ST_PINCHECK_EVERY` 秒（默认 900，即 15 分钟；开机 45 秒先跑一次）**

- 先查 hosts：bind 还在不在、标记还在不在，不在就重写重挂（v1.4.5）。`rotate.sh verify` 用的是 `--resolve`、绕过了 hosts，所以这一步必须单独做；
- `rotate.sh verify light`：只做走代理的端到端判定（3 次 curl），不通就换。手动跑 `verify`（不带 `light`）仍是两层校验。**判死改为 3 次里过 2 次**：第一次就过只花 1 次请求，第一次不过才补测两次，两次都过也算活（v1.4.6）。单次 3 秒 RST 不再当成死节点。
- `gh520.sh check`：复检 hosts 里 `github.com` 的 IP 还活不活，不活就切候选并重写 hosts；
- 重写完顺手 `dyn_apply`，让动态 `/32` 规则跟着新的 hosts 增删（`GH520=0` 时也会跑，v1.4.7）；
- 顺带 `log_rotate`：日志超过 `LOG_MAX`（默认 200KB）就截到最近 400 行。

把 `ST_PINCHECK_EVERY` 设 0 就退回旧行为（两项校验跟着探测走，即 1 小时一次）。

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
adb push github-sni-bypass-v1.4.2.zip /data/local/tmp/
adb shell su -c "magisk --install-module /data/local/tmp/github-sni-bypass-v1.4.2.zip"
# 或 Magisk App → 模块 → 从本地安装，选该 zip
```

安装后重启生效（模块在开机 `sys.boot_completed` 后启动）。

## 更新

`module.prop` 的 `updateJson` 指向本仓库 `main` 分支的 `update.json`；发新版改 `version` / `versionCode`（必须递增）与 `zipUrl`，并在 Releases 里挂上对应 zip，Magisk App 的模块页就会提示更新。

## 配置

编辑 `/data/adb/modules/github-sni-bypass/config.conf`：

- `ARGS`：ciadpi 参数，默认 `-r 1+s:4`（稳）。更激进可试 `-s 1+s -f 1+s -t 8`（略快，但高频使用更容易触发临时限速）。
- `GH_CIDRS`：需要重定向的网段，默认 15 段。自动表里若出现不属于这 15 段的 IP，那条域名就用不上模块的分片。
- `PIN_LIST`：初始钉定表。首次启动生成 `/data/adb/ghsni-pins` 后以状态文件为准；改了想生效先删状态文件。
- `HOSTS_PIN`：1 = 接管 hosts；0 = 不写 hosts，只靠分片。
- `GH520` / `GH520_URL` / `GH520_MAX_AGE` / `GH520_GH_FALLBACK`：自动表开关、数据源、刷新间隔（默认 21600 秒）、`github.com` 兜底候选。`GH520=0` 关掉自动表，不影响 `PIN_LIST`。
- `DYN_RULES` / `DYN_MAX` / `DYN_SUFFIX`：动态 `/32` 规则开关（默认 1）、条数上限（默认 24）、只对这些域名后缀生效（默认 `github githubusercontent githubassets ghcr.io`）。关掉就只保留 15 条静态网段。
- `ST_INTERVAL` / `ST_FAILS` / `ST_URL` / `ST_URL2`：探测间隔、失败阈值、探测目标、兜底目标（v1.4.5）。
- `ST_MIN_KBPS` / `ST_PINCHECK` / `ST_PINCHECK_EVERY` / `VERIFY_CACHE_TTL`：速率下限（0 = 关闭）、钉定自检开关、校验 tick 间隔（默认 900 秒，0 = 退回跟着探测走）、verify 结论复用时长（默认 600 秒，只对手动连续调用有意义）。
- `ST_VIAFB_MAX`：兜底连续多少轮就单独给 `raw` 重选钉定，默认 3，设 0 关闭（v1.4.7）。
- `LOG_MAX`：日志上限，默认 204800 字节（v1.4.5）。超了截到最近 400 行。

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
- 候选地址只有 `185.199.109 / 110 / 111 / 108` 四个（按本机实测的稳定性排序），`185.199.112.133` 实测一触即断，已从候选里去掉（v1.4.6）。
- 改完 `config.conf`（含哨兵参数）需重启模块或重启手机才生效。
- **别用 `rm -rf /data/adb/modules/github-sni-bypass` 卸载**：那样 `uninstall.sh` 不执行，进程和 iptables 规则会留下。真发生了就跑 `clean.sh`，再重启。
- **别手动改 `/system/etc/hosts`**：v1.3.4 起它是 bind mount，文件级覆盖，重启后被重写。要加条目写进 `/data/adb/ghsni-hosts-base`，或把 `HOSTS_PIN` 设 0。
- 探测用的是 `su 2000 -c`，这是 Magisk 的语法；KernelSU / APatch 下大概率失效。
- 没有 IPv6 处理，也没法排除单个应用（全局生效）。

## 版本

- v1.2：DNS 钉定修正（按候选 IP 逐个删除再 add，避免重复堆积）
- v1.3：新增哨兵，自动修复进程/规则丢失、连续失败自动换节点
- v1.3.1：README 补充 gist 拦截、换网络校验、改配置需重启三条；无功能变更
- v1.3.2：加 Magisk 自动更新源（update.json / updateJson）、独立清理脚本 clean.sh、GPL-3.0 许可证与 build.sh；无功能变更
- v1.3.3：哨兵探测改为下载+计时（`ST_MIN_KBPS`，限速也告警）、新增 `rotate.sh verify` 钉定节点存活校验
- v1.3.4：DNS 钉定改为模块自持（hosts bind mount + `/data/adb/ghsni-pins`），不再往 AdGuardHome 写任何东西；新增 `gist.sh`
- v1.3.5：443 重定向从「全量接管」改为「只接管 GitHub 的 IP 网段」（`GH_CIDRS`）。全量会把所有网站的 TLS 握手拆碎，表现为「只有 GitHub 能开」
- v1.3.7：探测节流（`cache_ok`）与 30/60/120 秒指数退避；四个候选同时 000 且耗时卡 3 秒时判为链路限速、不覆盖钉定
- v1.3.8：删掉 AdGuardHome 重写方案的残留代码
- v1.3.9：修「连续失败永远不换节点」（退避把 rotate 拦掉）与 `rotate.sh test` 伪写 `cache_ok`
- v1.3.10：修退避被 `sleep ST_INTERVAL` 吞掉的问题
- v1.4.0：修掉 hosts 钉定一直没生效的真因——bind mount 后 SELinux 标签是 `adb_data_file`，普通进程被拒读，补 `chcon system_file` 后当场生效；同时删除基于误诊的 AdGuardHome 判断
- v1.4.1：自动表雏形（内置快照方案，随后被否决）
- v1.4.2：自动表改为 `https://raw.hellogithub.com/hosts`，每 6 小时拉一次；`github.com` 交给自动表并加双次 TLS 校验、每小时复检、坏 IP 24 小时记忆
- v1.4.3：补齐两个薄弱点。①自动表里不在 15 个静态网段的 GitHub IP（S3 附件、`github.blog`、pipelines、fastly）自动补成 `/32` 重定向规则，hosts 一变就同步，按新表增删；②`github.com` 复检与钉定校验从 1 小时缩到 15 分钟（独立 tick，探测仍按 `ST_INTERVAL`）
- v1.4.4：修动态规则的增删判定。v1.4.3 里 `want` 是换行分隔，`case` 的 `" ip "` 匹配不到换行边界，导致每轮 tick 把动态规则全删再全补——规则数不变但日志一直报「新增 9 条」，中间有毫秒级空窗。改成空格分隔后重复调用完全静默，只有真变化才增删（实测：手动删一条，apply 只补回那 1 条）
- v1.4.5：把「自愈」补成真的会自愈。①哨兵的规则检查从「有没有任意一条 443 规则」改成 15 个网段逐条 `-C` 校验，丢一半也能发现；②tick 里加 hosts 挂载与标记检查（`rotate.sh verify` 走 `--resolve` 绕过了 hosts，挂载掉了它也是全绿）；③`DYN_RULES=0` / `HOSTS_PIN=0` 时把已加的动态 `/32` 规则撤掉，不再只「以后不加」；④`DYN_MAX` 截断时写日志告警；⑤日志超过 `LOG_MAX`（默认 200KB）自动截到最近 400 行；⑥主探测目标不通时用 `ST_URL2` 兜底且跳过速率判定；⑦tick 的校验改 `verify light`（只做端到端，curl 次数从 6 降到 3）；⑧卸载与 `clean.sh` 补删 `/data/adb/ghsni-dyn`
- v1.4.6：钉定候选按实测重排。①本机把 `185.199.108~111` 各连打 5 次全通（0.6~1.0s），`185.199.112.133` 0/3 一触即断，候选表去掉 112、顺序改成 109 → 110 → 111 → 108，三个 githubusercontent 域的种子值统一换 `185.199.109.133`；②`verify` / `rotate.sh auto` 的判死从「单次失败」改成「3 次里过 2 次」，避开那种一两分钟就自己恢复的 3 秒 RST 抽风（第一次就过只花 1 次请求）；③所有脚本补 `MODDIR` 兜底，相对路径启动（`cd` 进模块目录再 `sh xxx.sh`）不再报 `Not a directory`
- v1.4.7：把「兜底掩盖故障」「代理卡死无解」这几处补掉。①主目标连续 `ST_VIAFB_MAX`（默认 3）轮都靠 `api.github.com` 兜底通过时，单独给 `raw` 重选钉定（`rotate.sh reprobe`），不再让 api 的假象把死掉的 raw 钉定永远盖住；②连续失败到阈值时**先重拉一次代理**（`GHSNI_FAST=1 sh service.sh`）再判，专治 ciadpi 进程在、规则在、但转发卡死的情况，重启后还失败才换节点；③开机清掉 `/data/adb/ghsni-probe`，重启前那份「钉定全部可用」的结论不再被首轮 tick 复用（原来会把刚开机最该验的一次跳过）；④三个 githubusercontent 域**分散到不同 IP**（首选 + 其余可用节点轮着分），不再一锅端；⑤动态 `/32` 同步挪出 `GH520` 判断，`GH520=0` 时丢了也能补；⑥单实例守卫改成等两秒再确认，避开「旧进程正在退」时新实例直接退出的竞态；⑦限速判定不再看 TCP 是否连通，只看 http 与耗时——实测遇到「tcp 连得上、http 全 000 卡 3 秒」的限速期，旧判据会让限速判定失效，白白换节点还清掉缓存
- v1.4.8：修上一轮留下的三处。①`restarted` 只在「重拉后还失败」时复位，重拉就恢复的话标记会一直是 1，下次真卡死时跳过重拉直接去换节点——现在只要当轮通了（含 api 兜底通）就复位；②哨兵探测成功改记 `probe_ok`，不再占用 verify 的 `cache_ok`——探测只测 raw 一个域，被它当「钉定全部可用」会让 `verify light` 长期命中缓存、三个钉定一个都不验；③新增 `HOSTS_SPREAD`（默认 1），开机写 hosts 时也做一次分散，重启后不再退回「几个域压同一个 IP」；④`state_init` 在 `PIN_LIST` 为空时直接跳过修剪——config 没读到（MODDIR 指错、文件损坏）时白名单是空的，旧逻辑会把整张钉定表清成 0 条；另外兜底目标超时从 20 秒缩到 10 秒、日志轮转换到循环开头（`ST_PINCHECK_EVERY=0` 时也不会无限长）、`pincheck` 的多行结论逐行带时间戳
- v1.4.9：`service.sh` 加互斥锁（`/data/local/tmp/ghsni-svc.lock`）。它开头会「杀掉所有 ciadpi 再启动」，两个实例撞车时先起的被后来的杀掉、后来的又抢不到端口，结果两头空——日志里就是一条 `ERROR ciadpi 启动失败` 加几秒没代理。现在第二个实例看到锁里有活着的 `service.sh` 就直接退出；锁里的 pid 已死（残留锁）则照常接管。启动失败的日志也补上了可能原因（端口被占 / 二进制不可执行）
- v1.5.0：修 v1.4.9 互斥锁留下的两处。①`service.sh` 被锁挡住时从 `exit 0` 改成 `exit 3`，调用方能分辨「跳过」和「干完了」；②哨兵重拉代理时同步执行并看返回值——拿到 3 就记「被互斥锁挡住」、保留失败计数、不进 `restarted`，不再把「被跳过」当成「重拉完成」然后下次直接去换节点；③`uninstall.sh` 与 `clean.sh` 补删 `ghsni-svc.lock`，卸载不留残锁
- v1.5.1：修 v1.5.0 留下的两个细节。①`service.sh` 抢锁从「先看文件再写文件」改成「`mkdir` 建目录」——`mkdir` 是原子的，两个实例同时启动不会都看到「没锁」（实测 20 个并发 3 轮：抢到 1 个、被挡 19 个；旧写法同样场景没复现出双实例，属毫秒级理论缝隙，现在彻底堵掉）；②`write_hosts` 以前每次都是「先 umount 再 bind」，中间几毫秒 `/system/etc/hosts` 会退回系统原始文件、钉定短暂失效——现在只要挂载点仍绑着自己的文件就只就地改写内容（同一个 inode，改完立刻生效），；③`hosts_mounted` 原来是「/proc/mounts 里有没有 /system/etc/hosts」，本机这个路径本身就是个 f2fs 挂载点（`/dev/block/dm-NN`），判定永远为真——改成比 inode（挂载点上的文件与 `$WORK` 同一个 inode 才算我们自己挂的），`uninstall.sh` 同理，不再误卸系统自带的挂载点；④顺手把历史版本「卸一层挂一层」叠出来的多层 bind 压回一层（每层都指向同一个 inode，卸掉不改变内容）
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
