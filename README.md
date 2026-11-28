# GitHub SNI Bypass (ciadpi) — Magisk 模块 v1.4.3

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

- 代理进程或 443 规则丢了 → 重跑 `service.sh` 拉起；
- 以 `uid 2000` 请求 35KB 的 `LICENSE`，算 KB/s；响应码异常**或**速率低于 `ST_MIN_KBPS`（默认 10）都记一次失败；
- 连续 `ST_FAILS` 次（默认 3）失败 → `rotate.sh auto` 换节点，10 秒后复测；未到阈值才做 30/120 秒退避；
- 成功时顺带跑一次 `gh520.sh maybe`，判断自动表要不要刷新。

**校验 tick，每 `ST_PINCHECK_EVERY` 秒（默认 900，即 15 分钟；开机 45 秒先跑一次）**

- `rotate.sh verify`：`PIN_LIST` 每一条做裸链 TCP + 走代理的端到端两层校验，不通就换；
- `gh520.sh check`：复检 hosts 里 `github.com` 的 IP 还活不活，不活就切候选并重写 hosts；
- 重写完顺手 `dyn_apply`，让动态 `/32` 规则跟着新的 hosts 增删。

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
- `ST_INTERVAL` / `ST_FAILS` / `ST_URL`：探测间隔、失败阈值、探测目标。
- `ST_MIN_KBPS` / `ST_PINCHECK` / `ST_PINCHECK_EVERY`：速率下限（0 = 关闭）、钉定自检开关、校验 tick 间隔（默认 900 秒，0 = 退回跟着探测走）。

改完重启模块或重启手机。

## 操作

```sh
# 状态（对应 Magisk App 里模块的“操作”按钮）
adb shell su -c "sh /data/adb/modules/github-sni-bypass/action.sh"

# 节点被封时自动挑一个能用的并重写钉定
adb shell su -c "sh /data/adb/modules/github-sni-bypass/rotate.sh auto"
adb shell su -c "sh /data/adb/modules/github-sni-bypass/rotate.sh test"
adb shell su -c "sh /data/adb/modules/github-sni-bypass/rotate.sh verify"
adb shell su -c "sh /data/adb/modules/github-sni-bypass/rotate.sh set raw.githubusercontent.com 185.199.108.133"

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

- **装了 AdGuardHome 模块的，这两项千万别开**：①DNS 设置里的 **IPv6 解析**（本模组的 hosts 只有 IPv4 条目，一开 v6 解析，请求就从 IPv6 路径出去，既不走 GH_CIDRS 也没被钉定，GitHub 直接不通）；拦截模式的 **强力模式**！！！！！两个一开都会造成 GitHub 打不开，不是本模组能修的。
- **别连续快速刷同一个 GitHub 链接几十次**，会触发链路层临时封锁，几分钟自愈。
- GitHub 的前端 IP（20.205.243.166 / 57.155.223.240）会轮流被临时封锁，哨兵会自动换，也可手动 `rotate.sh auto`。
- 模块只接管 TCP 443，QUIC（UDP 443）已被系统 REJECT，无需处理；ssh（22）/ git 协议（9418）不覆盖。
- `gist.github.com` 是按 SNI 单独拦截的，分片无效，页面打不开属正常。
- 换了网络（Wi-Fi 与移动数据互切）后建议跑一次 `rotate.sh test`，钉定的 185.199.x 在不同链路上表现不同。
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
