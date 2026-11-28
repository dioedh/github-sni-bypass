# GitHub SNI Bypass (ciadpi) — Magisk 模块 v1.4.2

作者：Delete&

在手机本地跑 [byedpi/ciadpi](https://github.com/hufrea/byedpi) 的透明代理，用 **TLS 记录分片** 绕过针对 `github.com` 的 SNI 阻断。不占 VPN 槽、不做 MITM、不装任何证书。

## 原理

1. `ciadpi` 监听 `127.0.0.1:1081`（透明代理模式，`-E`）；
2. `iptables` 只把 **GitHub 自己的 IP 网段**（`GH_CIDRS`，15 段）的出站 TCP 443 重定向到 1081（`uid 0` 例外，防止代理自己的上游连接死循环）；其它网站的 443 完全不碰（v1.3.5）；
3. 策略 `-r 1+s:4`：在 ClientHello 的 SNI 偏移处切出 4 个 TLS 记录，让中间设备拼不出完整 SNI；
4. `dns-sync.sh` 开机把钉定写进 `/system/etc/hosts`（bind mount），**不依赖 AdGuardHome 也不依赖任何其他模块**（v1.3.4）；
5. `sentinel.sh` 定时自检（v1.3）。

## v1.3 新增：哨兵

`sentinel.sh` 每 `ST_INTERVAL` 秒（默认 3600）做一次检查：

- **代理进程或 443 规则丢了** → 自动重跑 `service.sh` 拉起；
- **探测失败**（以 `uid 2000` 请求 `raw.githubusercontent.com`，返回非 2xx/3xx）→ 累计计数；
- **连续 `ST_FAILS` 次（默认 3）失败** → 自动执行 `rotate.sh auto` 换节点，10 秒后复测并写日志。

日志在 `/data/adb/ghsni.log`，带 `[st]` 前缀。哨兵是单实例的，pid 在 `/data/local/tmp/ghsni-st.pid`。

调参（`config.conf`）：`ST_INTERVAL=3600`、`ST_FAILS=3`、`ST_URL="https://raw.githubusercontent.com/dioedh/github-sni-bypass/main/LICENSE"`。想快速验证改成 `ST_INTERVAL=300`。

### v1.3.3：探测加「速度」维度，钉定加「存活」校验

- **探测改成下载+计时**：不再只看 HTTP code。现在每次真下 35KB（本仓库 LICENSE），算出 KB/s，低于 `ST_MIN_KBPS`（默认 10）即使握手成功、返回 200 也记一次失败。治的是「连得上但被限速到几 KB/s」这种以前哨兵看不见的情况。本机实测约 47KB/s，所以 10 是安全线。
- **钉定节点自检**：`rotate.sh verify` 对 `PIN_LIST` 每一条做两层校验——裸链 TCP 建连（root 下测，绕开重定向才测得到真实 IP）+ 走代理的端到端响应码。任一层不通就判死节点，直接 `rotate.sh auto` 换掉。哨兵开机 45 秒后先跑一次，之后每轮（成功时）再跑。
- **换节点也升了级**：`rotate.sh auto` 不再只看 TCP 能不能 connect，还会对每个候选真发一次请求，只有响应码正常（200/301/302/404）才选它。所以像 `185.199.110.133` 这种「TCP 连得上但服务不通」的节点不会被误选。
- 两个开关都在 `config.conf`：`ST_MIN_KBPS=10`（设 0 关闭速度判定）、`ST_PINCHECK=1`（设 0 关闭钉定校验）。

### v1.3.4：DNS 钉定不再单点依赖 AdGuardHome

原来的钉定是写进 AGH 的 DNS 重写，AGH 挂了、或者你换了别的解析器，钉定就整段失效，模块只剩 443 重定向那半截。现在改成**模块自己独立完成，不再往 AGH 写任何东西**：

- `dns-sync.sh` 开机把钉定写进 `/data/adb/ghsni-hosts`，再 **bind mount 到 `/system/etc/hosts`**。Android 的 resolver 先读 hosts，DNS 那一层就没机会把域名解析到死节点。
- 运行时钉定的真实来源是 `/data/adb/ghsni-pins`（每行「域名 IP」）。首次启动若没有这个文件，就用 `config.conf` 的 `PIN_LIST` 生成；`rotate.sh auto` / `set` 改的是这个文件，然后立刻重写 hosts 并重新挂上。所以换节点不用改配置、不用重启。
- 原始 hosts 只备份一次（`/data/adb/ghsni-hosts-base`），带我们标记的版本不会被当成原始版，本机原有的 `127.0.0.1 localhost` 之类的行都还在。
- 写进去的块有明确边界，长这样（注意 hosts 语法是 IP 在前）：

```
# >>> ghsni pin >>>
185.199.111.133 raw.githubusercontent.com
185.199.111.133 avatars.githubusercontent.com
185.199.111.133 objects.githubusercontent.com
# <<< ghsni pin <<<
```

- 开关 `HOSTS_PIN=1`（设 0 就完全不接管解析，会顺手把 bind 卸掉，只剩 TLS 分片）。

实测（真机）：把 AGH 里 `raw.githubusercontent.com` 的重写留着指向 `185.199.111.133`，用 `rotate.sh auto` 把钉定改到 `185.199.108.133` 之后，解析结果变成 `108`，AGH 里那条仍然是 `111` 没被动过——说明解析已经完全由 hosts 决定，AGH 出局了。

### v1.4：DNS 污染靠自动更新表兜兜，hosts 才真正生效

之前有两个问题叠在一起：hosts 写了但系统根本不读；主域名被解析到不可达 IP。

- **SELinux 标签（v1.4.0）**：`/data/adb/ghsni-hosts` bind 到 `/system/etc/hosts` 后标签是 `u:object_r:adb_data_file:s0`，普通进程被策略拒绝读取，所以宿主表写得再对也不参与解析（实测：写 `9.9.9.9` 仍解析成 DNS 结果，AGH 开/关都一样）。每次写入后 `chcon u:object_r:system_file:s0`，标签一变立即生效。
- **自动表（v1.4.2）**：`gh520.sh` 每 6 小时拉 `https://raw.hellogithub.com/hosts`（GitHub520 项目发布的实时表，十几分钟刷新一次，无内置快照），补齐 `github.com` / `api` / `codeload` / `gist` / `*.githubassets.com` 等主域 IP。自己的钉定优先、自动表只做补充、同域名不重复写入。
- **github.com 的 IP 会被校验**：采纳前做两次 TLS 建连（间隔 3 秒），哨兵每小时再校验一次；不通过就按 `GH520_GH_FALLBACK` 顺序换，失败过的 IP 进 `/data/adb/ghsni-520-bad`，24 小时内再出现直接跳过。

## 实测可用范围

| 域名 | 状态 |
|---|---|
| github.com | ✅ |
| api.github.com | ✅ |
| raw.githubusercontent.com | ✅ |
| avatars.githubusercontent.com | ✅ |
| codeload.github.com | ✅ |
| github.githubassets.com | ✅ |
| gist.github.com | ❌ 被按 SNI 单独拦截，页面打不开；内容可走 `gist.githubusercontent.com` 或 `api.github.com/gists` |
| Google / YouTube | ❌ 整个 IP 段被黑洞，客户端手段无解 |

### 已知边界：gist.github.com（2026-11-28 实测，模块运行中，策略 `-r 1+s:4`）

```
gist.github.com           连续 3 次 000 | rc=35（TLS 握手被重置，0.12–0.17s）
20.6.7.17 / 140.82.113.4 / 185.199.108.133   三个 IP 全部 000 rc=35
同一 IP 20.6.7.17：SNI=github.com → 200 ；SNI=gist.github.com → 000 rc=35
gist.githubusercontent.com → 301（0.85s）；api.github.com/gists → 200
```

同 IP 只换 SNI 就一成功一失败，可判定为**按 SNI 值精确打击**，不是 DNS 或节点问题，记录分片对该域名无效。gist 内容读写仍可用，走 raw 或 API 即可。

### gist 网页打不开，用 `gist.sh` 代替（v1.3.4）

又把能试的都试了一遍，结论没变：改 DNS、换 IP、换分片都救不了 `gist.github.com`。

```
候选 IP（140.82.112/113/114/116.3、20.205.243.166）全部 000 rc=35
分片策略（baseline、-s 1+s、-f 1+s -t 8、-r 1+s:4、-s 1+s -f 1+s）全部 000 rc=35
出错时刻几乎都在 0.15s，是握手阶段被重置，不是内容层
```

所以这个模块不假装能开它，而是给一个走 API 的替代工具：

```sh
sh gist.sh check                 # 三条通路当前状态
sh gist.sh get <id 或完整链接>    # 下载该 gist 全部文件到 /sdcard/Download/ghsni-gist/<id>/
sh gist.sh list <用户名>         # 列某人的公开 gist
sh gist.sh mine                  # 列自己的（需要 GIST_TOKEN）
sh gist.sh create <文件> [描述]   # 新建 gist（需要 GIST_TOKEN，默认公开）
```

`GIST_TOKEN` 写在 `config.conf`，只需要 gist 权限；也可以临时 `GIST_TOKEN=xxx sh gist.sh mine`。只读的三条（check / get / list <用户名>）不需要 token。

实测：`get 1581edd3…` 成功拉到 `before-after-transcript.md`（3087 字节），内容可读。

## 安装

```sh
adb push github-sni-bypass-v1.4.2.zip /data/local/tmp/
adb shell su -c "magisk --install-module /data/local/tmp/github-sni-bypass-v1.4.2.zip"
# 或者直接在 Magisk App → 模块 → 从本地安装 选择该 zip
```

安装后重启生效（模块会在开机 `sys.boot_completed` 后启动）。

## 更新

模块自带更新源（`module.prop` 里的 `updateJson` 指向本仓库 `main` 分支的 `update.json`）。新版本发 Release 并在 `update.json` 里填上附件直链后，Magisk App 的模块页才会提示更新；发新版时只需改 `version` / `versionCode` 和 `zipUrl`（`versionCode` 必须递增）。

## 配置

编辑 `/data/adb/modules/github-sni-bypass/config.conf`：

- `ARGS`：ciadpi 参数。默认 `-r 1+s:4`（稳）。想更激进可换 `-s 1+s -f 1+s -t 8`（分片+假包，速度略快但高频使用更容易触发临时限速）。
- `PIN_LIST`：域名=IP 的初始钉定表。首次启动生成 `/data/adb/ghsni-pins` 后就以状态文件为准；改了这里想让它生效，先删掉 `/data/adb/ghsni-pins`。
- `ST_INTERVAL` / `ST_FAILS` / `ST_URL`：哨兵参数。
- `ST_MIN_KBPS` / `ST_PINCHECK`：速度下限（KB/s，0 = 关闭）与钉定自检开关（v1.3.3）。
- `HOSTS_PIN`：钉定开关（v1.3.4）。1 = 钉定写进 hosts，模块自己完成；0 = 不写 hosts，只靠分片。
- `GH520` / `GH520_URL` / `GH520_MAX_AGE` / `GH520_GH_FALLBACK`：自动更新 hosts 表（v1.4.2）。默认每 21600 秒拉一次 `https://raw.hellogithub.com/hosts`；`GH520=0` 关掉自动表（不影响自己的 `PIN_LIST`）。

改完重启模块或重启手机。

## 操作

```sh
# 状态（也对应 Magisk App 里模块的“操作”按钮）
adb shell su -c "sh /data/adb/modules/github-sni-bypass/action.sh"

# 节点被临时封锁时，自动挑一个能建连的节点并重写钉定
adb shell su -c "sh /data/adb/modules/github-sni-bypass/rotate.sh auto"

# 只测候选节点
adb shell su -c "sh /data/adb/modules/github-sni-bypass/rotate.sh test"

# 校验当前钉定 IP 是否还活着，死了自动换（v1.3.3）
adb shell su -c "sh /data/adb/modules/github-sni-bypass/rotate.sh verify"

# 手动钉定单条
adb shell su -c "sh /data/adb/modules/github-sni-bypass/rotate.sh set raw.githubusercontent.com 185.199.108.133"

# 自动表：立即拉取 / 看内容 / 只校验 github.com 的 IP
adb shell su -c "sh /data/adb/modules/github-sni-bypass/gh520.sh sync"
adb shell su -c "sh /data/adb/modules/github-sni-bypass/gh520.sh show"
adb shell su -c "sh /data/adb/modules/github-sni-bypass/gh520.sh check"

# 模块目录被手动删除后的兜底清理（不依赖模块目录，单独拷出来跑）
adb push clean.sh /data/local/tmp/
adb shell su -c "sh /data/local/tmp/clean.sh"
```

## 排查

- 日志：`/data/adb/ghsni.log`
- 代理是否在跑：`pidof ciadpi`
- 哨兵是否在跑：`cat /data/local/tmp/ghsni-st.pid`，再 `kill -0 <pid>`
- 规则是否在：`iptables -t nat -S OUTPUT | grep 443`
- hosts 钉定是否在：`mount | grep /system/etc/hosts`，再看 `cat /system/etc/hosts`；`ls -lZ /system/etc/hosts` 确认标签是 `system_file`
- 某个域名解析到哪：`adb shell ping -c 1 raw.githubusercontent.com`（第一行括号里就是 IP）
- 验证（必须以非 root 身份，root 会绕过重定向）：
  `adb shell su 2000 -c "curl -s -o /dev/null -w '%{http_code}\n' https://api.github.com/"`

## 注意

- **别连续快速刷同一个 GitHub 链接几十次**，会触发链路层临时封锁，几分钟自愈。
- GitHub 的前端 IP（20.205.243.166 / 57.155.223.240）会轮流被临时封锁，哨兵会自动换节点，也可以手动 `rotate.sh auto`。
- 模块只接管 TCP 443，QUIC（UDP 443）本来就已被系统 REJECT，无需处理。
- `gist.github.com` 是按 SNI 单独拦截的，记录分片对它无效（同 IP 换 SNI 可复现），页面打不开属正常，内容走 raw 或 API。
- 换了网络（Wi-Fi 与移动数据互切）后建议跑一次 `rotate.sh test` 确认节点可达，因为钉定的 185.199.x 在不同链路上表现不同。
- 改完 `config.conf`（含哨兵参数）需要重启模块或重启手机才生效。
- **别用 `rm -rf /data/adb/modules/github-sni-bypass` 卸载**：那样 `uninstall.sh` 不会执行，ciadpi 进程和 iptables 那几条规则会留在系统里。真发生了就跑上一节的 `clean.sh`（会顺手删规则、杀进程），再重启。
- **别手动改 `/system/etc/hosts`**：v1.3.4 起这个文件是 bind mount 过来的，文件级覆盖，你改的内容重启后会被 `dns-sync.sh` 重写的版本替换。要加自己的条目就写进 `/data/adb/ghsni-hosts-base` 那个底稿，或者直接把 `HOSTS_PIN` 设 0。

## 许可证

GPL-3.0（见 `LICENSE`）。改造后如果要分发，同样得开源。

## 自己打包

仓库根的 `build.sh` 一条命令出包：

```sh
./build.sh     # 依赖 zip、sha256sum；Termux 下 pkg install zip coreutils
```

它会按固定条目顺序把 `module.prop`、各脚本、`README.md`、`bin/ciadpi` 打进 `../github-sni-bypass-<version>.zip` 并打印 sha256。

**不要用 Windows 资源管理器压缩**：它不保留 unix 权限位，`bin/ciadpi` 装到手机上会变成不可执行，模块直接起不来。

## 卸载

Magisk 里删除模块即可，`uninstall.sh` 会自动：停哨兵、杀掉 ciadpi、删掉 iptables 443 规则、解除 hosts bind、清掉所有状态文件（含自动表与坏 IP 记录）与日志。

## 版本

- v1.2：DNS 钉定修正（按候选 IP 逐个删除再 add，避免重复项堆积）
- v1.3：新增哨兵，自动修复进程/规则丢失、连续失败自动换节点
- v1.3+：补充 gist.github.com 的实测边界（同 IP 换 SNI 对照）
- v1.3.1：README 的「注意」补充 gist 拦截、换网络校验、改配置需重启三条；无功能变更
- v1.3.2：加 Magisk 自动更新源（update.json / updateJson）、独立清理脚本 clean.sh、GPL-3.0 许可证与 build.sh；无功能变更
- v1.3.3：哨兵探测改为下载+计时（`ST_MIN_KBPS`，限速也告警）、新增 `rotate.sh verify` 钉定节点存活校验并在每轮自动跑
- v1.3.4：DNS 钉定改为模块自持（hosts bind mount + `/data/adb/ghsni-pins` 状态文件），**不再往 AdGuardHome 写任何东西**；新增 `gist.sh`（走 API 读写 gist，绕过打不开的网页）
- v1.3.5：**443 重定向从「全量接管」改为「只接管 GitHub 的 IP 网段」**（`config.conf` 的 `GH_CIDRS`）。原因是全量重定向会把所有网站的 TLS 握手都拆碎，浏览器（尤其 Firefox）访问普通网站时被大量站点 RST，表现为「只有 GitHub 能开、其它网页全打不开」；实测摘掉全局规则后网页立刻恢复。同时修复重启后哨兵因 pid 被其它进程复用而误判「已在运行」、导致自检不启动的问题。
- v1.3.6：识别「AdGuardHome 正在接管 DNS」的状态。AGH 模块会建 `ADGUARD` 链把 53 端口全部 REDIRECT 到自己的端口，此时系统解析由 AGH 决定，模块写进 `/system/etc/hosts` 的钉定**不会被采纳**（实测：往 hosts 塞一个不存在的域名也解析不到）。注：这个判断后来被证为误诊，v1.4.0 已全部删除。
- v1.3.7：给探测加节流与限速识别。①10 分钟内复用上次「钉定全部可用」的结论（`/data/adb/ghsni-probe` 的 `cache_ok`），`rotate.sh verify` 与哨兵探测共用，避免一小时里同一批 IP 被打两遍；②失败后按 30 / 60 / 120 秒指数退避（`cooldown_until`），冷却期内 `verify` / `auto` / `test` 一律不探测，重跑 `service.sh` 也不会立刻再打一轮；③四个候选同时返回 000、且耗时都卡在 3 秒左右时，判定为**链路限速而非节点死亡**（实测封禁期耗时稳定在 3.05s），只进 180 秒冷却、不覆盖现有钉定。
- v1.3.8：删掉 AdGuardHome 重写方案的残留代码（`AGH_USER` / `AGH_PASS`、卸载时清理 AGH 重写、清理脚本里的相关提示）；`uninstall.sh` / `clean.sh` 一并清掉 `/data/adb/ghsni-probe`。
- v1.3.9：真机跑测后修掉两个逻辑缺陷。①**连续失败永远不换节点**：v1.3.7 在每次失败后都写退避冷却，结果累计到 `ST_FAILS` 阈值时正好处在冷却里，`rotate` 被自己拦掉。现在退避只发生在「未达阈值」时，到阈值先清冷却再换节点。②`rotate.sh test` 只测 TCP 却写了 `cache_ok`，会让 `verify` 十分钟内拿着假结论跳过真实校验；现在 `test` 不再写缓存。
- v1.3.10：真机复测后退避调度仍然有坑——冷却检查写在 `sleep ST_INTERVAL` 之后，`ST_INTERVAL=3600` 时 30/60 秒的退避等于不存在。现在把「下一次探测等多久」作为循环的睡眠时间：有冷却就睡冷却剩余（≤180s），没有才睡整点间隔。
- v1.4.0：**修掉 hosts 钉定一直没生效的真正原因**。bind mount 后 SELinux 标签是 `u:object_r:adb_data_file:s0`，普通进程被拒绝读取；现在每次写入后 `chcon u:object_r:system_file:s0`，标签一变立即生效。同时删掉基于误诊的 AdGuardHome 判断逻辑。
- v1.4.2：**DNS 污染改成自动更新表，不再内置固定快照**。数据源 `https://raw.hellogithub.com/hosts`，每 6 小时拉一次（`GH520_MAX_AGE=21600`）。`github.com` 从 `PIN_LIST` 移除，交给自动表；采纳前双次 TLS 校验，哨兵每小时复检，失败过的 IP 24 小时内跳过（`/data/adb/ghsni-520-bad`）。实测：表里给的 `57.155.223.240` 起初能建连、几分钟后彻底超时，运行时校验自动切到 `20.205.243.166`，`github.com` 恢复 200。
