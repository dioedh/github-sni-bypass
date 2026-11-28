# GitHub SNI Bypass (ciadpi) — Magisk 模块 v1.3.3

作者：Delete&

在手机本地跑 [byedpi/ciadpi](https://github.com/hufrea/byedpi) 的透明代理，用 **TLS 记录分片** 绕过针对 `github.com` 的 SNI 阻断。不占 VPN 槽、不做 MITM、不装任何证书。

## 原理

1. `ciadpi` 监听 `127.0.0.1:1081`（透明代理模式，`-E`）；
2. `iptables` 把出站 TCP 443 重定向到 1081（`uid 0` 例外，防止代理自己的上游连接死循环）；
3. 策略 `-r 1+s:4`：在 ClientHello 的 SNI 偏移处切出 4 个 TLS 记录，让中间设备拼不出完整 SNI；
4. `dns-sync.sh` 开机把域名钉定写入 AdGuardHome 的 DNS 重写，避免被解析到已被黑洞的节点；
5. `sentinel.sh` 定时自检（v1.3）。

## v1.3 新增：哨兵

`sentinel.sh` 每 `ST_INTERVAL` 秒（默认 3600）做一次检查：

- **代理进程或 443 规则丢了** → 自动重跑 `service.sh` 拉起；
- **探测失败**（以 `uid 2000` 请求 `ST_URL`，返回非 2xx/3xx）→ 累计计数；
- **连续 `ST_FAILS` 次（默认 3）失败** → 自动执行 `rotate.sh auto` 换节点，10 秒后复测并写日志。

日志在 `/data/adb/ghsni.log`，带 `[st]` 前缀。哨兵是单实例的，pid 在 `/data/local/tmp/ghsni-st.pid`。

调参（`config.conf`）：`ST_INTERVAL=3600`、`ST_FAILS=3`、`ST_URL="https://raw.githubusercontent.com/dioedh/github-sni-bypass/main/LICENSE"`。想快速验证改成 `ST_INTERVAL=300`。

### v1.3.3：探测加「速度」维度，钉定加「存活」校验

- **探测改成下载+计时**：不再只看 HTTP code。现在每次真下 35KB（本仓库 LICENSE），算出 KB/s，低于 `ST_MIN_KBPS`（默认 10）即使握手成功、返回 200 也记一次失败。治的是「连得上但被限速到几 KB/s」这种以前哨兵看不见的情况。本机实测约 47KB/s，所以 10 是安全线。
- **钉定节点自检**：`rotate.sh verify` 对 `PIN_LIST` 每一条做两层校验——裸链 TCP 建连（root 下测，绕开重定向才测得到真实 IP）+ 走代理的端到端响应码。任一层不通就判死节点，直接 `rotate.sh auto` 换掉。哨兵开机 45 秒后先跑一次，之后每轮（成功时）再跑。
- **换节点也升了级**：`rotate.sh auto` 不再只看 TCP 能不能 connect，还会对每个候选真发一次请求，只有响应码正常（200/301/302/404）才选它。所以像 `185.199.110.133` 这种「TCP 连得上但服务不通」的节点不会被误选。
- 两个开关都在 `config.conf`：`ST_MIN_KBPS=10`（设 0 关闭速度判定）、`ST_PINCHECK=1`（设 0 关闭钉定校验）。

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

## 安装

```sh
adb push github-sni-bypass-v1.3.3.zip /data/local/tmp/
adb shell su -c "magisk --install-module /data/local/tmp/github-sni-bypass-v1.3.3.zip"
# 或者直接在 Magisk App → 模块 → 从本地安装 选择该 zip
```

安装后重启生效（模块会在开机 `sys.boot_completed` 后启动）。

## 更新

模块自带更新源（`module.prop` 里的 `updateJson` 指向本仓库 `main` 分支的 `update.json`）。Magisk App 的模块页会显示「有更新」，点一下直接下载新 zip 装上去，不用自己盯仓库。

发新版时只需要改三处：`module.prop` 的 `version` / `versionCode`、`update.json` 里同样的两个字段和 `zipUrl`（指向新 Release 的附件直链）。`versionCode` 必须递增，否则 Magisk 不认为有新版本。

## 配置

编辑 `/data/adb/modules/github-sni-bypass/config.conf`：

- `ARGS`：ciadpi 参数。默认 `-r 1+s:4`（稳）。想更激进可换 `-s 1+s -f 1+s -t 8`（分片+假包，速度略快但高频使用更容易触发临时限速）。
- `PIN_LIST`：域名=IP 的钉定表。
- `AGH_USER` / `AGH_PASS`：AdGuardHome 管理页账号密码（默认 `root:root`）。
- `ST_INTERVAL` / `ST_FAILS` / `ST_URL`：哨兵参数。
- `ST_MIN_KBPS` / `ST_PINCHECK`：速度下限（KB/s，0 = 关闭）与钉定自检开关（v1.3.3）。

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

# 模块目录被手动删除后的兜底清理（不依赖模块目录，单独拷出来跑）
adb push clean.sh /data/local/tmp/
adb shell su -c "sh /data/local/tmp/clean.sh"
```

## 排查

- 日志：`/data/adb/ghsni.log`
- 代理是否在跑：`pidof ciadpi`
- 哨兵是否在跑：`cat /data/local/tmp/ghsni-st.pid`，再 `kill -0 <pid>`
- 规则是否在：`iptables -t nat -S OUTPUT | grep 443`
- 验证（必须以非 root 身份，root 会绕过重定向）：
  `adb shell su 2000 -c "curl -s -o /dev/null -w '%{http_code}\n' https://api.github.com/"`

## 注意

- **别连续快速刷同一个 GitHub 链接几十次**，会触发链路层临时封锁，几分钟自愈。
- GitHub 的前端 IP（20.205.243.166 / 57.155.223.240）会轮流被临时封锁，哨兵会自动换节点，也可以手动 `rotate.sh auto`。
- 模块只接管 TCP 443，QUIC（UDP 443）本来就已被系统 REJECT，无需处理。
- `gist.github.com` 是按 SNI 单独拦截的，记录分片对它无效（同 IP 换 SNI 可复现），页面打不开属正常，内容走 raw 或 API。
- 换了网络（Wi-Fi 与移动数据互切）后建议跑一次 `rotate.sh test` 确认节点可达，因为钉定的 185.199.x 在不同链路上表现不同。
- 改完 `config.conf`（含哨兵参数）需要重启模块或重启手机才生效。
- **别用 `rm -rf /data/adb/modules/github-sni-bypass` 卸载**：那样 `uninstall.sh` 不会执行，ciadpi 进程和 iptables 那两条规则会留在系统里。真发生了就跑上一节的 `clean.sh`（会顺手删规则、杀进程），再重启。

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

Magisk 里删除模块即可，`uninstall.sh` 会自动：停哨兵、杀掉 ciadpi、删掉 iptables 443 规则、删除本模块写入的 AGH 重写、清理日志。

## 版本

- v1.2：DNS 钉定修正（按候选 IP 逐个删除再 add，避免重复项堆积）
- v1.3：新增哨兵，自动修复进程/规则丢失、连续失败自动换节点
- v1.3+：补充 gist.github.com 的实测边界（同 IP 换 SNI 对照）
- v1.3.1：README 的「注意」补充 gist 拦截、换网络校验、改配置需重启三条；无功能变更
- v1.3.2：加 Magisk 自动更新源（update.json / updateJson）、独立清理脚本 clean.sh、GPL-3.0 许可证与 build.sh；无功能变更
- v1.3.3：哨兵探测改为下载+计时（`ST_MIN_KBPS`，限速也告警）、新增 `rotate.sh verify` 钉定节点存活校验并在每轮自动跑
