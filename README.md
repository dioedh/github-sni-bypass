# GitHub SNI Bypass — Magisk 模块

作者：Delete&

在手机本地跑 [byedpi/ciadpi](https://github.com/hufrea/byedpi)，只接管 GitHub 的流量：
把 ClientHello 切成多条 TLS 记录，让中间设备拼不出完整 SNI。

- **只动 GitHub**：只把 15 个 GitHub 网段的出站 443 重定向到本地代理，其他网站不碰。
- **hosts 解污染**：api、raw、头像各用独立候选，定时验证，失效自动换。
- **自适应**：6 套分片切法轮换、MSS 可调，哨兵每分钟自检、失败自动换节点。
- **干净**：不占 VPN 槽、不装证书、不改系统分区，卸载即还原。

## 能力

- **只接管 GitHub 的流量**：iptables 只把 15 个 GitHub 网段的出站 443 重定向到本地代理，其它网站不碰；表外的 GitHub IP 自动补 `/32` 规则。
- **TLS 分片过阻断**：在 ClientHello 的 SNI 位置切出多条 TLS 记录，让中间设备拼不出完整 SNI；内置 6 套切法可轮换，切之前先试起一次，起不来就不切。
- **hosts 自己写自己挂**：钉定写进 `/data/adb/ghsni-hosts`，bind 到 `/system/etc/hosts`，卸载即还原。
- **IP 不盲信**：每 2 小时拉一次 GitHub 加速表（三个源按序回落，主源挂了自动换下一个）补齐 `api` / `codeload` / `assets` 等主域；每个 IP 采纳前两次校验，之后按节奏复检，坏的 24 小时内跳过。
- **api 单独一套候选**：`api.github.com` 不能和图片域共用 IP——实测 185.199 段和 Fastly 段对它返 404，140.82 段里也有一半会 301 回主站。所以它有自己的候选表（`API_CANDS`），用 `/rate_limit` 只认 200，失败了单独重选，不牵动其他域。
- **外发握手改写 MSS**：给 GitHub 网段的外发 SYN 改 MSS（默认 1024），让第一段更短；**别压到 256 以下**，实测会全线超时。
- **IPv6 备用通道**：11 个有 AAAA 且实测可连通的域（raw / avatars / media / user-images / raw.github.com / pkg-containers / resources / docs / githubassets / pages / pipelines.actions）各存一组 IPv6 候选，IPv4 某域连续失败时才逐条实测并切过去，恢复后自动切回。IPv6 走直连、不经代理（内核无 `ip6tables nat`，ciadpi 也不认 IPv6 的 `SO_ORIGINAL_DST`），所以它只兜底、不分片。
- **哨兵自愈**：进程或规则丢了自动拉起，探测连续失败自动换节点，全程无人工。
- **兜底与一键回滚**：主路径是「定点重定向 → 本地代理」。代理死了但重定向还挂着时（443 全指到无人监听的端口、秒拒，比不通更糟），哨兵 60 秒内自动摘规则、回落到纯直连；`sh action.sh fb off|on|purge` 与 WebUI 三个按钮可随时净空/恢复/完全还原，不用卸载。

## 原理

```
出站 443 → iptables nat 重定向到 127.0.0.1:1081（uid 0 提前 RETURN 防死循环）
         → ciadpi 拆 TLS 记录后按原线路发出
hosts 先于 DNS 生效 → 把 github.com / raw / api / codeload / avatars 等钉到实测可用 IP
sentinel.sh 定时看住上面所有环节
```

状态文件都在 `/data/adb/`：`ghsni-pins`（钉定）、`ghsni-hosts`（工作副本）、`ghsni-acc-bad`（坏 IP）、`ghsni-probe`（探测缓存）、`ghsni.log`（日志）。

## 分层结构（v3.1.0）

模块按六层组织，每层只有一个负责人，其它脚本只能调用、不各写一份：

| 层 | 负责 | 文件 |
| --- | --- | --- |
| L1 寻址 | 写 hosts、动态 `/32`、分散对齐 | `hosts-conf.sh`、`dns-sync.sh` |
| L2 接管 | 建立/拆除 443 重定向与 MSS | `service.sh`、`fallback.sh` |
| L3 传输 | ciadpi 生命周期与切法轮换 | `service.sh`、`desync.sh` |
| L4 决策 | 探测、判活、选路、换节点 | `probe.sh`、`rotate.sh` |
| L5 守护 | 定时器与降级状态机 | `sentinel.sh`、`fallback.sh` |
| L6 接口 | 操作按钮、WebUI、gist 工具 | `action.sh`、`webroot/` |

**核心与兜底**：真正不可替代的只有五件事——TLS 分片代理（`ciadpi`）、15 网段定点重定向、hosts 钉定、加速表同步、哨兵自愈。其余（IPv6 备用通道、Fastly 后备、MSS clamp、fallback 三态、启动失败摘规则等）全部是兜底，主路正常时它们不动作。

两条收敛规则：**健康判定**只有 `fallback.sh guard` 一个入口（`ST_FB=0` 时才由哨兵接管）；**分片自适应**只有 `desync.sh` 一套（`ST_ARG_AUTO` 默认关）。

**域名分级（v3.0.2）**：失败要不要当回事，由 `config.conf` 的 `DOM_CORE` / `DOM_ASSET` / `DOM_STATIC` / `DOM_TRACK` 决定，查询只有 `probe.sh` 的 `pb_group()` 一份实现。

| 组 | 域名 | 失败处理 |
| --- | --- | --- |
| A 核心 | `api`、主站、`gist`、`codeload`、`uploads` | 必须处理 |
| B 资产 | `raw`、`objects`、`release-assets`、`media` | 计入窗口失败率，达阈值换 |
| C 静态 | `avatars`、`user-images`、`camo`、`githubassets` | 只记 `ghsni-static`，不换 IP |
| X 遥测 | `collector`、`alive` | 不关注 |

以前头像与 raw 同权，最近 6 轮挂 3 次就全局换节点——等于为一张图把还能用的 raw 钉定换掉。现在 C 组不进窗口、不进坏名单，WebUI 里单独显示为「仅记录不换 IP」。
## 安装

```sh
adb push github-sni-bypass-<版本>.zip /data/local/tmp/
adb shell su -c "magisk --install-module /data/local/tmp/github-sni-bypass-<版本>.zip"
# 或 Magisk App → 模块 → 从本地安装
```

装完重启一次生效。**卸载就在 Magisk App 里删模块**，别 `rm -rf` 模块目录（那样 `uninstall.sh` 不执行，进程和规则会留下）。

## 包校验

本模块不在运行包里内置校验逻辑。每个版本的 zip 附 sha256 值，发布时写在 README 与 Release 说明里；下载后比对一致再装即可。

```sh
# Windows
certutil -hashfile github-sni-bypass-vX.Y.Z.zip SHA256
# Android / Linux
sha256sum github-sni-bypass-vX.Y.Z.zip
```

## 更新

本模块**不接** Magisk App 的在线检查更新，去项目主页自己取：

```
https://github.com/dioedh/github-sni-bypass/releases
```

下载 zip 在 Magisk App 里「从本地安装」覆盖，原有配置与状态都会保留。

## 常用命令

```sh
M=/data/adb/modules/github-sni-bypass
su -c "sh $M/action.sh"                 # 状态面板（= Magisk 模块「操作」按钮）
su -c "sh $M/action.sh keys"            # 音量+ 跳作者仓库列表，音量- 只打印链接
su -c "sh $M/rotate.sh auto"            # 被封时自动挑可用节点并重写钉定
su -c "sh $M/rotate.sh verify"          # 校验当前钉定是否还活着
su -c "sh $M/desync.sh show|next|set r2|test"   # 分片切法：看/切下一个/指定/逐套体检
su -c "sh $M/gh520.sh sync|show|check"  # 加速表：立即拉/看内容/只校验 github.com
su -c "sh $M/gist.sh get <id>"          # gist 网页被单独拦截，内容用这个拿
```

音量键快捷默认开（`ST_KEYS=1`），终端 / adb 这类非交互环境下自动跳过、不卡住。

## 配置要点

编辑 `config.conf`，改完重启模块或重启手机。最常动的几项：

| 项 | 默认 | 说明 |
|---|---|---|
| `ST_MSS` / `ST_MSS_VAL` | 1 / 1024 | MSS 改写开关与值（别低于 536） |
| `GHACC` / `GHACC_MAX_AGE` | 1 / 7200 | 加速表开关与刷新间隔 |
| `GHACC_URLS` | 3 个源 | 加速表数据源候选池，按序回落（hellogithub → gitlab 镜像 → 第三方表） |
| `HOSTS_PIN` | 1 | 0 = 不写 hosts，只靠分片 |
| `DYN_RULES` / `DYN_MAX` | 1 / 24 | 表外 GitHub IP 的 `/32` 规则 |
| `ST_INTERVAL` / `ST_MIN_KBPS` | 3600 / 10 | 探测间隔、速率下限 |
| `ST_DESYNC` / `ST_DESYNC_LIST` | 1 / 6 套 | 切法轮换开关与预设表 |
| `ST_V6` / `PIN_LIST6` | 1 / 11 域 | IPv6 备用通道开关与各域 AAAA 候选 |
| `ST_FB` / `ST_FB_EVERY` | 1 / 60 | 兜底层开关与自检周期（秒） |
| `ST_FB_TRY_EVERY` | 300 | direct 态下重新拉起代理的最小间隔（秒） |
| `GH_CIDRS` | 15 段 | 需要重定向的网段 |

全部参数的逐条说明见 [`README.full.md`](README.full.md)。

## 排查

```sh
cat /data/adb/ghsni.log                        # 日志
pidof ciadpi                                    # 代理在不在
iptables -t nat -S OUTPUT | grep 443            # 规则在不在
mount | grep /system/etc/hosts                  # hosts 挂没挂（标签须 system_file）
ping -c 1 raw.githubusercontent.com             # 解析到哪个 IP
su 2000 -c "curl -s -o /dev/null -w '%{http_code}\n' https://api.github.com/"
```

最后一条**必须以 uid 2000 测**——root 会命中 `uid 0 RETURN` 绕过代理，测出来的是直连，不代表模块生效。

## 注意

- **装了 AdGuardHome 的**：DNS 里的 **IPv6 解析** 和拦截 **强力模式** 千万别开，一开 GitHub 就不通，本模块救不了。
- **别连续快速刷同一个 GitHub 链接几十次**，会触发链路层临时封锁，几分钟自愈。
- `gist.github.com` 按 SNI 单独拦截，分片无效，页面打不开属正常。
- 换网络（Wi-Fi ↔ 移动数据）后建议跑一次 `rotate.sh test`。
- 只覆盖 TCP 443，QUIC 已被系统 REJECT，ssh 22 / git 9418 不管；全局生效，没法只对单个应用。
- 探测用 `su 2000 -c`，是 Magisk 语法，KernelSU / APatch 下大概率失效。

## 实测范围

`github.com`、`api`、`raw`、`codeload`、`avatars`、`github.githubassets.com` 正常；`gist.github.com` 网页不通（用 `gist.sh` 走 API）。

## 许可证

GPL-3.0（见 `LICENSE`），二次分发需同样开源。
