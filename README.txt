# GitHub SNI Bypass (ciadpi) — Magisk 模块

作者：Delete&

在手机本地跑 ciadpi 做 TLS 记录分片，受管域由本机回环反代接管，靠本地 CA 建立证书信任。全程不占 VPN 槽、不经第三方中转。

> **反代接管对浏览器 / 应用通用；自签 CA 挂系统库，Chrome / 系统浏览器等走系统 Conscrypt 的应用可信任；火狐自带 NSS，另经用户库登记 + 企业根开关导入。**
> 自带独立 trust store 的浏览器与 App WebView 不在系统库信任范围内，访问 GitHub 仍可能报证书不受信任。

## 五项终极验收（唯一判据，每次出包必跑）

这五项就是本模块的全部目标。五项全过才算做完，任何一项回退都算没做完。详细命令与判据见仓库根 `验收.md`。

1. **服务与规则就位**：`ciadpi` / `ghrp` 两进程在，`-c 72`，443 双栈监听 2 条，分流条恰好 1 条，缺 `! --uid-owner 2000` 排除的段规则 0 条，网段文件 163 条；启动全程段规则数不许下跌。
2. **受管多域连通**：主域、仓库页、api、codeload 包体、raw 静态、gist 六个入口全通；包体域要真下到字节，资源域 301/302/404 按语义算正常；任一不通即不闭环。
3. **并发与泄漏**：40 请求并发全 200，峰值连接 < 72，fd 峰值不超 `3N+10`，静置后回落到接近起始，不累积。
4. **缓存时效**：解析与时延记忆 10 分钟、切法参数 3600 秒、资源字节跟上游 `Cache-Control`（最长 1 年 / 仅 ETag 24 小时）、解析提示 2–10 分钟；缓存只省选路时间，不用来压并发。
5. **网络双向切换**：WiFi ↔ 蜂窝两个方向都通，首枪允许失败一次但须 2 秒内成，二枪 < 1 秒，全程无 502、无规则掉落。

## 它做什么

- **只管 GitHub 的流量**。iptables 只把 GitHub 网段与动态 `/32` 的出站 TCP 443 重定向到本地代理，其它网站的 443 完全不碰。
- **TLS 分片过阻断**。在 ClientHello 的 SNI 位置切出 TLS 记录，让中间设备拼不出完整 SNI。
- **hosts 自己写自己挂**。受管域条目写进工作副本并 bind mount 到 `/system/etc/hosts`，一律指到本机回环 `127.0.0.1` 与 `::1`；真实 v4/v6 只作为反代上游候选喂给 ghrp，不写进 hosts。
- **上游候选不盲信**。地址只来自当前网络的系统 DNS（动态跟随：按活动网络取 DNS 服务器，换网立即重读；解析走 `bin/sysdns` 直发报文，绕开受管域被 hosts 劫持的回环答案），不用任何第三方公共解析；每条上游 IP 先过可信前缀族，再过归属门（先剔回环 / 私网等保留段，再按基线 ∪ meta 公告段判归属）；两级判活——先过纯 TCP 预筛，再经带 CA 校验的 GET 实测，双枪确认才入池；坏节点进短负缓存复查，缓存周期跟随解析记录 TTL；核心域解析为空或全部探死时，取 meta 公告 `/32` 单地址补救。
- **表外的 GitHub IP 也管**。反代上游已在用、但不在云端网段里的地址，自动补成 `/32` 重定向规则，上游候选一刷新就同步。
- **哨兵自愈**。进程或规则丢了自动拉起；单实例按 PID 选主，内存跑飞由看护重建；上游快照陈旧按阈值处置，不回纯直连。
- **本地 CA 信任**。CA 挂进系统证书库供 Chrome / 系统应用；另经 helper 登记进 Conscrypt 用户库供火狐企业根枚举。模块在火狐未运行时自动打开「允许第三方 CA」引擎开关，卸载回退该键；不装私钥、不加 trust-all hook。

## 原理

1. `ciadpi` 监听本地回环端口，做 TLS 记录分片；
2. `iptables -t nat` 只把云端网段里的出站 TCP 443 重定向过来，`uid 0` 提前 RETURN，防止代理自己的上游连接死循环；网段管不到的 GitHub IP 由动态 `/32` 规则补齐；
3. ciadpi 拆 TLS 记录，走原本线路发出去；
4. hosts 先于 DNS 生效，把受管域指到本机回环，由 ghrp 反代终结 TLS 后按上游选好的边缘回源；
5. `sentinel.sh` 定时看住上面所有环节。

受管域中 `release-assets.githubusercontent.com` 与 `objects.githubusercontent.com` 仍受管、仍由 nat 按 IP 段重定向进 ghrp，但不写 hosts：保留火狐解析到的真实边缘地址作原始目的，ghrp 直连该边缘，不走自选边。

关键路径：运行期状态全部在 `/data/adb/ghsni/` 一个目录里（日志、上游候选、反代种子、动态规则、心跳），卸载时自动删除。

## 安装

```sh
adb push github-sni-bypass.zip /data/local/tmp/
adb shell su -c "magisk --install-module /data/local/tmp/github-sni-bypass.zip"
# 或 Magisk App → 模块 → 从本地安装，选该 zip
```

安装后开机生效（模块在 `sys.boot_completed` 后启动）。

## 操作入口

点模块的「操作」按钮：起本机回环页面服务（127.0.0.1，CGI 只认白名单操作），页面关掉后心跳断、限时自毁，不留常驻进程。

```sh
# 纯文本状态（诊断用，不开页面）
adb shell su -c "sh /data/adb/modules/github-sni-bypass/action.sh status"
```

## 配置

编辑 `/data/adb/modules/github-sni-bypass/config.conf`，主要分组：

- **分片 / 端口**：`ARGS_BASE`、`CIPORT`、`TCP_PORT`。
- **上游选路**：`HINT_POOL_MAX`、`HINT_CAND_MAX`、`HINT_PARA`、`HINT_STABLE_TO`、`TCP_TO`、`NEG_TTL`、`TTL_MIN` / `TTL_MAX`、`SEED_MAX`、`DYN_RULES` / `DYN_MAX` / `DYN_SUFFIX`。
- **族别口径**：v4 / v6 同池竞速，不分配名额；准入统一为「证书自证 → 纯净 → 稳定 → 耗时」。
- **纯净归属**：`GH_TRUST`、`ST_PURITY_EVERY`、`SYSDNS_TTL`（系统 DNS 清单缓存秒数，换网立即重读）。
- **哨兵巡检**：`ST_INTERVAL`、`ST_FAILS`、`ST_REVIVE_COOLDOWN`、`ST_FB` / `ST_FB_EVERY` / `ST_FB_TRY_EVERY`、`ST_GHRP_EVERY` / `ST_GHRP_FAILS` / `ST_GHRP_RETRY_EVERY` / `ST_GHRP_TO`、`ST_CERT` / `ST_CERT_EVERY`、`ST_RSS_LIMIT_MB`。
- **清单分组**：`GHRP_DOMAINS`（受管域名唯一真源）、`DOM_CORE` / `DOM_ASSET` / `DOM_STATIC`、`RS_HOSTS_SKIP`。
- **日志**：`LOG_MAX`、`GHLOG_MAX`、`STAGE_LOG`。

改完重启模块或重启手机生效。

## 排查

- 日志：`/data/adb/ghsni/log`
- 代理在不在：`pidof ciadpi`
- 哨兵在不在：看 `/data/adb/ghsni/` 下的哨兵进程与打点
- 规则在不在：`iptables -t nat -S OUTPUT | grep 443`
- hosts 生效没：`mount | grep /system/etc/hosts`，`cat /system/etc/hosts` 看条目
- 上游候选看 `/data/adb/ghsni/` 下的 hint-all / seed。
- 测内容必须以非 root 身份（root 会绕过重定向）：
  `adb shell su 2000 -c "curl -s -o /dev/null -w '%{http_code}\n' https://api.github.com/"`

## 注意

- 模块只接管 TCP 443，QUIC（UDP 443）已被拦截回落 TCP；ssh（22）/ git 协议（9418）不覆盖。
- 别连续快速刷同一个 GitHub 链接几十次，会触发链路层临时封锁，几分钟自愈。
- 分片只改本机发出去的流量形态；若链路侧按 IP + 端口丢包，分片救不了，只能等封锁自退。
- 别用 `rm -rf /data/adb/modules/github-sni-bypass` 卸载：那样 `uninstall.sh` 不执行，进程和规则会留下。
- 别手动改 `/system/etc/hosts`：它是 bind mount，重启后被重写。

## 卸载

Magisk 里删除模块即可，`uninstall.sh` 会停哨兵、杀 ciadpi、删 iptables 规则、解除 hosts bind、清所有状态文件与日志。

## 许可证

GPL-3.0（见 `LICENSE`）。改造后如果要分发，同样得开源。
