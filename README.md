# GitHub SNI Bypass (ciadpi)

ColorOS 定制模块（Magisk / KernelSU）：把 GitHub 受管域名的 443 流量在本机做证书反代，不做全局代理。

- **接管**：`nat OUTPUT` 精确重定向，不写 hosts、不改路由、不建 TUN
- **上游**：只用 GitHub 官方权威网段表，段内现场实测，取回即用
- **共存**：有 AdGuardHome 就做它的上游，没有就自己独占 53
- **安装**：面具 / KernelSU 刷 zip → 重启一次，开机数秒即生效

## 支持的浏览器

**只适配并验收过 Chrome 与 Firefox 两个浏览器**，其他浏览器不承诺可用。

| 浏览器 | 下载 | 状态 |
| --- | --- | --- |
| Chrome for Android 155.0.8059.39（arm64，277 MB） | [点此下载](https://github.com/dioedh/github-sni-bypass/releases/download/v6-%E7%B3%BB%E6%9C%80%E7%BB%88%E7%89%88/Chrome-155.0.8059.39-arm64.apk) | 已适配，TLS 与本机证书链正常 |
| Firefox for Android 162.0（arm64，133 MB） | [点此下载](https://github.com/dioedh/github-sni-bypass/releases/download/v6-%E7%B3%BB%E6%9C%80%E7%BB%88%E7%89%88/Firefox-162.0-arm64.apk) | 已适配，另登记进 Conscrypt 用户库并打开「第三方证书根」 |

安装包说明：以上两个 APK 是原版，从真机提取（arm64），直链放在本仓库 Release 里，不走应用商店。SHA-256：Chrome `afb5298526b2f792f916c9812cff4d9831636c23d514344fa4dc0e1ebf288375`；Firefox `975c78fb3d2669750a83751ba5bd23c8d5a57b225e424980c5cedcc2f1cc818e`。

其余浏览器在真机实测里过不去，原因不在模块转发，在浏览器自己的证书校验：ColorOS 自带浏览器对模块 CA 直接报 `unknown certificate`（连 `github.com` 本体都拒），Edge 能完成握手但静态资源域（`github.githubassets.com` 等）的上游地址在部分网络下全部超时。这两类不属于本模块能修的范围，所以不列进支持列表。

## 功能

| # | 功能 | 做什么 | 落在哪 |
|---|---|---|---|
| 1 | 443 重定向接管 | 在 `nat OUTPUT` 建 `GHFAST` 链，`uid 0` 放行，其余把 GitHub 受管域的命中地址在 443 上重定向到本机。规则集来自域名清单与段表，开机建一次、网络变化时重建、规则集空时补建，没变就不动链 | `lib/redirect.sh` |
| 2 | 反代引擎 | `bin/ghfast` 听 `127.0.0.1:443`，按 ClientHello 的 SNI 现签叶证书、连上游时改写或删掉 `server_name`；只服务清单内域名，不是开放代理 | `bin/ghfast` `src/ghfast` |
| 3 | 证书注入 | 首次装机生成本机 CA（RSA 2048 / SHA-256 / 100 年，起算固定 2026-01-01 UTC、到期 2126-01-01 UTC；叶证书跟随同一窗口），装配进系统证书库并 bind 到 APEX；火狐另登记进 Conscrypt 用户库并打开「第三方证书根」 | `lib/cacert.sh` `lib/fftrust.sh` |
| 4 | 上游段表与实测 | 从 GitHub 官方网段表取段（`web` / `pages` 中非 /32 的 IPv4 段为主干），段内并发枚举、逐条现场实测，测出即写入规则；段表 6 小时重取一次，选定的地址持续使用直到失效再重新枚举 | `src/ghfast/resolve.go` |
| 5 | DNS 接管 | 内置三条明文 DNS 全量参与解析，再由 `dnscrypt-proxy`（`127.0.0.1:5353`）收口；解析结果过段表核对，剔除污染后靠枚举恢复真实地址。检测到启用的 AdGuardHome 就把 6 个基域的上游指到 `127.0.0.1:15353`（在它启动前写好，它起来即生效，不重启它）；没有 AdGuard 时自己 bind `127.0.0.1:53` 独占 | `src/ghfast/dnsd.go` `lib/agh.sh` `conf/dnscrypt-proxy.toml` |
| 6 | 下载域镜像 | `objects.githubusercontent.com`、`release-assets.githubusercontent.com`、`codeload.github.com`、`raw.githubusercontent.com` 四个域先由镜像站 `gh-proxy.com` 代取，资源 URL 全程留在原域；镜像不可达自动落回直连反代，直连失败再回镜像。没有手动开关 | `src/ghfast/mirror.go` `conf/config.conf` |
| 7 | 开机即用 | `post-fs-data.sh` 在证书段之后直接拉起 `dnscrypt-proxy` 与 `ghfast`（不等任何就绪条件），`service.sh` 只做幂等补位，`boot-completed.sh` 开机完成后拉一次自检 | `lib/early.sh` `post-fs-data.sh` `service.sh` |
| 8 | 自检链 | 每次开机跑一遍 `selfcheck.sh`（同一 `boot_id` 只跑一次，单项有超时，跑完即退），结论落 `run/selfcheck.txt` | `boot-completed.sh` `selfcheck.sh` |

## 接管哪些域名

清单唯一真源是 `conf/domains.conf`，十条：五条精确域 + 五类通配域，不枚举子域。

| 类型 | 规则 |
| --- | --- |
| 精确 | `github.com`、`api.github.com`、`githubstatus.com`、`gist.github.com`、`vscode-auth.github.com` |
| 通配 | `*.github.com`、`*.github.io`、`*.githubapp.com`、`*.githubassets.com`、`*.githubusercontent.com` |

## 与 AdGuard 共存还是独占 53

两种形态都由同一套机制判断，不按线路或网络分支。

| 形态 | 判据 | 本模块做什么 |
| --- | --- | --- |
| 有 AdGuardHome（且启用） | 模块目录在、未 disable | 不抢 53，只做它的上游：把六个基域 `[/域/]127.0.0.1:15353` 写进它的 YAML，它启动时读到即生效 |
| 没有 AdGuardHome | 模块目录不存在或已 disable | 自己 bind `127.0.0.1:53`（udp+tcp）独占，解析走 `dnscrypt-proxy` |

判据不靠「53 上有没有人在 listen」：AdGuard 形态下 53 上一个人都没有，它的包在 `nat` 层就被改道到自己的随机端口，按 `ss` 判会把「它在工作」误判成「没人管」。
### 订阅把 GitHub 当追踪器拦掉时，加一行正则例外

AdGuard Home 接管 53 之后按订阅名单过滤。订阅里普遍把 `collector.github.com`、`copilot-telemetry.githubusercontent.com`、部分 `*.github.io` 当追踪器或恶意页拦掉，于是换网、冷启动这类要重新解析的时刻，对应域拿不到地址，表现就是 **502**。

放行只需要一行正则例外（`@@` 起头，`/github/` 按正则匹配，一条覆盖 GitHub 全族）：

```
@@/github/$important
```

路径：管理页 → 过滤器 → 自定义过滤规则 → 粘贴这一行 → 保存。管理口每次开机端口会变，实际端口看 `/data/adb/agh/bin/AdGuardHome.yaml` 里 `http:` 下的 `address`。

<p align="center"><a href="docs/adguard-custom-rules.webp" title="点击查看原图"><img src="docs/adguard-custom-rules.webp" width="240" alt="AdGuard Home 自定义规则：填入 @@/github/$important 后保存"></a></p>

<sub>点击缩略图查看原图。</sub>

- 为什么一条够：`/github/` 按字符串匹配域名，凡是名字里带 `github` 的域全部放行——`github.com`、`githubusercontent.com`、`githubassets.com`、`githubapp.com`、`github.dev`、`github.blog`、`githubstatus.com`、`githubcopilot.com`、`github.io` 及其所有子域；订阅以后新增的 GitHub 规则同样被压住。
- `$important` 不能省：带该修饰的例外规则优先于任何不带它的拦截规则。
- 别写成 `@@||github.com^`：那只覆盖 `github.com` 一个注册域，`githubusercontent.com` 这些同属 GitHub 的域照样被拦。
- 放行按字符串判定，所以只对“名字里带 github”的域生效；将来受管域里若加入不含 `github` 字样的域（如 `ghcr.io`），要另外补一条对应例外。
- 验一下：在它的查询日志里搜 `collector-cdn.github.com` 应为“允许”，再搜 `doubleclick.net` 应仍为“拦截”——只放行 GitHub，没削弱广告拦截。


## 下载域镜像

| 域 | 默认行为 |
| --- | --- |
| `objects.githubusercontent.com` | 镜像站代取，字节由本机取回后按原域回吐（不做 302，GitHub 的 CSP 不认别的域） |
| `release-assets.githubusercontent.com` | 同上 |
| `codeload.github.com` | 同上 |
| `raw.githubusercontent.com` | 同上 |

镜像腿失效自动落直连反代，直连再失败自动回镜像，全程对用户无感，没有手动切换。

## 自检与验收

`verify.sh` 九项，跑在真机上看效果；`selfcheck.sh` 开机自跑同一套判据的前几项，结论落 `run/selfcheck.txt`。

| 项 | 判据 |
| --- | --- |
| 接管在位 | `nat OUTPUT` 挂着 `GHFAST`，链内 443 有 REDIRECT，链首有 `uid 0` 放行 |
| 引擎监听 | `127.0.0.1:443` 有 LISTEN |
| 主站取回 | 走真实应用路径（`su 2000`）取 `github.com` 首页：200 且正文 ≥ 50KB |
| 子域取回 | 同路径取 `raw.githubusercontent.com` 一个文件：200 且正文 ≥ 100 字节 |
| 下载域取回 | `codeload` 取小编译包前 1KB（Range）：200/206 即算拿到字节 |
| 证书入库 | 系统库或 APEX 库里有 `<CA hash>.0` |
| 火狐信任 | 两个 Conscrypt 用户库各有一张与 `ca.der` 同内容的证书，两处开关为 true |
| AdGuard 上游注入 | 有启用的 AdGuardHome 时六个基域逐个指到 `127.0.0.1:15353`；没有时记「不适用」 |
| 53 通路 | 53 上来的查询必须落到真在听的端口，专抓「nat 指向空端口」导致整机解析全断 |

## 安装

1. 面具 / KernelSU 里刷入 `github-sni-bypass-*.zip`；
2. 重启一次（证书在 `post-fs-data` 阶段装配；引擎也在这一阶段就拉起来，不必等开机完成）；
3. 系统设置里能看到一张名为 `GitHub Accel CA` 的证书，说明装配成功。

不重启也能用：`service.sh` 会再补挂一次证书库并拉起引擎，只是已在跑的应用要重开。

## 卸载

面具里卸载即可。`uninstall.sh` 先撤掉 `GHFAST` 链、卸掉证书库 bind 挂载、停掉引擎，再删 `/data/adb/github-sni-bypass`，不留指向 `//deleted` 的空挂载。

## 适用范围

| 项 | 说明 |
| --- | --- |
| 系统 | **为 ColorOS 定制**，基于 ColorOS 15 实测（一加 PKR110 / Android 15） |
| 其他定制系统 | MIUI / HyperOS / OriginOS / Flyme 等未适配，证书库布局与 APEX 挂载可能不同，需自测 |
| 形态 | 只支持 Magisk / KernelSU 的 zip 模块，没有 LSPosed 版本 |
| 协议族 | 只接管 IPv4；上游这一层不支持 IPv6，已在模块里显式声明，不做 v6 接管 |
| 范围 | 只处理 GitHub 相关域名，不代理其他站点；不是翻墙工具 |
| 限制 | 上游整段被封时无力回天；对做了证书固定（certificate pinning）的应用，自签证书会被拒 |

## 目录

| 路径 | 内容 |
| --- | --- |
| `bin/ghfast` | 反代引擎（aarch64 静态二进制，源码在 `src/ghfast`） |
| `bin/dnscrypt-proxy` | 本机 DNS 收口（`127.0.0.1:5353`） |
| `conf/domains.conf` | 接管的域名（唯一真源） |
| `conf/config.conf` | 证书装配、火狐信任、镜像站、内置 DNS 上游 |
| `conf/dnscrypt-proxy.toml` | DNS 收口配置 |
| `lib/redirect.sh` | 443 精确重定向（`GHFAST` 链）与撤销 |
| `lib/cacert.sh` | 系统证书库装配 |
| `lib/certack.sh` | 把 CA 登记为「已确认」，消掉系统那条证书监控通知 |
| `lib/fftrust.sh` | 火狐用户库登记 + 第三方根开关 |
| `lib/agh.sh` | AdGuardHome 探测、上游注入与回滚 |
| `lib/early.sh` | 开机即用：`post-fs-data` 阶段拉起 DNS 与引擎（幂等） |
| `lib/ratelimit.sh` | 探测频次限流（按目标分桶） |
| `lib/hosts.sh` | 撤销历史版本写过的 hosts 钉定（不再钉定） |
| `post-fs-data.sh` | 最早装配证书库、拉起 DNS 与引擎、写 AdGuard 上游 |
| `service.sh` | 幂等补位 + 单实例守护 |
| `boot-completed.sh` | 开机完成后拉一次自检 |
| `selfcheck.sh` | 模块自检链，结论落 `run/selfcheck.txt` |
| `verify.sh` | 九项效果验收 |

<details>
<summary>详细原理（折叠）</summary>

**重定向为什么用链**：规则由引擎按现场实测结果维护——开机建一次，网络变化时重建，规则集为空时补建；规则集没变就不动链，避免清链造成空窗。不写 `/system/etc/hosts`，`lib/hosts.sh` 只负责把历史版本写过的钉定撤干净。

**证书库为什么只增删不替换目录**：先复制进 `ca/store` 并回读校验（PEM 格式、md5 一致、张数不少于源库），再 bind 到 `/apex/com.android.conscrypt/cacerts` 与 `/system/etc/security/cacerts`。换掉源目录会让已挂载的命名空间读到 `//deleted`，全机信任链瞬间清空。

**火狐为什么要单独走一条**：火狐自带根库，不认系统库里新增的 CA，所以 `lib/fftrust.sh` 把 CA 登记进 Conscrypt 用户库（`/data/misc/keychain/cacerts-added` 与 `/data/misc/user/0/cacerts-added`），同时把「第三方证书根」开关置为 true，两样都到位才认。

**为什么够不着别的应用流量**：只把 GitHub 受管域的命中地址在 443 端口重定向到本机，微信、淘宝、抖音这类应用的流量完全按原路走。

**为什么要跑 dnscrypt-proxy**：内置三条明文 DNS 在这类网络里会被投毒（返回 `46.82.174.68`、`2001::1` 这类地址），所以解析统一收口到本机 `5353`，结果再过一遍官方段表核对，剔除污染后靠段内枚举恢复真实地址。不读系统 hosts，也不写 hosts。

**镜像为什么不做 302 跳转**：GitHub 的 CSP 只认原域，把请求 302 到镜像域，脚本和样式会被直接拒绝执行；所以字节由本机取回后按原域回吐，query 原样保留。

**上游为什么必须现场实测**：同一上游端点复用前不只看 TCP 连通，真实请求取不回（超时 / 重置 / 正文与 `Content-Length` 不符）就当场作废该端点，按本次请求路径重测换人再发一次；延迟只用于排序，不用来判死。

**开机为什么能这么快**：`post-fs-data` 阶段只依赖 `bin/` 与证书，不需要等 zygote 或网络就绪，所以 DNS 与引擎在这一阶段就拉起；`service.sh` 只按「是否已在跑」幂等补位，不重复启动。

</details>

## 开发

```powershell
# 编译设备二进制（arm64 静态）
cd src\ghfast
$env:CGO_ENABLED='0'; $env:GOOS='linux'; $env:GOARCH='arm64'
go build -trimpath -ldflags '-s -w' -o ..\..\bin\ghfast .

# 静态检查 + 出包（统一入口）
.\build.ps1 -Root .
```
