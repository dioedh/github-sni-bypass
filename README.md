# GitHub SNI Bypass (ciadpi)

ColorOS 定制模块（Magisk / KernelSU）：把 GitHub 受管域名的 443 流量在本机做证书反代，不做全局代理。

- **接管**：`nat OUTPUT` 精确重定向，不写 hosts、不改路由、不建 TUN
- **上游**：只用 GitHub 官方权威网段表，段内现场实测，取回即用
- **安装**：面具 / KernelSU 刷 zip → 重启一次

## 功能

| # | 功能 | 做什么 | 落在哪 |
|---|---|---|---|
| 1 | 443 重定向接管 | 在 `nat OUTPUT` 建 `GHFAST` 链，对 `uid 0` 放行，其余把 GitHub 的地址范围在 443 上重定向到本机。范围 = 权威段表（meta.json 的 `web`/`pages`）里非 /32 的 IPv4 段为主干（浏览器连段内哪一条都在链内，不看 DNS 回哪条），再补段外的域名解析地址与请求期实测地址。开机建一次，网络变化时重建，规则集空时补建，没变就不动链 | `lib/redirect.sh` |
| 2 | 证书注入 | 首次装机生成本机 CA（RSA 2048 / SHA-256 / 100 年，起算固定 2026-01-01 UTC、到期 2126-01-01 UTC；叶证书跟随同一窗口），就地装配进系统证书库并 bind 到 APEX；火狐另登记进 Conscrypt 用户库并打开「第三方证书根」 | `lib/cacert.sh` `lib/fftrust.sh` |
| 3 | 反代引擎 | `bin/ghfast` 听 `127.0.0.1:443` 与 `[::1]:443`，按 ClientHello 的 SNI 现签叶证书，连上游时改写或删掉 `server_name`；只服务清单内域名，不是开放代理 | `bin/ghfast` `src/ghfast` |
| 4 | 上游解析 | 跟随设备当前 53 端口的实际监听者（系统在管跟系统，被别人接管跟那个模块），不读系统 hosts；解析不出或解析到回环就判死换下一条 | `src/ghfast` |
| 5 | 连接池与多路复用 | 同一上游端点保留空闲连接 90 秒；上游支持 h2 时一条连接复用整页资源，谈不成降级 h1.1 | `src/ghfast/proxy.go` |
| 6 | 下载域镜像与切换 | `objects.githubusercontent.com` 与 `release-assets.githubusercontent.com` 默认交镜像站代取，资源 URL 全程留在原域，镜像不可达落回直连反代；「操作」页可按 `+` / `-` 在两域自身实测 IP 直连与镜像代取之间切换 | `src/ghfast/mirror.go` `action.sh` |
| 7 | 上游网段与实测 | 不拉第三方表、不建候选池；从 GitHub 官方网段表取段，段内并发枚举、逐条现场实测，测出即写入规则，测不出当场换下一条 | `src/ghfast/enum_fast.go` |
| 8 | 开机拉起 | `service.sh` 拉起引擎与守护进程，打点落 `run/svc.start`；运行期补挂证书库并做单实例守护 | `service.sh` |
| 9 | 自检链 | 每次开机 `boot-completed.sh` 拉一次 `selfcheck.sh`（同一 `boot_id` 只跑一次），结论落 `run/selfcheck.txt`，跑完即退 | `boot-completed.sh` `selfcheck.sh` |
| 10 | 「操作」按钮与下载切换 | 管理器里点「操作」跑 `action.sh`，只读打印进程、443 监听、规则条数、当前下载方式与最近日志；最下面给出 `+` / `-` 两个切换方向与可复制命令 | `action.sh` |

## 下载方式切换（只影响两个下载域）

在管理器点「操作」进去，最下面就是 `+` / `-` 两个方向。

| 动作 | 结果 |
| --- | --- |
| `+` | `objects` / `release-assets` 两域走镜像站代取（`gh-proxy.com`），字节由本机取回后按原域回吐 |
| `-` | 两域关闭镜像层，走自己的反代，按该域现场实测的 GitHub 官方 IP 取回 |
| 已是目标状态 | 直接打印「当前已是镜像 / 当前已是直连，跳过」，不做任何改动、不重启 |
| 生效方式 | 只写 `<state>/mirror.mode`，引擎在请求路径上按 1 秒缓存读取，切换不重启进程、不断 443 监听、不重建连接池 |
| 怎么执行 | `su -c 'sh /data/adb/modules/github-sni-bypass/action.sh +'`，减号同理换成 `-` |
| 持久性 | 状态落在 `/data/adb/github-sni-bypass`，重启手机后保持；删掉 `mirror.mode` 即回到默认（镜像开） |

`-` 之后如果用不动，是链路真实结果：这两族的真边缘（Fastly `185.199.x.133`）在本网络不可用，系统 DNS 只给 20.x 共享前置且对对象路径统一 301/400/405，直连常常拿不到字节，不是模块故障。

## 自检与验收

判据只有三项，其余（进程、端口、证书、可测地址数）作失败时的附诊断。

| 项 | 判据 | 结论位置 |
| --- | --- | --- |
| 接管在位 | 链已挂上，链内地址条数 ≥ 清单域数 × 60%，地址无重复 | `run/selfcheck.txt` |
| 取回可用 | 引擎走本机 443 真取 `github.com` 首页：2xx、正文 ≥ 100KB、首字节 ≤ 3s；再抽 3 条 githubassets 资源，全 2xx 且首字节 ≤ 3s | 同上 |
| 换网恢复 | 打一次换网等价标记（状态目录写 `refresh.now`），引擎消费后按换网处理重新取上游；标记被消费后 60 秒内必须重新取回成功 | 同上 |

`verify.sh` 用同一套三项判据做效果验收；失败时说明列自动附诊断（进程、清单域数、链内地址数、CA 入库、当下可测地址数）。

## 上游网段：从哪来、谁维护、跟我有什么关系

| 问题 | 答案 |
| --- | --- |
| 从哪来 | [点开直接看网段表：https://api.github.com/meta](https://api.github.com/meta) |
| 是什么 | GitHub 官方声明「哪些 IP 网段属于 GitHub」的清单 |
| 由谁提供、谁维护 | GitHub 官方（GitHub, Inc.）提供并维护 |
| 模块怎么用 | 内存留一份副本（2 小时重取一次），只在段内枚举、逐条现场实测，取回即用、取不回换下一条 |
| 与本模块的关系 | 只当输入。清单内容、准确性、增删与可用性全由官方决定，**与本模块及作者无关**；模块不生成、不修改、不判定段归属，也不对其变动或失效负责 |

官方改了段而本机没取到新清单时，表现就是该域暂时不通，属官方侧变化，不是模块故障。

## 安装

1. 面具 / KernelSU 里刷入 `github-sni-bypass-*.zip`；
2. 重启一次（证书在 `post-fs-data` 阶段装配，重定向规则由引擎在网络就绪后建，真重启才完整生效）；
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
| 范围 | 只处理 GitHub 相关域名，不代理其他站点；不是翻墙工具 |
| 限制 | 上游整段被封时无力回天；对做了证书固定（certificate pinning）的应用，自签证书会被拒 |

## 目录

| 路径 | 内容 |
| --- | --- |
| `bin/ghfast` | 反代引擎（aarch64 静态二进制，源码在 `src/ghfast`） |
| `conf/domains.conf` | 接管的域名（唯一真源） |
| `conf/config.conf` | 证书装配、火狐信任、转发模式、镜像站开关 |
| `lib/redirect.sh` | 443 精确重定向（`GHFAST` 链）与撤销 |
| `lib/hosts.sh` | 撤销历史版本写过的 hosts 钉定（不再钉定） |
| `lib/cacert.sh` | 系统证书库装配 |
| `lib/certack.sh` | 把 CA 登记为「已确认」，消掉系统那条证书监控通知 |
| `lib/fftrust.sh` | 火狐用户库登记 + 第三方根开关 |
| `lib/probe.sh` | 自检 / 验收探针（唯一判据实现：`redirect` / `fetch` / `diag`） |
| `post-fs-data.sh` | 最早装配证书库、撤历史 hosts |
| `service.sh` | 运行期补挂 + 单实例守护 |
| `boot-completed.sh` | 开机完成后拉一次自检 |
| `selfcheck.sh` | 模块自检链（接管在位、取回可用） |
| `verify.sh` | 效果验收（与自检同一套两项判据） |
| `action.sh` | 管理器「操作」按钮 |
| `features.md` | 功能清单（`check.ps1` 对账用） |

<details>
<summary>详细原理（折叠）</summary>

**重定向为什么用链**：规则由引擎按现场实测结果维护——开机建一次，网络变化时重建，规则集为空时补建；规则集没变就不动链，避免清链造成空窗。不写 `/system/etc/hosts`，`lib/hosts.sh` 只负责把历史版本写过的钉定撤干净。

**证书库为什么只增删不替换目录**：先复制进 `ca/store` 并回读校验（PEM 格式、md5 一致、张数不少于源库），再 bind 到 `/apex/com.android.conscrypt/cacerts` 与 `/system/etc/security/cacerts`。换掉源目录会让已挂载的命名空间读到 `//deleted`，全机信任链瞬间清空。

**火狐为什么要单独走一条**：火狐自带根库，不认系统库里新增的 CA，所以 `lib/fftrust.sh` 把 CA 登记进 Conscrypt 用户库（`/data/misc/keychain/cacerts-added` 与 `/data/misc/user/0/cacerts-added`），同时把「第三方证书根」开关置为 true，两样都到位才认。

**为什么够不着别的应用流量**：只把 GitHub 的地址范围（权威段表 `web`/`pages` 里非 /32 的 IPv4 段，加上段外的域名解析地址与实测地址）的 443 端口重定向到本机，微信、淘宝、抖音这类应用的流量完全按原路走。

**为什么不自带 DoH**：全局跟随设备 53 端口的实际接管者——先问 `127.0.0.1:53`（内核 REDIRECT 会把包交给真正处理 53 的程序，可能是 AdGuard 这类模块），再从 `/proc/net/udp{,6}` 补上绑在具体地址上的 `:0035` 监听者；不叠加公共 DNS、不读系统 hosts，避免多源解析互相打架。

**镜像为什么不做 302 跳转**：GitHub 的 CSP 只认原域，把请求 302 到镜像域，脚本和样式会被直接拒绝执行；所以字节由本机取回后按原域回吐，query 原样保留。

**上游为什么必须现场实测**：同一上游端点复用前不只看 TCP 连通，真实请求取不回（超时 / 重置 / 正文与 `Content-Length` 不符）就当场作废该端点，按本次请求路径重测换人再发一次；测出的截断正文不交给浏览器。

**为什么不分协议族先后**：A 与 AAAA 一视同仁，v4/v6 由现场实测结果决定，不做优先或排除。

</details>

## 开发

```powershell
# 编译设备二进制（arm64 静态）
cd src\ghfast
$env:CGO_ENABLED='0'; $env:GOOS='linux'; $env:GOARCH='arm64'
go build -trimpath -ldflags '-s -w' -o ..\..\bin\ghfast .

# 静态检查 + 出包（统一入口）
.\tools\build.ps1 -Root .\modules\github-sni-bypass -Json
```
