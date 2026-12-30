# GitHub SNI Bypass (ciadpi)

ColorOS 定制模块（Magisk / KernelSU）：给 GitHub 相关域名在本机开一条证书反代通道。

## 这是什么

国内网络下 GitHub 常常能解析、连不上，或下载一动就断。本模块把 GitHub 受管域名的 443 流量
重定向到手机本机，在本机 443 端口终止 TLS、用自签 CA 现签叶证书，再按域名连现场实测出来的
上游地址，把内容原样交给应用。

**不做全局代理**：不改路由、不建 TUN、不动系统 hosts，只把 `conf/domains.conf` 里那些域名
解析出的地址的 443 端口重定向到本机。微信、淘宝、抖音这类应用的流量完全按原路走。

**做不到的**：它不是翻墙工具，只帮 GitHub 相关域名；上游整段被封时本模块也无力回天；
对做了证书固定（certificate pinning）的应用，自签证书会被它拒绝。

## 功能

**1. 443 精确重定向接管**
`lib/redirect.sh` 在 `nat OUTPUT` 建 `GHFAST` 链：对本模块自己（`uid 0`）放行，其余把
受管域名解析出的地址在 443 上重定向到本机。规则由引擎按现场实测结果维护——开机建一次，
网络变化时重建，规则集为空时补建；规则集没变就不动链，避免清链造成空窗。
不写 `/system/etc/hosts`（`lib/hosts.sh` 只负责把历史版本写过的钉定撤干净）。

**2. 证书注入**
首次装机生成本机 CA（RSA 2048 / SHA-256 / 10 年），`lib/cacert.sh` 把它连同系统原有证书一起
装配进系统证书库：先复制进 `ca/store` 并回读校验（PEM 格式、md5 一致、张数不少于源库），再 bind 到
`/apex/com.android.conscrypt/cacerts` 与 `/system/etc/security/cacerts`。证书库只做就地增删，
目录本身永不替换——换掉源目录会让已挂载的命名空间读到 `//deleted`，全机信任链瞬间清空。

火狐自带根库，不认系统库里新增的 CA，所以另走一条：`lib/fftrust.sh` 把 CA 登记进 Conscrypt 用户库
（`/data/misc/keychain/cacerts-added` 与 `/data/misc/user/0/cacerts-added`），同时把火狐的
「第三方证书根」开关置为 true。两样都到位，火狐才认。

**3. 反代引擎**
`bin/ghfast` 听 `127.0.0.1:443` 与 `[::1]:443`，按 ClientHello 的 SNI 现签叶证书。
连上游时改写或删掉 ClientHello 里的 `server_name`，不向上游暴露真实域名。
只服务清单里（及其子域）的域名，清单外的一律不签证书、不转发——不是开放代理。

**4. 上游解析**
全局跟随设备当前的 53 监听者：读 `/proc/net/udp{,6}` 取 `:0035` 的监听地址，直接向它发查询，
不读系统 hosts（避免解析回自己）。系统在管就跟随系统，被别的解析模块接管就跟随那个模块。
解析不出、解析到回环（污染）就当场判这条死、换下一条，不自带 DoH、不叠加公共 DNS。

**5. 连接池与多路复用**
443 走 HTTP 反代（`GHRP_MODE=http`），同一上游端点保留空闲连接 90 秒；上游支持 h2 时一条连接
多路复用整页资源，不再每个 CSS/JS/图片各握手一次。客户端谈成 h2 就按 h2 转，谈不成降级 h1。
`GHRP_MODE=relay` 是出问题时的字节直通回退。

**6. 下载域镜像**
`objects.githubusercontent.com` 与 `release-assets.githubusercontent.com` 两个下载域交给镜像站代取：
`https://<站>/https://<原域><路径>`，query 原样保留，字节由本机取回后按原域回吐。
资源 URL 全程留在原域——GitHub 的 CSP 只认原域，把请求 302 到镜像域，脚本和样式会被直接拒绝执行。
镜像站不可达或跳站外时自动落回直连反代，不阻断。站名空即整体关闭。

**7. 上游网段：来自 GitHub 官方，本模块只做现场实测**
模块不拉任何第三方 IP 表、不建候选池，也不自己维护任何地址清单。上游网段的唯一来源是
GitHub 官方公布的权威网段清单 —— [点开直接看网段表：https://api.github.com/meta](https://api.github.com/meta)。这份清单**由 GitHub 官方
（GitHub, Inc.）提供并维护**，作用是声明哪些 IP 网段属于 GitHub 自己。

模块只把它当输入用：内存里留一份副本（2 小时重取一次），在这些段内并发枚举，逐条现场实测——
该地址能不能真把域名内容送回来、延迟是否正常。测出来立刻写进重定向规则集，测不出当场判死换
下一条，绝不复用死地址。

清单的内容、准确性、增删与可用性全部由 GitHub 官方决定，**与本模块及作者无关**：模块既不
生成、不修改、也不判定段归属，不对其变动或失效负责。官方改了段而本机没取到新清单时，表现就是
该域暂时不通，属官方侧变化，不是模块故障。

**8. 开机拉起与自检链**
开机由 `service.sh` 拉起引擎与守护进程，打点落 `run/svc.start`；每次开机 `boot-completed.sh` 拉一次 `selfcheck.sh`（同一 `boot_id` 只跑一次），结论落
`/data/adb/github-sni-bypass/run/selfcheck.txt`。判据只有两项：
`接管在位`（规则挂上且地址覆盖达标、无重复）、`取回可用`（引擎走本机 443 真取 github.com 首页，
2xx / 正文 ≥100KB / 首字节 ≤3s，并抽 3 条页面引用的 githubassets 资源全 2xx）。
失败时说明列自动附诊断（进程、清单域数、链内地址数、CA 入库、当下可测地址数）。跑完即退。

**9. 「操作」按钮**
面具管理器点「操作」跑 `action.sh`：打印引擎进程、443 监听、受管域名与重定向规则条数、
下载域镜像配置、最近日志。只读状态，不改配置。

## 安装

1. 面具 / KernelSU 里刷入 `github-sni-bypass-*.zip`；
2. 重启一次（证书在 `post-fs-data` 阶段装配，重定向规则由引擎在网络就绪后建，真重启才完整生效）；
3. 系统设置里能看到一张名为 `GitHub Accel CA` 的证书，说明装配成功。

不重启也能用：`service.sh` 会再补挂一次证书库并拉起引擎，只是已经在跑的应用要重开。

## 卸载

面具里卸载即可。`uninstall.sh` 先撤掉 `GHFAST` 重定向链、卸掉证书库 bind 挂载、停掉引擎，
再删 `/data/adb/github-sni-bypass`，不留指向 `//deleted` 的空挂载。

## 适用范围

- **为 ColorOS 定制**：基于 ColorOS 15 实测（一加 PKR110 / Android 15）。其他定制系统
  （MIUI / HyperOS / OriginOS / Flyme 等）未适配——证书库布局、APEX 挂载与命名空间处理可能不同，需自测。
- 只支持 Magisk / KernelSU 的 zip 模块形态，没有 LSPosed 版本。
- 只处理 GitHub 相关域名，不代理其他站点。

## 目录

```
github-sni-bypass/
├─ bin/ghfast              反代引擎（aarch64 静态二进制，源码在 src/ghfast）
├─ conf/domains.conf       接管的域名（唯一真源）
├─ conf/config.conf        证书装配、火狐信任、转发模式、镜像站开关
├─ lib/redirect.sh         443 精确重定向（GHFAST 链）与撤销
├─ lib/hosts.sh            撤销历史版本写过的 hosts 钉定（不再钉定）
├─ lib/cacert.sh           系统证书库装配
├─ lib/certack.sh          把 CA 登记为「已确认」，消掉系统那条证书监控通知
├─ lib/fftrust.sh          火狐用户库登记 + 第三方根开关
├─ lib/probe.sh            自检/验收探针（唯一判据实现：redirect / fetch / diag）
├─ post-fs-data.sh         最早装配证书库、撤历史 hosts
├─ service.sh              运行期补挂 + 单实例守护
├─ boot-completed.sh       开机完成后拉一次自检
├─ selfcheck.sh            模块自检链（接管在位、取回可用）
├─ verify.sh               效果验收（与自检同一套两项判据）
├─ action.sh               管理器「操作」按钮
└─ features.md             功能清单（check.ps1 对账用）
```

## 开发

```powershell
# 编译设备二进制（arm64 静态）
cd src\ghfast
$env:CGO_ENABLED='0'; $env:GOOS='linux'; $env:GOARCH='arm64'
go build -trimpath -ldflags '-s -w' -o ..\..\bin\ghfast .

# 静态检查 + 出包（统一入口）
.\tools\build.ps1 -Root .\modules\github-sni-bypass -Json
```
