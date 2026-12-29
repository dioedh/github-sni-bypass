# GitHub SNI Bypass (ciadpi)

Magisk / KernelSU 模块：给 GitHub 相关域名在本机开一条证书反代通道。

## 这是什么

国内网络下 GitHub 常常能解析、连不上，或下载一动就断。本模块把 GitHub 相关域名钉到手机本地，
在本机 443 端口终止 TLS、用自签 CA 现签叶证书，再按域名连上游真实地址，把内容原样交给应用。

**不做全局代理**：不改路由、不建 TUN、不动防火墙，只覆盖 `conf/domains.conf` 里那些域名的
`/system/etc/hosts` 行。微信、淘宝、抖音这类应用的流量完全按原路走。

**做不到的**：它不是翻墙工具，只帮 GitHub 相关域名；上游整段被封时本模块也无力回天；
对做了证书固定（certificate pinning）的应用，自签证书会被它拒绝。

## 功能

**1. hosts 钉定**
`lib/hosts.sh` 按 `conf/domains.conf` 生成 hosts 块，`127.0.0.1` 与 `::1` 各一行，在 init 的挂载
命名空间里 bind 到 `/system/etc/hosts`，之后所有应用解析这些域名都落到本机。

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
连上游时按云端条目改写或删掉 ClientHello 里的 `server_name`，不再向上游暴露真实域名。
只服务清单里（及其子域）的域名，清单外的一律不签证书、不转发——不是开放代理。

**4. 上游解析**
全局跟随设备当前的 53 监听者：读 `/proc/net/udp{,6}` 取 `:0035` 的监听地址，直接向它发 DNS 查询，
不读系统 hosts（避免解析回自己）。系统在管就跟随系统，被别的解析模块接管就跟随那个模块。
53 上没人应答时才用内置备选：DoH `doh.pub` / `120.53.53.53` → `dns.alidns.com` → `dns.google`，
再退 UDP `223.5.5.5` / `119.29.29.29` / `114.114.114.114`。查询先 AAAA 再 A，v6 结果排在前面。
解析出回环即判为污染，直接放弃这条，绝不连回自己。

**5. 连接池与多路复用**
443 走 HTTP 反代，同一上游端点保留空闲连接 90 秒；上游支持 h2 时一条连接多路复用整页资源，
不再每个 CSS/JS/图片各握手一次。客户端谈成 h2 就按 h2 转，谈不成降级 h1，不断连。

**6. 下载域镜像**
`objects.githubusercontent.com` 与 `release-assets.githubusercontent.com` 两个下载域交给镜像站代取：
`https://<站>/https://<原域><路径>`，query 原样保留，字节由本机取回后按原域回吐。
资源 URL 全程留在原域——GitHub 的 CSP 只认原域，把请求 302 到镜像域，脚本和样式会被直接拒绝执行。
镜像站不可达或跳站外时自动落回直连反代，不阻断。站名空即整体关闭，行为与没有这一层完全一致。

**7. 云端条目**
开机拉一次加速配置，只取 Github 分组，落成 `域名 → 上游地址 + ServerName` 表，之后每 6 小时刷新；
条目给了上游 IP 就直连、不解析域名，没给就走第 4 条那条解析路径。云端不可用时沿用盘上上一份。

**8. 自检链**
每次开机 `boot-completed.sh` 拉一次 `selfcheck.sh`（同一 `boot_id` 只跑一次），结论落
`/data/adb/github-sni-bypass/run/selfcheck.txt`：模块文件、数据目录、反代引擎、hosts 钉定、
证书入库、443 监听、本地 TLS。跑完即退，不留常驻进程。

**9. 「操作」按钮**
面具管理器点「操作」跑 `action.sh`：打印引擎进程、443 监听、受管域名与 hosts 落地行数、
下载域镜像配置、云端条目数、最近日志。只读状态，不改配置。

## 安装

1. 面具 / KernelSU 里刷入 `github-sni-bypass-v*.zip`；
2. 重启一次（证书与 hosts 都在 `post-fs-data` 阶段装配，必须真重启才完整生效）；
3. 系统设置里能看到一张名为 `GitHub Accel CA` 的证书，说明装配成功。

不重启也能用：`service.sh` 会再补挂一次 hosts 与证书库，只是已经在跑的应用要重开。

## 卸载

面具里卸载即可。`uninstall.sh` 先卸掉 hosts 与证书库的 bind 挂载、停掉守护进程，
再删 `/data/adb/github-sni-bypass`，不留指向 `//deleted` 的空挂载。

## 适用范围

- 基于 ColorOS 实测；其他机型与面具版本自测。
- 只支持 Magisk / KernelSU 的 zip 模块形态，没有 LSPosed 版本。
- 只处理 GitHub 相关域名，不代理其他站点。

## 目录

```
github-sni-bypass/
├─ bin/ghfast              反代引擎（aarch64 静态二进制，源码在 src/ghfast）
├─ conf/domains.conf       接管的域名（唯一真源）
├─ conf/config.conf        证书装配、火狐信任、云端、转发模式、镜像站开关
├─ lib/hosts.sh            hosts 生成与 bind
├─ lib/cacert.sh           系统证书库装配
├─ lib/certack.sh          把 CA 登记为「已确认」，消掉系统那条证书监控通知
├─ lib/fftrust.sh          火狐用户库登记 + 第三方根开关
├─ lib/probe.sh            自检/验收探针（唯一判据实现）
├─ post-fs-data.sh         最早装配 hosts + 证书库
├─ service.sh              运行期补挂 + 单实例守护
├─ boot-completed.sh       开机完成后拉一次自检
├─ selfcheck.sh            模块自检链
├─ verify.sh               效果验收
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
