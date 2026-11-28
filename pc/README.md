# GitHub SNI Bypass (PC) — v3

Windows 版第三阶段：**hosts 钉定 + 本地 SOCKS（ciadpi）+ PAC 局部代理 + 网段重定向 + 定时刷新**。
点开程序默认什么都不做，所有改动都能一键还原，退出时自动收尾。

v3 新增的「网段重定向」解决 PAC 管不到的那一类：`git`、`npm`、GitHub Desktop、IDE 内置下载器——它们不读系统代理，但流量照样被拦 SNI。

## 安装

双击安装包 `GitHubSNIBypass-PC-v3-Setup.exe`，默认装到 `C:\Program Files\GitHub SNI Bypass PC`，会自动建桌面/开始菜单快捷方式、登记到「应用和功能」。卸载走同一个安装程序（`Uninstall.exe`），会先还原 PAC 和 hosts 段再删文件。

不想装也可以把下面这些文件解到任意目录直接用。

## 文件

- `GhsniPc.exe`：主程序（需管理员，改 hosts、装计划任务、改系统 PAC、装驱动都要）
- `ciadpi.exe`：byedpi 的 Windows 原生构建，本地 SOCKS 引擎，放同目录即可
- `WinDivert.dll` + `WinDivert64.sys`：网段重定向用的抓包驱动（官方 2.2.2-A x64，带签名）

## 用法

界面只有一个主按钮，点一下全开，再点一下全关。

- **一键启用**：刷表 → 测候选 IP → 写 hosts 钉定 → 起 ciadpi 本地代理 → 启用 PAC → 开启网段重定向 → 自动跑一遍直连和经代理的探测。四步哪步没成功会在日志里点名，其余照常开起来。
- **全部关闭并还原**：停重定向 → 停 PAC → 停代理 → 清掉 hosts 里的本程序段 → 刷 DNS，系统回到原样。
- 状态行直接显示链路：`钉定 26 条 · 代理 在跑 · PAC 已启用 · 重定向 开`。

勾上「高级」才会出现这几个补救按钮：自检（直连）、验证代理、装/卸定时刷新、回滚 hosts、干跑统计、日志目录。日常不用管。

## 网段重定向怎么做的
- 用 WinDivert 抓「从本机发出、目的端口 443、目的地址落在 15 个 GitHub 网段内」的包。
- 抓到 SYN 后把**源和目的整个对调**（源改成 GitHub IP:443，目的改成本机地址 + 一个临时本地端口），再按「从网络进来」的方向注入。Windows 会把它当一条真的入站连接交给本地监听口，原始目标 IP 从 `accept()` 的 peer 直接拿到，不用猜。
- 中继把这条连接接住，走 ciadpi 的 SOCKS（失败才退直连），对端回程包再对调地址注入回客户端，客户端全程无感（它以为自己连的就是 GitHub）。
- 这条通路是官方 `streamdump` 样例的做法（“把出站 TCP 连接反射成入站连接”），比“改成 127.0.0.1 再注入”可靠得多——后者在 Windows 上属于回环包，注入不被投递。

限制：

- 只处理 IPv4、只处理 443 端口、只处理配置里的 15 个网段。IPv6 和别的端口照旧直连。
- 每条被接管的连接占一个本地端口（1085 起连续 500 个），所以同目标并发几十条没问题，几百条会撞池上限；建流速率还有每秒 60 条的保护。
- ciadpi 自己发出的上游连接会被自动放行（按 PID 实时查，避开了“自己抓自己”的递归）。
- 退出/崩溃时驱动由系统自动卸载，不需要手动停服务；删掉 `WinDivert.dll`/`WinDivert64.sys` 即等于卸载。

## 命令行

- `GhsniPc.exe --refresh`：无界面跑一次刷新（计划任务用这个），退出码 0=成功。
- `GhsniPc.exe --install-task` / `--remove-task`：装/卸定时刷新。
- `GhsniPc.exe --enable-all` / `--disable-all`：命令行一键开/一键关，跟界面按钮同一套流程，退出码 0 表示四步全成。
- `GhsniPc.exe --restore`：无界面收尾一次（还原 PAC、清掉 hosts 里的本程序段、停掉 ciadpi）。卸载程序就是调这个。
- `GhsniPc.exe --redir-test <秒数> [dry|live]`：命令行跑一段重定向自测，`dry` 只统计不改包，结束后把 `ok/packets/syns/flows/rewritten` 写进 `C:\ProgramData\ghsni-pc\redir-report.txt`。
- 环境变量 `GHSNI_ROOT`、`GHSNI_HOSTS_OVERRIDE` 可把配置、日志、hosts 指到临时目录，用于测试不碰真机文件。

## 它改了什么（都可逆）

- hosts：只加一段带标记的块，**放在文件最前面**（Windows 取第一条匹配，放后面会被 520 同步段盖掉）。
- 注册表：只动 `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings\AutoConfigURL`，启用前把原值存进配置，停用时原样写回。
- 进程：ciadpi 只在启动代理时拉起，停止/退出时杀掉。
- 驱动：WinDivert 只在开启重定向时加载，关掉就没人用它。
- 计划任务：`GhsniPcRefresh`，只有你点「安装定时刷新」才会建；卸载时一并删掉。
- 备份：`C:\ProgramData\ghsni-pc\backups\` 保留最近 5 份 + 一份永久的 `hosts.orig.txt`。
- 日志与配置：`C:\ProgramData\ghsni-pc\`（`ghsni.log`、`config.json`、`ghsni.pac`、`redir-report.txt`）。

## 关闭

- 点 **停止重定向**：关掉 WinDivert 句柄，所有连接立刻回到系统默认路径。
- 点 **停用 PAC**：还原 AutoConfigURL，停掉 PAC 服务。
- 点 **停止代理**：杀掉 ciadpi。
- 点 **关闭并还原** / **回滚 hosts**：删掉或还原 hosts 段。
- 直接关窗口：程序会自动停重定向、停用 PAC、停掉 ciadpi。
- 全删：先还原，再删 exe、ciadpi.exe、两个 WinDivert 文件和 `C:\ProgramData\ghsni-pc`。

## 已知限制

- 本机已装 `SniShaper`（sing-tun 隧道）会接管全机 DNS，返回 `198.18.0.x` 假 IP。hosts 段在它之前生效，钉定仍然有效；但两边同时改网络时注意别互相打架。
- 重定向抓的是网段内 IP，所以域名解析结果必须落在网段里。如果某个域名被解析到网段外的 IP（例如走的是别的 CDN），这条连接不会被接管，仍然直连。
- 走自己 TLS 栈、又不读系统代理、还连到网段外 IP 的程序，仍然绕不过去；这种情况只能靠改 hosts 或设 `HTTPS_PROXY`。
- 未签名 exe，首次运行 SmartScreen 会拦：更多信息 → 仍要运行。

## 实测记录（本机）

- 同一 IP `20.205.243.161` 换 SNI：`api` / `github` / `codeload` 握手都 OK，只有 `uploads.github.com` 在 ~100ms 被回 `TLS alert: InternalError` —— 被拦的是 SNI，不是 IP，所以钉定救不了它。
- 走本地 SOCKS 后 `uploads` 连续 5/5 返回 302（0.51s）。
- 网段重定向实测（`--redir-test 55 live`）：`raw` 200（1.6s）、`api` 200（1.1s）、`github.com` 200（4.9s）、`objects` 404（与无重定向基线一致）；4 条连接 4 个流，`parseFails=0`，`upstreamErr=0`。
- 干跑（`dry`）能正确统计命中的 SYN，不改包、不影响真实流量。

## 自己编译

需要 .NET SDK 8 或 10（Windows x64）。

```
dotnet publish -c Release -r win-x64 --self-contained false -p:PublishSingleFile=true -o out-v3
```

发布目录里再放三样东西：`ciadpi.exe`（byedpi 的 Windows 构建）、`WinDivert.dll` 和 `WinDivert64.sys`（官方 2.2.2-A x64）。装机包源码在 `installer/`，同样一条 `dotnet publish` 产出单文件安装器，内置载荷来自 `src` 的发布结果。

主程序要管理员权限：改 hosts、改系统 PAC、装驱动、装计划任务都在这一条链上。