# 功能清单

这个模块对外提供哪些功能，一行一个。`tools/build.ps1` 会拿这张表核对“每个功能是不是真有对应的检查”。

口径（2027-01-01 重建后）：只保留“用户能不能用”的检查项，前提条件（进程、端口、证书文件本身）不单列，失败时由 `verify.sh` 的 diag 段附在说明里。

| 功能 | 由谁保证 | 说明 |
|---|---|---|
| 接管在位 | verify | nat OUTPUT 挂着 GHFAST；链内 443 有 REDIRECT；链首有 uid 0 放行（否则引擎自己出站会被卷回来） |
| 引擎监听 | verify | 127.0.0.1:443 有 LISTEN，接管入口活着 |
| 主站取回 | verify | 走真实应用路径（`su 2000`，root 出站绕开模块）取 github.com 首页：200 且正文 ≥ 50KB |
| 子域取回 | verify | 同一条路径取 raw.githubusercontent.com 一个文件：200 且正文 ≥ 100 字节 |
| 下载域取回 | verify | codeload 取小编译包前 1KB（Range）：200/206 即算拿到字节，不测整包速度；不用超大包当探针（镜像站对超大文件不回响应头） |
| 证书入库 | verify | `/system/etc/security/cacerts` 或 APEX 库里有 `<CA hash>.0` |
| 开机拉起 | lifecycle | `run/svc.start` 打点存在，`setsid` 起的引擎常驻 |
| 证书库装配 | lifecycle | `lib/cacert.sh` 幂等补挂进系统库，日志落 `ghrp-ca.log` |
| 火狐信任 | verify | 两个 Conscrypt 用户库各有一张与 `ca.der` 同内容的证书，且 Fenix 开关库与 Gecko `user.js` 两处开关为 true（火狐不认系统库新增 CA，缺这件就报 unknown CA） |
| AdGuard 上游注入 | verify | 有启用的 AdGuardHome 时，6 个基域必须逐个指到 `127.0.0.1:15353`；缺一条 GitHub 就回它的原上游（实测会超时）。没有 AdGuard 时本项记「不适用」 |
| 53 通路 | verify | 53 上来的查询必须落到真在听的端口：有 nat 改道就比改道目标与监听，没有改道就查 `127.0.0.1:53`。专抓「nat 指向空端口」这种整机解析全断的状态 |

第二列只认三种值：

- `verify` —— 由根目录 `verify.sh` 的检查项保证，名称必须与 `名称|OK|` 输出一致。
- `lifecycle` —— 由生命周期脚本加打点保证。
- `manual` —— 只能人工确认或在失败诊断里看，机器不单独判。
