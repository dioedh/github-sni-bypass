# 功能清单

这个模块对外提供哪些功能，一行一个。`tools/build.ps1` 会拿这张表核对"每个功能是不是真有对应的检查"。

判据口径（2026-12-30 重定）：只保留"用户能不能用"的两项，前提条件（进程、端口、证书、上游地址）
不再单列成检查项，降级为失败时由 `lib/probe.sh diag` 附在说明里的诊断。

| 功能 | 由谁保证 | 说明 |
|---|---|---|
| 接管在位 | verify | nat OUTPUT 挂 GHFAST 链；链内地址条数 ≥ 清单域数 × 60%；地址无重复 |
| 取回可用 | verify | 引擎走本机 443 取 github.com 首页：2xx、正文 ≥ 100KB、首字节 ≤ 3s；再从首页抽 3 条 githubassets 资源，全 2xx 且首字节 ≤ 3s |
| 引擎与监听 | manual | 进程单实例、127.0.0.1:443 与 [::1]:443 双栈 LISTEN；前提条件，失败时由 diag 给出 |
| 证书入库 | manual | CA 指纹出现在 /system/etc/security/cacerts 或 APEX 证书库；前提条件，失败时由 diag 给出 |
| 开机拉起 | lifecycle | run/svc.start 打点存在，守护进程存活 |
| 证书库装配 | lifecycle | lib/cacert.sh 幂等补挂进系统证书库，日志落 ghrp-ca.log |
| 自检链 | lifecycle | run/selfcheck.txt 每次开机一份，结论行可见 |

第二列只认三种值：

- `verify` —— 由根目录 `verify.sh` 的检查项保证，名称必须与 `名称|OK|` 输出一致。
- `lifecycle` —— 由生命周期脚本加打点保证，比如"开机拉起"看的是 `/data/adb/<id>/run/svc.start`。
- `manual` —— 只能人工确认或在失败诊断里看，机器不单独判。
