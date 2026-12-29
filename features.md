# 功能清单

这个模块对外提供哪些功能，一行一个。`tools/build.ps1` 会拿这张表核对"每个功能是不是真有对应的检查"。

| 功能 | 由谁保证 | 说明 |
|---|---|---|
| 模块文件 | verify | module.prop 可读 |
| 反代引擎 | verify | bin/ghfast 可执行，conf/domains.conf 非空 |
| hosts钉定 | verify | 系统生效的 /system/etc/hosts 里有 `127.0.0.1 github.com` |
| 证书入库 | verify | 本机 CA 指纹文件出现在 /system/etc/security/cacerts 或 APEX 证书库 |
| 443监听 | verify | 内核 LISTEN 状态里有 127.0.0.1:443 或 [::1]:443 |
| 本地TLS | verify | 用系统证书库对 github.com 做一次真实 TLS 校验通过 |
| 开机拉起 | lifecycle | run/svc.start 打点存在，守护进程存活 |
| 证书库装配 | lifecycle | 旧模块 v6.2.4 的 lib/cacert.sh 原样搬入，run 之外由 ca_install_all 幂等补挂，日志落 ghrp-ca.log |
| 自检链 | lifecycle | run/selfcheck.txt 每次开机一份，结论行可见 |

第二列只认三种值：

- `verify` —— 由根目录 `verify.sh` 的检查项保证，名称必须与 `名称|OK|` 输出一致。
- `lifecycle` —— 由生命周期脚本加打点保证，比如"开机拉起"看的是 `/data/adb/<id>/run/svc.start`。
- `manual` —— 只能人工确认，机器不管。
