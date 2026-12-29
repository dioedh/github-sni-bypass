# 设计说明

本模块是 `github-sni-bypass` 的新实现：加速语义搬自 上游实现，
证书挂载搬自本仓库旧版的 `lib/cacert.sh` / `lib/certack.sh`。

- 引擎：`src/ghfast`（Go，静态 arm64），唯一实现在 `bin/ghfast`
- 受管域名：`conf/domains.conf`（唯一真源）
- 解析：全局跟随设备 53 监听者，内置 DNS/DoH 列表仅作 53 无人应答时的备选
- 证书：模块自签 CA，开机由 `lib/cacert.sh` 挂进系统信任锚
- 通道：443 TLS 终止反代（本地按 SNI 现签、上游改写 ClientHello 不带真实 SNI、上游证书放行）、80 跳 443、22/9418 纯 TCP 中继
- 自检：`selfcheck.sh` 七项，结论落 `/data/adb/github-sni-bypass/run/selfcheck.txt`
