# 功能清单

这个模块对外提供哪些功能，一行一个。`check.ps1` 拿这张表核对「每个功能是否真有对应的检查」，防止新功能加上去了、`verify.sh` 还是老样子，结果一路全绿而那条功能从没被验证过。

三列含义：`verify` = 由根目录 `verify.sh` 的同名检查项保证；`lifecycle` = 由生命周期脚本的打点保证（如 `run/svc.start`）；`manual` = 只能人工确认。

| 功能 | 由谁保证 | 说明 |
|---|---|---|
| 模块在位 | verify | `module.prop` 可读、模块目录已落位 |
| 监听1081 | verify | 代理端口可连 |
| 规则条数 | verify | 443 重定向规则已铺开 |
| 加速表 | verify | `GHACC=0` 时验「表已停用且受管域确实落到 hosts」；`GHACC=1` 时验表龄在有效期内 |
| 解析纠正 | verify | 接管的域与 `hosts` 实际内容逐条一致；全部不需要接管也算通过 |
| 主站连通 | verify | `github.com` 用户路径实测 |
| raw域 | verify | `raw.githubusercontent.com` 实测 |
| 开机拉起 | lifecycle | `service.sh` 写 `run/svc.start` / `run/svc.end` |
| 哨兵单实例 | lifecycle | 同名进程按 PID 选主，重复启动会自己退出 |
| 哨兵自检 | manual | 单实例哨兵定时巡检，进程或规则缺失时重拉 `service.sh` |
| TLS 分片 | manual | `ciadpi` 按 `-r 1+s:4` 切分 TLS 记录，只在真机访问时体现；切法轮换默认关闭（`ST_DESYNC=0`），形态固定为 `ARGS` 那一套，兜底时手动 `sh desync.sh next` |
| 解析选路 | manual | 三家 DoH 合并候选（含内置主站池），逐条探通后各量一段吞吐；候选分「加速表」与「直连」两类，两者都通时按表优先，但表须达到 `max(ST_MIN_KBPS, 本轮最快者 1/4)`，不达标这一轮只用直连；表是唯一探通者时仍用它 |
| 根证书 | verify | 本地 CA 已挂进系统证书库，浏览器才肯信任反代 |
| 反代监听 | verify | `127.0.0.1:443` 在听，且只绑回环 |
| 反代直取 | verify | 带 CA 校验经反代实测取到主页 |
| hosts接管 | verify | 反代在线时受管域在 `hosts` 里指向本机 |
| 上游预检 | manual | 每个上游候选先做完整 TLS 握手并验链，验不过当场换下一个；握不过的 IP 记 10 分钟黑名单，回环与私有地址不进候选 |
| 连接复用 | manual | 浏览器页面的几十个子请求收敛到少量长连接，握手次数决定首屏快慢 |
| 证书免维护 | manual | 根与叶子均按 100 年签发，不需要续签
| 分层观测 | manual | 启动各阶段（ciadpi / 反代 / 规则对账 / 全程）、每域解析选路、切法变更的耗时写进 `/data/adb/github-sni-bypass/log/stage.log`；只记不改，`STAGE_LOG=0` 可关 |
| 受管域兜底 | manual | 反代在线时按 `GHRP_DOMAINS` 全额落地 `127.0.0.1`，某域本轮未探通也不会从 `hosts` 消失；非受管域未命中先沿用上一轮 IP，连续 `RS_HOLD_MAX` 轮不通才丢弃 |
| 不可解域标注 | manual | `gist.github.com`、`ssh.github.com` 归 blocked 组（网络侧按 SNI / 协议拦截，换 IP、分片、反代均无效），不算失败也不触发换 IP；`pipelines.actions.githubusercontent.com` 归 services 组排除（签名 URL，接管即坏）。三者都有替代通路，见 README「不处理的域」
| 日志上限 | manual | 主日志 200KB、`ghrp.log` 8MB（`GHLOG_MAX`），统一由 `log_rotate` 处理：主日志 mv 轮转留 `.1`，`ghrp.log` 原地截断（进程长期持有 fd，mv 会让写入落到旧 inode） |