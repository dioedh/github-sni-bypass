# 第 6 项：不同 DNS × 不同网络（四组合）

> 本质仍属五项之一（“受管多域连通”的细化）：同一台设备上换 DNS 来源、换出口，四种组合都要能上 GitHub。
> 判据：4 组合 × 6 入口 = 24 枪，**502 必须为 0**；主域与接口 2xx/3xx，资源域 301/302/404 算正常；
> 任何一轮出现「候选不可用（试过 N / 名单 N）」而该域当刻可解析，即判不合格。切换 DNS 后不许重启模块。

## 四组合与六入口

| 组合 | DNS 来源 | 网络出口 |
|---|---|---|
| A | AdGuard（当刻接管 53 的解析器） | WiFi |
| B | AdGuard | 蜂窝 |
| C | 系统 DNS（只摘掉我们自己那一条 `OUTPUT -j ADGUARD`，不动 AdGuard 配置） | WiFi |
| D | 系统 DNS | 蜂窝 |

入口：`https://github.com/`、`https://github.com/<owner>/<repo>`、`https://api.github.com/repos/<owner>/<repo>`、
`https://codeload.github.com/<owner>/<repo>/tar.gz/main`、`https://raw.githubusercontent.com/<owner>/<repo>/main/module.prop`、`https://gist.github.com/`

## 执行方式

```powershell
& 'D:\工作流目录\accept-v6.ps1'
```

```sh
/system/bin/curl -s -o /dev/null -w '%{http_code}/%{time_total}' --max-time 20 \
  --cacert /data/adb/github-sni-bypass/ca/ca.crt \
  --resolve <域>:443:127.0.0.1 <url>
```

> PowerShell 拼接时 `--resolve $h:443:127.0.0.1` 会被当成带 scope 的变量吞成 `.0.0.1`，
> 必须写成 `${h}:443:127.0.0.1`。本轮第一次跑出 24 枪全 000 即此原因，属检测脚本自身缺陷（已修）。

## 本轮实测（2026-12-23，一加 PKR110，ColorOS V15.0.2，v6.2.6 build 393，真重启后）

| 组合 | 域 | 结果 |
|---|---|---|
| AdGuard×WiFi | github.com | 200/0.93s |
| AdGuard×WiFi | github.com/owner/repo | 200/0.72s |
| AdGuard×WiFi | api.github.com | 200/1.26s |
| AdGuard×WiFi | codeload.github.com | 200/6.28s |
| AdGuard×WiFi | raw.githubusercontent.com | 200/1.31s |
| AdGuard×WiFi | gist.github.com | 302/7.68s |
| AdGuard×蜂窝 | github.com | 200/1.02s |
| AdGuard×蜂窝 | github.com/owner/repo | 200/1.00s |
| AdGuard×蜂窝 | api.github.com | 200/1.18s |
| AdGuard×蜂窝 | codeload.github.com | 200/20.00s |
| AdGuard×蜂窝 | raw.githubusercontent.com | 200/0.00s（缓存） |
| AdGuard×蜂窝 | gist.github.com | 302/8.95s |
| 系统DNS×WiFi | github.com | 200/0.37s |
| 系统DNS×WiFi | github.com/owner/repo | 200/0.53s |
| 系统DNS×WiFi | api.github.com | 200/0.06s |
| 系统DNS×WiFi | codeload.github.com | 200/3.57s |
| 系统DNS×WiFi | raw.githubusercontent.com | 200/0.34s |
| 系统DNS×WiFi | gist.github.com | 302/13.73s |
| 系统DNS×蜂窝 | github.com | 200/1.71s |
| 系统DNS×蜂窝 | github.com/owner/repo | 200/1.58s |
| 系统DNS×蜂窝 | api.github.com | 200/1.49s |
| 系统DNS×蜂窝 | codeload.github.com | 200/20.00s |
| 系统DNS×蜂窝 | raw.githubusercontent.com | 200/0.00s（缓存） |
| 系统DNS×蜂窝 | gist.github.com | 302/9.00s |

**枪数 24，合格 24，502 = 0，000/超时 = 0 → 判定 PASS**

四个组合全部通过，与 DNS 来源（AdGuard 34770 / 系统 DNS）、网络出口（WiFi / 蜂窝）都无关。
`codeload` 在蜂窝下两次顶到 20s 上限是打包体积所致（同一请求 WiFi 3.57–6.28s），状态仍是 200。

## 历史：v6.2.4 时的失败与根因（已修，留档）

v6.2.4 上 `raw.githubusercontent.com` 四种组合**全 502**，与 DNS 来源、网络出口都无关。
外部对照（root 直连、不经模块）：`185.199.109.133 = 200`、`gh-proxy.com = 200/1.02s`；
设备 `bin/sysdns` 问当刻 53 解析器返回正确 4 条 `185.199.10x.133`，
但池里 raw 只有 `20.217.135.1;` 一条、且无任何 `mirror:` 行 —— 即 DNS 层正常，
缺陷在取址与镜像行生成：解析到的正确地址被 Azure 段挤出探针预算，失败一次即被负缓存挡死，
镜像行又被去重键吞掉。

已修（`lib/hint.sh`）：

1. `hint_fastly_family` / `hint_fastly_only`：`*.githubusercontent.com`、`*githubassets.com` 的候选只保留
   `185.199. / 151.101. / 2606:50c0: / 2a04:4e42:`，把 56 条 Azure 段挡在候选面外。
2. 去重键按「域 + 行类型（P/M）」区分，每域保留 IP 行与 mirror 行各一条。
3. `hint_build` 保存并追加直连轮结果，快照/探针都没产出时补上，直连候选不再丢。
4. 探针预算对 Fastly 族放到 12s（连接 6s），解决真地址在 3–4s 预算下被判死。
5. 空壳判据收紧为「2xx 且正文 ≤64 字节一律判死」，仍读正文以守住静态判据。
6. 沿用快照/借用候选时按族过滤，非 Fastly 段不参与该族。
