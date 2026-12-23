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

## 本轮实测（2026-12-23，一加 PKR110，ColorOS V15.0.2，v6.2.4 build 391）

| 组合 | 域 | 结果 |
|---|---|---|
| AdGuard×WiFi | github.com | 200/0.91s |
| AdGuard×WiFi | github.com/owner/repo | 200/0.35s |
| AdGuard×WiFi | api.github.com | 200/1.26s |
| AdGuard×WiFi | codeload.github.com | 200/5.44s |
| AdGuard×WiFi | raw.githubusercontent.com | **502/1.85s** |
| AdGuard×WiFi | gist.github.com | 200/14.39s |
| AdGuard×蜂窝 | github.com | 200/3.42s |
| AdGuard×蜂窝 | github.com/owner/repo | 200/3.32s |
| AdGuard×蜂窝 | api.github.com | 200/1.48s |
| AdGuard×蜂窝 | codeload.github.com | 200/20.00s |
| AdGuard×蜂窝 | raw.githubusercontent.com | **502/4.73s** |
| AdGuard×蜂窝 | gist.github.com | 200/17.24s |
| 系统DNS×WiFi | github.com | 200/3.32s |
| 系统DNS×WiFi | github.com/owner/repo | 200/0.87s |
| 系统DNS×WiFi | api.github.com | 200/0.95s |
| 系统DNS×WiFi | codeload.github.com | 200/17.39s |
| 系统DNS×WiFi | raw.githubusercontent.com | **502/3.20s** |
| 系统DNS×WiFi | gist.github.com | 302/7.67s |
| 系统DNS×蜂窝 | github.com | 200/7.64s |
| 系统DNS×蜂窝 | github.com/owner/repo | 200/3.91s |
| 系统DNS×蜂窝 | api.github.com | 200/4.88s |
| 系统DNS×蜂窝 | codeload.github.com | 200/20.00s |
| 系统DNS×蜂窝 | raw.githubusercontent.com | **502/3.89s** |
| 系统DNS×蜂窝 | gist.github.com | 200/19.99s |

**枪数 24，合格 20，502 = 4，000/超时 = 0 → 判定 FAIL**

## 唯一失败点与根因

失败点是 `raw.githubusercontent.com`，四种组合全 502，与 DNS 来源、网络出口均无关。

外部对照（同一时刻，root 直连、不经模块）：

```
185.199.108.133 = 000/8.0s      185.199.109.133 = 200/8.0s
185.199.110.133 = 200/1.83s     gh-proxy.com    = 200/1.02s（镜像站对具体文件可用）
经模块 raw      = 502/3.19s
```

设备自带 `bin/sysdns` 问当刻接管 53 的解析器（127.0.0.1:30706），结果正常：

```
raw.githubusercontent.com  → 185.199.110.133 / 185.199.108.133 / 185.199.109.133 / 185.199.111.133
gh-proxy.com               → 104.18.42.54 / 104.18.40.152 / 104.18.33.196 / 172.64.154.60 ...
```

而池内实际是：

```
raw.githubusercontent.com 20.217.135.1;        ← 只有 1 条，且不是解析给出的任何一条
（池内无 mirror: 行）                           ← 镜像行整批缺失
```

日志：

```
边缘对 raw.githubusercontent.com 只回空壳 OK（不服务该前端），换边缘重放一次
换边缘后仍是空壳 OK（raw.githubusercontent.com），回 502 让浏览器重试，不把占位当内容
镜像候选本轮未测通，走直连 host=raw.githubusercontent.com station=gh-proxy.com
```

结论：DNS 层正常，缺陷在取址与镜像行生成——当刻解析出的 4 条正确地址没有进池，可用的镜像站也没有生成 `mirror:` 行，整域只剩一条错的直连候选。

## 待修（下一轮）

1. `hint_build`：raw 行必须以当刻解析结果（185.199.10x.133）为主，不得被内置段补位值覆盖。
2. `hint_mirror_fill` / `hint_mirror_probe`：镜像站解析与探针均可用（根路径 404/0.79s）却未生成 `mirror:` 行，按根因修生成条件，不加兜底。
