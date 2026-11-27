# GitHub SNI Bypass (ciadpi) — Magisk 模块 v1.2

在手机本地跑 [byedpi/ciadpi](https://github.com/hufrea/byedpi) 的透明代理，用 **TLS 记录分片** 绕过针对 `github.com` 的 SNI 阻断。不占 VPN 槽、不做 MITM、不装任何证书。

## 原理

1. `ciadpi` 监听 `127.0.0.1:1081`（透明代理模式，`-E`）；
2. `iptables` 把出站 TCP 443 重定向到 1081（`uid 0` 例外，防止代理自己的上游连接死循环）；
3. 策略 `-r 1+s:4`：在 ClientHello 的 SNI 偏移处切出 4 个 TLS 记录，让中间设备拼不出完整 SNI；
4. `dns-sync.sh` 开机把域名钉定写入 AdGuardHome 的 DNS 重写，避免被解析到已被黑洞的节点。


## 实测可用范围

| 域名 | 状态 |
|---|---|
| github.com | ✅ |
| api.github.com | ✅ |
| raw.githubusercontent.com | ✅ |
| avatars.githubusercontent.com | ✅ |
| codeload.github.com | ✅ |
| github.githubassets.com | ✅ |
| gist.github.com | ❌ 被按 SNI 单独拦截，页面打不开；内容可走 `gist.githubusercontent.com` 或 `api.github.com/gists` |

## 安装

```sh
# 把 zip 推到手机后
adb push github-sni-bypass-v1.2.zip /data/local/tmp/
adb shell su -c "magisk --install-module /data/local/tmp/github-sni-bypass-v1.2.zip"
# 或者直接在 Magisk App → 模块 → 从本地安装 选择该 zip
```

安装后重启生效（模块会在开机 `sys.boot_completed` 后启动）。

## 配置

编辑 `/data/adb/modules/github-sni-bypass/config.conf`：

- `ARGS`：ciadpi 参数。默认 `-r 1+s:4`（稳）。想更激进可换 `-s 1+s -f 1+s -t 8`（分片+假包，速度略快但高频使用更容易触发临时限速）。
- `PIN_LIST`：域名=IP 的钉定表。


改完重启模块或重启手机。

## 操作

```sh
# 状态（也对应 Magisk App 里模块的“操作”按钮）
adb shell su -c "sh /data/adb/modules/github-sni-bypass/action.sh"

# 节点被临时封锁时，自动挑一个能建连的节点并重写钉定
adb shell su -c "sh /data/adb/modules/github-sni-bypass/rotate.sh auto"

# 只测候选节点
adb shell su -c "sh /data/adb/modules/github-sni-bypass/rotate.sh test"

# 手动钉定单条
adb shell su -c "sh /data/adb/modules/github-sni-bypass/rotate.sh set raw.githubusercontent.com 185.199.108.133"
```

## 排查

- 日志：`/data/adb/ghsni.log`
- 代理是否在跑：`pidof ciadpi`
- 规则是否在：`iptables -t nat -S OUTPUT | grep 443`
- 验证（必须以非 root 身份，root 会绕过重定向）：
  `adb shell su 2000 -c "curl -s -o /dev/null -w '%{http_code}\n' https://api.github.com/"`

## 注意

- **别连续快速刷同一个 GitHub 链接几十次**，会触发链路层临时封锁，几分钟自愈。
- GitHub 的前端 IP（20.205.243.166 / 57.155.223.240）会轮流被临时封锁，DNS 或 `rotate.sh` 换一下即可。
- 模块只接管 TCP 443，QUIC（UDP 443）本来就已被系统 REJECT，无需处理。
- 可搭配adgurdhome模块使用，https://github.com/521xueweihan/GitHub520 ，模块不要开ipv6解析，拦截模式一定不要开强力模式!!!!!强力模式一开就上不了GitHub了。
- 模块是根据自己手机和网络环境做的，效果自测。
  

## 卸载

Magisk 里删除模块即可，`uninstall.sh` 会自动：杀掉 ciadpi、删掉 iptables 443 规则、删除本模块写入的 AGH 重写、清理日志。
