#!/system/bin/sh
# 接管：iptables nat OUTPUT 精确重定向 443 到本机引擎（纯独立，不写 /etc/hosts）。
#
# 口径：
#   - 只重定向「GitHub 地址集合」里那几条地址的 443，其它任何流量一律不碰；
#   - 地址集合来自各受管域当下解析结果 + 请求期实测已通过的地址，不展开官方网段、不落表；
#   - 模块自己去连上游的流量按 uid 放行（模块以 root 运行），链首条把它们 RETURN 掉，
#     否则会把模块自己的出站连接也重定向回自己，形成死循环；
#   - 本机内核对 IPv6 nat 表支持不全（实测 ip6tables -t nat 报 Table does not exist），
#     所以本模块只处理 IPv4，不支持 IPv6 接管：IPv6 流量直连，不经本模块。
#
# 【装规则不在这里】整链由引擎自己装（src/ghfast/redirect_watch.go）：
#   启动建一次 → 内核网络事件（链路 / IPv4 地址 / IPv4 路由变化）驱动重建 → 规则为空时 30 秒补一次。
#   脚本侧曾经也装过一次，结果是两路并发 -F/-A 把同一批地址各加一遍（实测 35 条变 70 条），
#   而且开机那一刻没网就装出 0 条、之后再也不会重建（2026-12-30 实机实测）。所以安装点只留引擎一处，
#   这里只保留卸载用的清理函数。
: "${STATE:=/data/adb/github-sni-bypass}"
REDIR_CHAIN=GHFAST

# 清：把 OUTPUT 的跳转与自建链一起撤掉（卸载时用；引擎重启时会自己重建）。
redirect_clear() {
  while iptables -t nat -D OUTPUT -j "$REDIR_CHAIN" 2>/dev/null; do :; done
  iptables -t nat -F "$REDIR_CHAIN" 2>/dev/null
  iptables -t nat -X "$REDIR_CHAIN" 2>/dev/null
  return 0
}
