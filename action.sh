#!/system/bin/sh
# Magisk 管理器「操作」按钮：只打印模块当前状态与功能简介。
# 不留常驻进程、不改任何配置、不碰网络 —— 点一下看一眼就结束。

: "${MODDIR:=${0%/*}}"
cd "$MODDIR" 2>/dev/null
STATE=/data/adb/github-sni-bypass

ver=$(sed -n 's/^version=//p' module.prop 2>/dev/null)
[ -n "$ver" ] || ver=unknown

echo "GitHub SNI Bypass (ciadpi)  $ver"
echo "------------------------------------------------------------"
echo "做什么"
echo "  手机内部给自己搭一条只服务 GitHub 的回环反代：只把 GitHub 的地址重定向到本机引擎，"
echo "  本地自签 CA 终结 TLS，再把请求反代到该域当前实测可用的上游地址。"
echo "  上游地址每次现场实测，不建候选池、不拉任何 IP 表。"
echo "  下载域（objects / release-assets）改由镜像站代取，资源 URL 仍留在原域。"
echo "  只接管 GitHub 相关地址，其余流量全部直连；不写系统 hosts，卸载即撤规则。"
echo "------------------------------------------------------------"
echo "当前状态"

# 引擎进程
pid=$(pidof ghfast 2>/dev/null)
if [ -n "$pid" ]; then
  echo "  引擎        : 运行中 pid=$pid"
else
  echo "  引擎        : 未运行"
fi

# 443 监听
if command -v ss >/dev/null 2>&1; then
  n443=$(ss -lnt 2>/dev/null | grep -c ':443 ')
elif command -v netstat >/dev/null 2>&1; then
  n443=$(netstat -lnt 2>/dev/null | grep -c ':443 ')
else
  n443=0
fi
if [ "${n443:-0}" -gt 0 ] 2>/dev/null; then
  echo "  443 监听    : 在（$n443 条）"
else
  echo "  443 监听    : 未发现"
fi

# 受管域名与重定向规则落地
ndom=$(grep -vc '^[[:space:]]*#' conf/domains.conf 2>/dev/null)
[ -n "$ndom" ] || ndom=0
nrule=$(iptables -t nat -S GHFAST 2>/dev/null | grep -c 'REDIRECT --to-ports 443')
[ -n "$nrule" ] || nrule=0
echo "  受管域名    : $ndom 条（重定向规则 $nrule 条）"

# 下载域镜像
station=$(sed -n 's/^GHRP_MIRROR_STATION=//p' conf/config.conf 2>/dev/null | tr -d '"')
hard=$(sed -n 's/^GHRP_MIRROR_HARD=//p' conf/config.conf 2>/dev/null | tr -d '"')
if [ -n "$station" ]; then
  echo "  下载域镜像  : $station"
  echo "  镜像覆盖    : $hard"
else
  echo "  下载域镜像  : 未启用"
fi

echo "最近日志"
tail -3 "$STATE/ghfast.log" 2>/dev/null | sed 's/^/  /'
[ -f "$STATE/ghfast.log" ] || echo "  （暂无日志）"
echo "------------------------------------------------------------"
echo "改配置：conf/config.conf（GHRP_MODE=http|relay、GHRP_MIRROR_STATION），改完重启生效。"
