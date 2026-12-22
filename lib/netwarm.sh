#!/system/bin/sh
# 网络预热（v5.9.6）：由 service.sh 末尾拉起一次，跑完即退，不常驻、不做任何自愈。
#
# 为什么只读开关：安卓里 wifi_on / mobile_data 记的是**用户的意图**。这里只在
# 「本来就是开」的前提下重申一次 enable（幂等，用来催系统把链路尽快建起来），
# 绝不替你打开你关掉的东西，也不写任何系统设置。
#
# 为什么要预热：开机这十几秒里，ghrp 早已监听好，但系统网络还没就绪（实测 20–21s）。
# 网络一就绪就先把主页与一份资源走一遍，等于提前把边缘选出来、把资源落进本地缓存；
# 你解锁后第一次打开 GitHub 命中的是热连接，不是冷竞速。
MODDIR=$(cd "${0%/*}" 2>/dev/null && pwd)
[ -f "$MODDIR/module.prop" ] || MODDIR=/data/adb/modules/github-sni-bypass
LOG=${LOG:-/data/local/tmp/ghrp.log}
# 证书在模块数据目录，不在模块安装目录（模块目录里没有 ca/）
CA_FILE=/data/adb/github-sni-bypass/ca/ca.crt

nw_log() { echo "$(date +'%Y/%m/%d %H:%M:%S') [netwarm] $*" >> "$LOG"; }

_w=$(settings get global wifi_on 2>/dev/null | tr -d ' ')
_m=$(settings get global mobile_data 2>/dev/null | tr -d ' ')
nw_log "开机开关 wifi_on=${_w:-?} mobile_data=${_m:-?}（只读，不改你的意图）"
[ "$_w" = "1" ] && svc wifi enable 2>/dev/null
[ "$_m" = "1" ] && svc data enable 2>/dev/null

_i=0
_net=""
while [ "$_i" -lt 25 ]; do
  _net=$(dumpsys connectivity 2>/dev/null | grep -m1 -o 'Active default network: [0-9a-zA-Z]*' | sed 's/.*: //')
  [ -n "$_net" ] && [ "$_net" != "none" ] && break
  _i=$((_i+1))
  sleep 2
done
nw_log "默认网络 net=${_net:-none} 等待=$((_i * 2))s"
if [ -z "$_net" ] || [ "$_net" = "none" ]; then
  nw_log "网络未就绪，预热跳过（不碰任何设置）"
  exit 0
fi

_t0=$(date +%s)
curl --cacert "$CA_FILE" --resolve github.com:443:127.0.0.1 -s -m 25 -o /dev/null "https://github.com/" 2>/dev/null
_r1=$?
curl --cacert "$CA_FILE" --resolve github.githubassets.com:443:127.0.0.1 -s -m 25 -o /dev/null "https://github.githubassets.com/assets/wp-runtime-0c66b93720f4124c.js" 2>/dev/null
_r2=$?
nw_log "预热完成 主页=${_r1} 资源=${_r2} 耗时=$(( $(date +%s) - _t0 ))s"
exit 0