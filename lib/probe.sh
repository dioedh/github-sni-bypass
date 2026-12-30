#!/system/bin/sh
# 探针（唯一实现）：自检链与验收都调这里，禁止各自另写一套判据。
#
# 判据三项（2026-12-31 加第三项；旧的"存在性七项"已于 2026-12-30 删）：
#   redirect  接管在位 —— 流量进得来
#              GHFAST 挂在 nat OUTPUT + 链内地址条数达到清单域数的下限比例 + 地址不重复
#   fetch     取回可用 —— 进来了出得去
#              等网络就绪（有界）→ 引擎走本机 443 取首页（2xx / 正文 ≥100KB / 首字节 ≤3s）
#              → 再抽样 3 条页面真实引用的 githubassets 资源（全 2xx / 首字节 ≤3s）
#   switch    换网恢复 —— 换了网络还能自己回到可用
#              往状态目录放 refresh.now（引擎自带的"权威段表过期重取"入口，
#              等价于换网后 setNetState 打的那个 markStale），等引擎消费掉，
#              再限时真取回一次；取不回才算 FAIL
#   diag      诊断：引擎进程、清单域数、链内地址数、CA 入库状态、当下可测地址数
#              只给失败时定位用，本身不判成败
#
# 为什么不再"链里有任意一条 REDIRECT 就算过"：那样 35 个域只成 1 条也判绿，
# 用户看到的是"部分域打不开、主页样式乱"，判据却报 OK —— 判据必须能跟着现象一起红。
#
# 用法：sh lib/probe.sh <redirect|fetch|diag>
: "${MODDIR:=${0%/*}/..}"
: "${STATE:=/data/adb/github-sni-bypass}"
_BIN="$MODDIR/bin/ghfast"
_CONF="$MODDIR/conf/domains.conf"

# 接管覆盖率下限（%）：链内地址条数 / 清单域名数
: "${REDIR_MIN_RATIO:=60}"
# 取回项的就绪窗口上限（秒）：开机后网络栈、DNS、上游可用是渐进就绪的，
# 这一项在窗口内反复真取，第一次成功即 OK。窗口耗尽仍取不回才判 FAIL。
: "${NET_WAIT_SEC:=90}"
# 换网恢复项的总窗口上限（秒）：从打标记起算，覆盖"等引擎消费 + 重新取回"两段。
# 引擎的 refresh.now 是在 30 秒补建 ticker 里扫的（redirectFillLoop），最坏要等将近
# 一趟 ticker 才被消费，所以窗口按一趟 ticker 再加取回余量给足。
: "${SWITCH_WAIT_SEC:=100}"

# 清单里的域名条数（第一列是域名，跳过空行与注释）
_conf_domains() {
  [ -r "$_CONF" ] || return 1
  awk 'NF && $1 !~ /^#/ {print $1}' "$_CONF" | wc -l | tr -d ' '
}

# GHFAST 链里带 -d 的目标地址（链头 -N、owner RETURN 都不算）
_chain_addrs() {
  iptables -t nat -S GHFAST 2>/dev/null | awk '/-d /{for(i=1;i<=NF;i++) if($i=="-d") print $(i+1)}'
}

# 接管在位
probe_redirect() {
  iptables -t nat -C OUTPUT -j GHFAST 2>/dev/null || return 1
  _want=$(_conf_domains) || return 1
  _have=$(_chain_addrs | wc -l | tr -d ' ')
  _uniq=$(_chain_addrs | sort -u | wc -l | tr -d ' ')
  # 一条地址都没有：规则集没建起来，接管等于没发生
  [ "$_have" -gt 0 ] || return 1
  # 有重复：同一地址装了多次，说明安装路径跑了不止一遍（并发叠规则）
  [ "$_have" -eq "$_uniq" ] || return 1
  # 覆盖率不达标：能测出的域太少，用户会遇到"部分域打不开"
  _need=$(( _want * REDIR_MIN_RATIO / 100 ))
  [ "$_have" -ge "$_need" ] || return 1
  return 0
}

# 网络就绪：能短 ping 通公网即算就绪（就绪探测不是测速，§16 允许）。
# 不用 "ip route 有 default"：Android 的默认路由不在主表里，`ip route` 常输出为空，
# 这条判据会把"已经联网"误判成"没网"，实测 63s 全耗在等一个永远不成立的条件上。
_net_ready() {
  ping -c 1 -W 1 223.5.5.5 >/dev/null 2>&1 && return 0
  ping -c 1 -W 1 119.29.29.29 >/dev/null 2>&1 && return 0
  return 1
}

# 取回可用：就绪判据就是这一项本身 —— 真能取回一次才算就绪。
#
# 为什么不再拿 ping 通当就绪：2026-12-30 实测，开机后 ping 早就通了，但 githubassets
# 的上游还要几十秒才测得出（同一份日志：开机 21s 时还在"解析不到 githubassets"，
# 08:12:28 才第一次测出上游）。拿 ping 通当就绪，就会在这段渐进就绪的窗口里报假 FAIL，
# 而十几秒后手动跑同一项是 OK 的。这一项的语义本来就是"进得来也出得去"，
# 所以就用它自己当就绪判据：窗口内第一次真取回即 OK，窗口耗尽仍取不回才 FAIL。
probe_fetch() {
  [ -x "$_BIN" ] || return 1
  _t0=$(date +%s)
  while :; do
    if _net_ready && "$_BIN" -state "$STATE" -conf "$MODDIR/conf" -fetchpage "https://github.com/"; then
      return 0
    fi
    _el=$(( $(date +%s) - _t0 ))
    if [ "$_el" -ge "$NET_WAIT_SEC" ]; then break; fi
    sleep 3
  done
  echo "就绪窗口 ${NET_WAIT_SEC}s 内仍未取回（每轮 PAGE/ASSET 见上）" >&2
  return 1
}

# 诊断（不判成败）
probe_diag() {
  echo "engine=$(pidof ghfast 2>/dev/null || echo none)"
  echo "domains=$(_conf_domains 2>/dev/null || echo 0)"
  echo "chain_addrs=$(_chain_addrs 2>/dev/null | wc -l | tr -d ' ')"
  _h=$(cat "$STATE/ca/hash" 2>/dev/null)
  echo "ca_hash=${_h:-none}"
  if [ -n "$_h" ]; then
    if [ -f "/system/etc/security/cacerts/$_h" ] || [ -f "/apex/com.android.conscrypt/cacerts/$_h" ]; then
      echo "ca_installed=yes"
    else
      echo "ca_installed=no"
    fi
  else
    echo "ca_installed=no"
  fi
  _an=0
  if [ -x "$_BIN" ]; then
    _an=$("$_BIN" -addrs -state "$STATE" -conf "$MODDIR/conf" 2>/dev/null | wc -l | tr -d ' ')
  fi
  echo "addrs_now=$_an"
}

# 换网恢复：换网等价事件打完之后，限时真取回一次。
#
# 为什么用 refresh.now：引擎里"换网"与"权威段表刷新"打的是同一个标记（markStale）——
# setNetState 在 netKey 变化时调它，refresh.now 消费成功后也调它；两者都是"旧地址保留、
# 访问时后台重测、测通才覆盖"。检测项就用模块这个自带入口，不另造触发手段（§26）。
# 判据是"打完标记之后还能不能取回"，即换网后回到可用这条链路走不走得通。
probe_switch() {
  [ -x "$_BIN" ] || return 1
  _t0=$(date +%s)
  : > "$STATE/refresh.now" 2>/dev/null || return 1
  # 单一总窗口：标记还挂着就继续等（引擎 30 秒一趟扫到即删）；标记一消失就开始真取，
  # 每轮都取一次，第一次成功即 OK。全程条件驱动，不挂固定等待（§9）。
  while :; do
    if [ ! -e "$STATE/refresh.now" ]; then
      if _net_ready && "$_BIN" -state "$STATE" -conf "$MODDIR/conf" -fetch "https://github.com/" >/dev/null 2>&1; then
        return 0
      fi
    fi
    _el=$(( $(date +%s) - _t0 ))
    if [ "$_el" -ge "$SWITCH_WAIT_SEC" ]; then break; fi
    sleep 2
  done
  if [ -e "$STATE/refresh.now" ]; then
    echo "refresh.now 在 ${SWITCH_WAIT_SEC}s 内未被引擎消费" >&2
  else
    echo "标记已被消费，但 ${SWITCH_WAIT_SEC}s 内仍未取回" >&2
  fi
  return 1
}

case "$1" in
  redirect) probe_redirect ;;
  fetch) probe_fetch ;;
  switch) probe_switch ;;
  diag) probe_diag ;;
  *) echo "用法: probe.sh <redirect|fetch|switch|diag>" >&2; exit 2 ;;
esac
