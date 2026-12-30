#!/system/bin/sh
# Magisk 管理器「操作」按钮：点进来先看状态，最下面按音量键直接切换下载方式。
# 不留常驻进程、不改任何配置、不碰网络。
#
# 交互方式（Magisk ACTION 窗口只能读音量键，键盘与 STDIN 都不可用）：
#   音量+  → 两个下载域切到镜像站代取
#   音量-  → 两个下载域切回官方 IP 直连（自己的反代，现场实测上游）
#   已是目标状态 → 打印跳过，不做任何改动
# 也可以带参执行（终端 / WebUI 用）：
#   sh action.sh +   等价于按音量+
#   sh action.sh -   等价于按音量-
#
# 切换只写 <state>/mirror.mode，引擎在请求路径上 1 秒内接管：
# 不重启进程、不断 443 监听、不重建连接池。

: "${MODDIR:=${0%/*}}"
cd "$MODDIR" 2>/dev/null
STATE=/data/adb/github-sni-bypass
MODE_FILE="$STATE/mirror.mode"
WAIT_SEC=12

# 当前下载方式：文件不存在 = 镜像开（与出厂行为一致）
cur_mode() {
  if [ -f "$MODE_FILE" ]; then
    case "$(tr -d ' \r\n\t' < "$MODE_FILE" 2>/dev/null)" in
      direct|off|0) echo direct; return 0 ;;
    esac
  fi
  echo mirror
}

# 写状态并回显。已是目标状态就跳过，不重复动作。
set_mode() {
  _want="$1"
  _cur=$(cur_mode)
  if [ "$_cur" = "$_want" ]; then
    if [ "$_want" = mirror ]; then
      echo "当前已是镜像站代取，跳过（未做任何改动）"
    else
      echo "当前已是官方 IP 直连，跳过（未做任何改动）"
    fi
    return 0
  fi
  mkdir -p "$STATE" 2>/dev/null
  if printf '%s\n' "$_want" > "$MODE_FILE" 2>/dev/null; then
    if [ "$_want" = mirror ]; then
      echo "  已切换：下载域走镜像站代取"
    else
      echo "  已切换：下载域走官方 IP 直连（本机反代，按该域现场实测的官方 IP 取回）"
    fi
    echo "  立即生效：引擎在请求路径上读状态，1 秒内接管；没重启、没断线"
    return 0
  fi
  echo "切换失败：$MODE_FILE 写不进去" >&2
  return 1
}

# 带参：+ / -
case "$1" in
  +|-) if [ "$1" = "+" ]; then set_mode mirror; else set_mode direct; fi; exit $? ;;
esac

# ---- 无参（点 ACTION）：先状态，再等音量键 ----

ver=$(sed -n 's/^version=//p' module.prop 2>/dev/null)
[ -n "$ver" ] || ver=unknown

echo "GitHub SNI Bypass (ciadpi)  $ver"
echo "------------------------------------------------------------"
echo "做什么"
echo "  手机内部给自己搭一条只服务 GitHub 的回环反代：只把 GitHub 的地址重定向到本机引擎，"
echo "  本地自签 CA 终结 TLS，再把请求反代到该域当前实测可用的上游地址。"
echo "  上游地址每次现场实测，不建候选池、不拉任何 IP 表。"
echo "  下载域（objects / release-assets）镜像与直连互为备用：一条腿失败自动走另一条，"
echo "  资源 URL 仍留在原域；主用哪条由下面「下载方式」决定。"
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

# 下载方式（运行期开关，只影响两个下载域）
station=$(sed -n 's/^GHRP_MIRROR_STATION=//p' conf/config.conf 2>/dev/null | tr -d '"')
hard=$(sed -n 's/^GHRP_MIRROR_HARD=//p' conf/config.conf 2>/dev/null | tr -d '"')
cur=$(cur_mode)
if [ -z "$station" ]; then
  echo "  下载方式    : 未启用镜像（配置里站名为空）"
elif [ "$cur" = mirror ]; then
  echo "  下载方式    : 镜像站代取（$station）"
  echo "  覆盖        : $hard"
else
  echo "  下载方式    : 官方 IP 直连（自己的反代）"
  echo "  覆盖        : $hard"
  echo "  镜像站      : 不作首选、仍作兜底（$station，按音量+ 可切为首选）"
fi

# 内置互备：和上面的手动选择无关，永远在。
# 手动切换只决定「先走哪条腿」，另一条腿由引擎自动兜底。
if [ -n "$station" ]; then
  echo "  内置互备    : 开（镜像腿失败落直连；直连拿不到可用上游回镜像）"
  echo "  与手动切换  : 互不冲突（手动定主用，互备管另一条腿）"
else
  echo "  内置互备    : 未启用（配置里没有镜像站，只剩直连一条腿）"
fi

echo "最近日志"
tail -3 "$STATE/ghfast.log" 2>/dev/null | sed 's/^/  /'
[ -f "$STATE/ghfast.log" ] || echo "  （暂无日志）"

# ---- 下载方式切换：音量键就是加号 / 减号 ----

# 找承载音量键的 evdev 设备（换机型自动跟随，不写死 event0 / event2）。
# getevent -i 每台设备第一行是 "add device N: /dev/input/eventX"——设备路径在第 4 字段；
# 后面 events: 下的 "KEY (0001): 0072" 说明这台设备报哪些键。返回两行：0072 设备、0073 设备
# （本机实测前者对应物理音量-、后者对应物理音量+，语义在 wait_volkey 里按音量变化判，不在这里定）。
vol_devs() {
  _info=$(timeout 2 getevent -i 2>/dev/null)
  printf '%s\n' "$_info" | awk '
    /^add device/ { d = $4; sub(/:$/, "", d) }
    /KEY \(0001\):/ { if (index($0, "0072")) print d }
  ' | head -1
  printf '%s\n' "$_info" | awk '
    /^add device/ { d = $4; sub(/:$/, "", d) }
    /KEY \(0001\):/ { if (index($0, "0073")) print d }
  ' | head -1
}

# 等一次音量键，返回 up / down / none。getevent 只有读满 -c 条数、正常退出时才落盘，
# 所以用 -c 2（按下 = down + syn 恰好两条）；按到就在 0.2 秒内返回，不干等 12 秒。
# 等一次音量键，返回 up / down / none。
# 不靠键码定语义：本机实测物理音量+ 报 0073（event2/pmic_resin）、物理音量- 报 0072
# （event0/gpio-keys），与标准键码相反，写死键码就会整体反过来。
# 所以先看系统音量相对按键前的 v0 变化方向（与手感一致）；只有音量卡在 0 或最大值、
# 变化为 0 时，才用本机实测映射兜底（0073=音量+、0072=音量-）。
wait_volkey() {
  _dev_up="$1"
  _dev_dn="$2"
  _v0="$3"
  if [ -z "$_dev_up" ] && [ -z "$_dev_dn" ]; then
    echo none
    return 0
  fi
  _fu="$STATE/.k_up.$$"
  _fd="$STATE/.k_dn.$$"
  : > "$_fu" 2>/dev/null
  : > "$_fd" 2>/dev/null
  _pu=''
  _pd=''
  [ -n "$_dev_up" ] && { timeout "$WAIT_SEC" getevent -q -c 2 "$_dev_up" > "$_fu" 2>&1 & _pu=$!; }
  [ -n "$_dev_dn" ] && { timeout "$WAIT_SEC" getevent -q -c 2 "$_dev_dn" > "$_fd" 2>&1 & _pd=$!; }
  _code=''
  _i=0
  while [ "$_i" -lt $((WAIT_SEC * 5)) ]; do
    if [ -n "$_dev_up" ] && grep -q '0001 0072 00000001' "$_fu" 2>/dev/null; then _code=0072; break; fi
    if [ -n "$_dev_dn" ] && grep -q '0001 0073 00000001' "$_fd" 2>/dev/null; then _code=0073; break; fi
    sleep 0.2
    _i=$((_i + 1))
  done
  [ -n "$_pu" ] && kill "$_pu" 2>/dev/null
  [ -n "$_pd" ] && kill "$_pd" 2>/dev/null
  wait 2>/dev/null
  rm -f "$_fu" "$_fd"
  if [ -z "$_code" ]; then
    echo none
    return 0
  fi
  sleep 0.1
  _v1=$(settings get system volume_music 2>/dev/null)
  if [ -n "$_v0" ] && [ -n "$_v1" ]; then
    if [ "$_v1" -gt "$_v0" ] 2>/dev/null; then echo up; return 0; fi
    if [ "$_v1" -lt "$_v0" ] 2>/dev/null; then echo down; return 0; fi
  fi
  case "$_code" in
    0073) echo up ;;
    0072) echo down ;;
    *) echo none ;;
  esac
}

echo "------------------------------------------------------------"
echo "下载方式切换（只影响 objects / release-assets 两个下载域）"
echo "  手动切换只决定「先走哪条腿」；另一条腿由内置互备自动兜底，两者不冲突。"
if [ "$cur" = mirror ]; then
  echo "  音量+  = 切到镜像站代取      （当前已是镜像站，再按就跳过）"
  echo "  音量-  = 切回官方 IP 直连"
else
  echo "  音量+  = 切到镜像站代取"
  echo "  音量-  = 切回官方 IP 直连    （当前已是直连，再按就跳过）"
fi
echo "  按了立即切换、不重启、不断线；${WAIT_SEC} 秒内不按就退出，什么都不改"
echo "  命令方式：su -c 'sh $MODDIR/action.sh +' ／ '-'"

if [ -n "$station" ]; then
  # 先探好设备再打提示：探测要 2 秒，不能让这 2 秒吃掉按键窗口
  _devs=$(vol_devs)
  _dev_up=$(printf '%s\n' "$_devs" | sed -n 1p)
  _dev_dn=$(printf '%s\n' "$_devs" | sed -n 2p)
  echo "  现在就按：音量+ 镜像 / 音量- 直连"
  v0=$(settings get system volume_music 2>/dev/null)
  key=$(wait_volkey "$_dev_up" "$_dev_dn" "$v0")
  # 按音量键会动系统音量，切完恢复原值
  [ -n "$v0" ] && settings put system volume_music "$v0" 2>/dev/null
  case "$key" in
    up)   set_mode mirror ;;
    down) set_mode direct ;;
    none) echo "  未按音量键，未做任何改动" ;;
  esac
fi

echo "------------------------------------------------------------"
echo "下载方式按音量键随时切换，点了就生效；只有改 conf/config.conf 里的其它项（GHRP_MODE 等）才需要重启模块。"
