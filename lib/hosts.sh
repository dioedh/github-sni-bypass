#!/system/bin/sh
# hosts 钉定（唯一实现）：把 conf/domains.conf 里的域名钉到回环地址。
#
# 为什么由清单生成：域名增删只改 conf/domains.conf 一处，
# hosts 与反代引擎都读它；包内不再放第二份手写 hosts。
#
# 为什么要留原始副本：bind 覆盖后 /system/etc/hosts 读到的就是我们的文件，
# 原始 localhost 行会丢，所以首次运行先把原文件存到 $STATE/hosts.orig。
#
# 调用约定：调用方设好 MODDIR / STATE，再调 hosts_install（生成 + 挂载）。
: "${STATE:=/data/adb/github-sni-bypass}"
HOSTS_CONF="$MODDIR/conf/domains.conf"
HOSTS_TGT=/system/etc/hosts
HOSTS_ORIG="$STATE/hosts.orig"
HOSTS_FILE="$STATE/hosts"
HOSTS_MARK="# ghfast start"
hosts_log() { echo "$(date '+%F %T') $*" >> "$STATE/ghfast-hosts.log"; }

# 生成：原文件（去掉上一版标记块） + 本版清单块
hosts_build() {
  [ -f "$HOSTS_CONF" ] || { hosts_log "ERROR 缺少域名清单 $HOSTS_CONF"; return 1; }
  if [ ! -f "$HOSTS_ORIG" ]; then
    cp -f "$HOSTS_TGT" "$HOSTS_ORIG" 2>/dev/null || : > "$HOSTS_ORIG"
  fi
  _tmp="$STATE/hosts.new"
  # 去掉旧标记块，避免多跑几次叠出重复行
  awk -v m="$HOSTS_MARK" '
    $0 == m { skip = 1; next }
    skip == 1 && $0 == "# ghfast end" { skip = 0; next }
    skip == 0 { print }
  ' "$HOSTS_ORIG" > "$_tmp" 2>/dev/null || return 1
  _pairs="$_tmp.pairs"
  : > "$_pairs" 2>/dev/null || return 1
  {
    # 开始标记必须写：awk 靠它界定旧块，缺了就会每次往上叠一层（实测叠到 6 行）。
    echo "$HOSTS_MARK"
    # 1) 模块自带域名清单：一律指回本机引擎
    while IFS= read -r _d || [ -n "$_d" ]; do
      case "$_d" in ''|\#*) continue ;; esac
      _d=$(printf '%s' "$_d" | tr -d '\r' | tr -d ' ')
      [ -n "$_d" ] || continue
      printf '127.0.0.1\t%s\n' "$_d" >> "$_pairs"
    done < "$HOSTS_CONF"
    # 2) 云端加速配置（上游实现 api/Accelerate/All 的 Github 分组）里的 Hosts 域：
    #    照 上游实现 ProxyService.cs:128-148 只取 HostsArray；第 5 列是 hosts 指向
    #    （Hosts 项写成「IP 域名」时指向该 IP，空＝127.0.0.1）。
    #    这份表由引擎拉取落盘，开机早期还没拉到时文件不存在，静默跳过。
    if [ -f "$STATE/accelerate.map" ]; then
      awk -F'\t' '!/^#/ && $1 != "" { ip = ($5 != "") ? $5 : "127.0.0.1"; printf "%s\t%s\n", ip, $1 }' \
        "$STATE/accelerate.map" >> "$_pairs" 2>/dev/null
    fi
    # 3) 照 上游实现的 ToDictionaryIgnoreRepeat：同域名只保留第一条（模块清单优先），
    #    回环域补一条 ::1，避免 IPv6 走原解析。
    awk -F'\t' '!seen[$2]++ { if ($1 == "127.0.0.1") { print "127.0.0.1 " $2; print "::1 " $2 } else { print $1 " " $2 } }' \
      "$_pairs"
    rm -f "$_pairs" 2>/dev/null
    echo "# ghfast end"
  } >> "$_tmp" 2>/dev/null || return 1
  chmod 755 "$_tmp" 2>/dev/null
  chown 0:0 "$_tmp" 2>/dev/null
  # 就地写入，绝不 mv 换 inode：$HOSTS_FILE 正当被 bind 挂在 /system/etc/hosts 上，
  # mv 之后旧 inode 被删，挂载点变成 //deleted（本轮实测就是这个状态，改域名永不生效）。
  # 首次（文件还不存在）才落成新文件。
  if [ -f "$HOSTS_FILE" ]; then
    cat "$_tmp" > "$HOSTS_FILE" 2>/dev/null || { rm -f "$_tmp"; return 1; }
    rm -f "$_tmp" 2>/dev/null
  else
    mv -f "$_tmp" "$HOSTS_FILE" 2>/dev/null || return 1
  fi
  chmod 755 "$HOSTS_FILE" 2>/dev/null
  chcon u:object_r:system_file:s0 "$HOSTS_FILE" 2>/dev/null
  return 0
}

# 当前挂的是不是我们：以目标文件里能读到本模块标记块为准。
# 不用 mountinfo 源路径判：部分机型该字段是挂载根内相对路径
# （实测 /adb/github-sni-bypass/hosts），拿全路径比对会永远判否。
hosts_mounted() {
  grep -q "$HOSTS_MARK" "$HOSTS_TGT" 2>/dev/null
}

hosts_install() {
  # 上一版留下的空挂载（root 以 //deleted 结尾）必须先卸掉，否则读到的永远是那个已删除
  # inode 的内容，新生成的 hosts 看不见（本轮实测：挂载源就是 /adb/…/hosts//deleted）。
  _root=$(awk -v p="$HOSTS_TGT" '$5==p {print $4; exit}' /proc/self/mountinfo 2>/dev/null)
  case "$_root" in
    */deleted*)
      nsenter -t 1 -m -- umount "$HOSTS_TGT" 2>/dev/null || umount "$HOSTS_TGT" 2>/dev/null
      hosts_log "$HOSTS_TGT 上的空挂载（deleted）已卸掉"
      ;;
  esac
  hosts_build || return 1
  if hosts_mounted; then
    hosts_log "$HOSTS_TGT 已由本模块覆盖"
    return 0
  fi
  _ok=0
  if command -v nsenter >/dev/null 2>&1; then
    if nsenter -t 1 -m -- /system/bin/sh -c "mount --bind $HOSTS_FILE $HOSTS_TGT" 2>/dev/null; then
      _ok=1
    fi
  fi
  if [ "$_ok" = "0" ]; then
    if ! mount --bind "$HOSTS_FILE" "$HOSTS_TGT" 2>/dev/null; then
      hosts_log "ERROR bind $HOSTS_TGT 失败"
      return 1
    fi
  fi
  if hosts_mounted; then
    hosts_log "$HOSTS_TGT 已覆盖（init 命名空间=$_ok）"
    return 0
  fi
  hosts_log "ERROR 覆盖后校验不到，已回退"
  umount "$HOSTS_TGT" 2>/dev/null
  return 1
}
