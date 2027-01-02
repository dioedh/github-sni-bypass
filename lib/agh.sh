#!/system/bin/sh
# ---------------------------------------------------------------------------
# AdGuardHome 串行接管：模块不抢 53，做 AdGuardHome 的上游，只接管 GitHub 域。
#
# 为什么不抢 53（2027-01-01 设备实测）：
#   nat OUTPUT 第一条是 ADGUARD 链，把 dport 53 全量 REDIRECT 到 AdGuardHome 自己的端口
#   （本机 35485），且只放行 uid0+gid9000（它自己）。AdGuardHome 是 root 模式、无 tun、独占 53。
#   模块在 GHFAST 链里再挂一条 53 改道永远轮不到（包计数 0/0），就算轮到了也是从别人手里抢。
#   唯一不冲突的接法是做它的上游：它照旧独占 53、照旧过滤白名单，只把 GitHub 域的查询转给我们。
#
# 注入方式用 AdGuardHome 自带的「域名限定上游」语法 [/域/]上游：
#   只把这些基域（含其全部子域）指到 127.0.0.1:15353，不动全局 upstream_dns、不动 upstream_mode，
#   其它域的解析路径与注入前完全一致。AdGuardHome 自己开机只随机化 port/address，不碰 upstream_dns，
#   所以注入是持久的。
#
# 失败处理：注入后必须让新配置真的生效（重启 AdGuardHome 并等它的 dns 端口回来）。
# 起不来就只撤回本模块加的那几行再起一次——不整份还原。整份还原会把 AdGuard 自己写进
# yaml 的端口一起盖掉，53 的 nat 目标与它实际监听的端口就此错位，整机域名解析全断
# （2027-01-02 实测过：yaml 58576 / nat 46024）。
# ---------------------------------------------------------------------------

# 部署位置不写死：只按「模块 id 里带 adguard」动态发现，再读它自己 service.sh 里声明的
# AGH_DIR / BIN_DIR。写死一条路径的毛病是对付一升级、一换布局就静默失效，而且规范 §31
# 也只拦硬编码别人 id——动态发现跟着对方走，不替它假定结构。
AGH_MOD=''
AGH_DIR=''
AGH_BIN=''
AGH_YAML=''
AGH_STALE=''
AGH_DNS_PORT=${AGH_DNS_PORT:-15353}

# 基域：AdGuardHome 的 [/域/] 对该域及其全部子域生效，所以只列基域即可
# （api./gist./raw./objects./codeload. 这些都在 github.com / githubusercontent.com 之下）。
AGH_DOMAINS="github.com githubusercontent.com githubassets.com github.io githubapp.com githubstatus.com"

_agh_state() {
  printf '%s' "${STATE:-/data/adb/${_ID:-github-sni-bypass}}"
}

_agh_log() {
  _s=$(_agh_state)
  mkdir -p "$_s"
  echo "$(date '+%F %T') $*" >> "$_s/agh.log"
}

# 只在 AdGuardHome 真的装着时才动手；没装就什么都不做（模块保持纯独立）。
# 返回 0 时 AGH_MOD / AGH_DIR / AGH_BIN / AGH_YAML / AGH_STALE 都已就位。
agh_detect() {
  [ -n "$AGH_MOD" ] && [ -x "$AGH_BIN" ] && [ -f "$AGH_YAML" ] && return 0

  _mod=''
  for _m in /data/adb/modules/*; do
    [ -d "$_m" ] || continue
    _n=${_m##*/}
    [ "$_n" = "$_ID" ] && continue
    case "$_n" in *[Aa][Dd][Gg]uard*) _mod=$_m ;; esac
  done
  if [ -z "$_mod" ]; then
    _agh_log "未发现 AdGuardHome 模块，不注入（模块保持纯独立）"
    return 1
  fi

  # 部署目录只认它自己 service.sh 里声明的 AGH_DIR，取不到就停在明确失败上，不换个地方猜。
  # 只取 AGH_DIR 的绝对路径值：BIN_DIR 的值本身写成 "$AGH_DIR/bin"，拿这个带变量名的
  # 字符串去拼路径会拼出一个不存在的目录（上一版就是这样，检测永远失败、一次也没注入）。
  _svc="$_mod/service.sh"
  _dir=$(awk -F'"' '/^[[:space:]]*AGH_DIR=/ {print $2; exit}' "$_svc")
  if [ -z "$_dir" ]; then
    _agh_log "WARN $_svc 里没有 AGH_DIR=，定位不到部署目录，本次不注入"
    return 1
  fi

  AGH_MOD=$_mod
  AGH_DIR=$_dir
  AGH_BIN="$_dir/bin/AdGuardHome"
  AGH_YAML="$_dir/bin/AdGuardHome.yaml"
  # 旧版本在本模块名下留的整份备份（$AGH_YAML.ghsni-orig）：我们造的文件，卸载时一并清掉。
  # 现在不再往它上面还原——整份还原会盖掉 AdGuard 自己维护的端口字段。
  AGH_STALE="$AGH_YAML.ghsni-orig"
  if [ ! -x "$AGH_BIN" ] || [ ! -f "$AGH_YAML" ]; then
    _agh_log "WARN 部署目录 $_dir 下没有 bin/AdGuardHome 或 bin/AdGuardHome.yaml，本次不注入"
    AGH_MOD=''
    return 1
  fi
  return 0
}

# 已经注入过就返回 0（幂等判据认端口号，不认注释）。
agh_has_inject() {
  grep -q "127.0.0.1:$AGH_DNS_PORT" "$AGH_YAML"
}

# 等本模块 DNS 接管口真的在听。没在听就绝不注入：把 GitHub 解析指到一个没人应答的端口，
# 等于把 GitHub 直接弄死，比不注入糟得多。
# 上限由调用方给（AGH_SELF_WAIT，每次 0.5s）：post-fs-data 是阻塞阶段，只能给短上限；
# service.sh 不是阻塞阶段，用默认 40（20s）。
_agh_wait_self() {
  _i=0
  _lim=${AGH_SELF_WAIT:-40}
  while [ "$_i" -lt "$_lim" ]; do
    netstat -ln | grep -q "127.0.0.1:$AGH_DNS_PORT" && return 0
    netstat -lnu | grep -q "127.0.0.1:$AGH_DNS_PORT" && return 0
    _i=$((_i + 1))
    sleep 0.5
  done
  return 1
}

# 取 dns 段的 port。不能取「文件里第一处 port:」——yaml 顶部先出现 http.pprof.port，
# 取到的是 pprof 端口，那上面永远没人听，等它必然超时（2027-01-02 实测：取到 62761，
# 真正在听的是 dns.port=58576）。取不到就返回空，由调用方判失败，不拿默认端口顶上。
_agh_port() {
  _p=$(awk '/^dns:/{f=1; next} f && /^[^[:space:]]/{exit} f && /^[[:space:]]*port:/{print $2; exit}' "$AGH_YAML")
  [ -n "$_p" ] && printf '%s' "$_p"
}

_agh_running() {
  pgrep -f "$AGH_BIN" >/dev/null 2>&1
}

# 只删本模块加的上游条目，其余字节一律不动：别人的 yaml 里还有它自己维护的 port / address，
# 整份还原会把对面在这期间写进去的值一起盖掉（53 端口错位就是这么来的）。
_agh_strip() {
  if ! awk -v pat="127.0.0.1:$AGH_DNS_PORT" 'index($0, pat) == 0' "$AGH_YAML" > "$AGH_YAML.ghsni.tmp"; then
    rm -f "$AGH_YAML.ghsni.tmp"
    return 1
  fi
  # 用 cat 覆盖而不是 mv：保留原 inode、属主与权限位（AdGuardHome 以 uid0:gid9000 跑，600）。
  cat "$AGH_YAML.ghsni.tmp" > "$AGH_YAML"
  rm -f "$AGH_YAML.ghsni.tmp"
  chown 0:9000 "$AGH_YAML"
}

# 重启 AdGuardHome：不调它的 service.sh——那个脚本会做 hosts 模块检测，
# 检出就 touch <module>/remove 把别人的模块标记移除，副作用与本模块无关却由我们触发。
# 这里按它自己的启动参数直接起二进制，端口沿用 yaml 现值（不改 port/address，不动它的随机化）。
agh_restart() {
  _port=$(_agh_port)
  if [ -z "$_port" ]; then
    _agh_log "ERROR AdGuardHome.yaml 的 dns 段里取不到 port，无法确定要等的端口，不重启"
    return 1
  fi
  # 只按二进制绝对路径精确起头匹配；匹配不上就是没在跑，不换一个模糊模式再试。
  _old=$(pgrep -f "^$AGH_BIN" | head -1)
  if [ -n "$_old" ]; then
    kill "$_old"
    _i=0
    while [ "$_i" -lt 20 ] && kill -0 "$_old"; do
      sleep 0.5
      _i=$((_i + 1))
    done
    kill -0 "$_old" && kill -9 "$_old"
  fi
  export SSL_CERT_DIR="/system/etc/security/cacerts/"
  setsid "$AGH_BIN" --no-check-update --crash-log "$AGH_DIR/crash.log" --logfile discard \
    >>"$AGH_DIR/agh.log" 2>&1 &
  # 实时监听（§35）：它一在 dns 端口上听就走，不赌固定秒数。每 10 秒留一行进度，
  # 停滞能当场看出来；上限 60 秒只为不把开机卡住。
  _new=$(pgrep -f "^$AGH_BIN" | head -1)
  _i=0
  while [ "$_i" -lt 120 ]; do
    if netstat -ln 2>/dev/null | grep -q "127.0.0.1:$_port" || netstat -lnu 2>/dev/null | grep -q "127.0.0.1:$_port"; then
      _agh_log "AdGuardHome 已监听 127.0.0.1:$_port（耗时 $((_i / 2))s）"
      return 0
    fi
    _i=$((_i + 1))
    if [ $((_i % 20)) -eq 0 ]; then
      _agh_log "AdGuardHome 尚未在 127.0.0.1:$_port 监听，已等 $((_i / 2))s（pid=${_new:-无}）"
    fi
    sleep 0.5
  done
  # 失败要留下能定根因的现场：它实际听了哪些端口、crash.log 尾部。
  _agh_log "ERROR AdGuardHome 60s 内未在 127.0.0.1:$_port 监听（pid=${_new:-无}）；实际监听：$(ss -lntu 2>/dev/null | grep "pid=${_new:-none}" | awk '{print $5}' | tr '\n' ' ')"
  _agh_log "ERROR crash.log 尾部：$(tail -n 3 "$AGH_DIR/crash.log" 2>/dev/null | tr '\n' ' ')"
  return 1
}

# 主入口：service.sh 在引擎拉起之后调用。幂等，重复开机不会叠加条目。
agh_upstream_inject() {
  agh_detect || return 0
  if agh_has_inject; then
    return 0
  fi
  if ! _agh_wait_self; then
    _agh_log "WARN 本模块 DNS 接管口 127.0.0.1:$AGH_DNS_PORT 未就绪，本次不注入（GitHub 解析仍走 AdGuard 原上游）"
    return 1
  fi
  # upstream_dns 段找不到就不改：不同版本/自定义配置的 yaml 结构不可假设。
  if ! grep -q '^[[:space:]]*upstream_dns:' "$AGH_YAML"; then
    _agh_log "WARN 未找到 upstream_dns 段，跳过注入"
    return 1
  fi

  # 插入清单先落成文件，再用两文件 awk 读进去。
  # 不能把多行内容用 awk -v ins="..." 传：busybox / mksh 的 awk 解析 -v 赋值时不接受
  # 字符串里的换行，直接报 "awk: newline in string"、写 0 条（2027-01-02 设备副本实测复现）。
  _insf=$(_agh_state)/agh.upstream.ins
  if ! : > "$_insf"; then
    _agh_log "ERROR 写不了插入清单 $_insf"
    return 1
  fi
  for _d in $AGH_DOMAINS; do
    printf "    - '[/%s/]127.0.0.1:%s'\n" "$_d" "$AGH_DNS_PORT" >> "$_insf"
  done

  awk 'NR == FNR { ins[++_n] = $0; next }
       /^[[:space:]]*upstream_dns:/ { print; for (_k = 1; _k <= _n; _k++) print ins[_k]; next }
       { print }' "$_insf" "$AGH_YAML" > "$AGH_YAML.ghsni.tmp"
  _aw=$?
  rm -f "$_insf"
  if [ "$_aw" -ne 0 ]; then
    rm -f "$AGH_YAML.ghsni.tmp"
    _agh_log "ERROR awk 改写 yaml 失败（退出码 $_aw），未改动 AdGuardHome 配置"
    return 1
  fi

  # 写前校验：条目数必须等于域名数、原 upstream_dns 行还在、文件非空。
  _n=$(grep -c "127.0.0.1:$AGH_DNS_PORT" "$AGH_YAML.ghsni.tmp")
  _want=$(printf '%s\n' $AGH_DOMAINS | wc -l)
  if [ -z "$_n" ] || [ "$_n" -lt "$_want" ] || ! grep -q '^[[:space:]]*upstream_dns:' "$AGH_YAML.ghsni.tmp"; then
    rm -f "$AGH_YAML.ghsni.tmp"
    _agh_log "WARN 注入校验失败（写入 $_n 条 / 期望 $_want 条），未改动 AdGuardHome 配置"
    return 1
  fi

  # 用 cat 覆盖而不是 mv：保留原 inode、属主与权限位（AdGuardHome 以 uid0:gid9000 跑，600）。
  # 只恢复属主：cat 覆盖不改 mode，再 chmod 反而会把它的权限改掉。
  cat "$AGH_YAML.ghsni.tmp" > "$AGH_YAML"
  rm -f "$AGH_YAML.ghsni.tmp"
  chown 0:9000 "$AGH_YAML"

  # 没在跑就只把配置写好、不替它启动：它自己的 service.sh 会起，这里再起一份是跟它抢端口。
  # 配置写在它的 yaml 里，它下次启动必然读到，不需要我们代劳。
  if ! _agh_running; then
    _agh_log "已写入 AdGuardHome 上游（$_want 个基域 -> 127.0.0.1:$AGH_DNS_PORT）；它当前未运行，下次启动即生效"
    echo "$_want" > "$(_agh_state)/agh.upstream"
    return 0
  fi

  if agh_restart; then
    _agh_log "已注入 AdGuardHome 上游并生效：$_want 个基域 -> 127.0.0.1:$AGH_DNS_PORT（AdGuard dns 端口 $(_agh_port)）"
    echo "$_want" > "$(_agh_state)/agh.upstream"
    return 0
  fi

  # 注入后起不来：只撤回本模块加的那几行再起一次，不整份还原（整份还原会盖掉它的端口）。
  # 撤回成功也只是回到「GitHub 走它原上游」，注入这件事本身仍算失败，返回非 0，让验收判红。
  _agh_log "ERROR 注入后 AdGuardHome 未在 dns 端口监听，撤回注入条目"
  if ! _agh_strip; then
    _agh_log "ERROR 撤回注入条目失败，AdGuardHome 配置保持注入后状态"
    return 1
  fi
  if agh_restart; then
    _agh_log "已撤回注入条目，AdGuardHome 恢复运行（GitHub 解析回到它的原上游，注入未生效）"
  else
    _agh_log "ERROR 撤回注入后 AdGuardHome 仍未起来，需检查 $AGH_DIR/crash.log"
  fi
  return 1
}

# 卸载/关模块时调用：把上游还原成注入前那份，并让 AdGuardHome 重载回去。
agh_upstream_rollback() {
  agh_detect || return 0
  # 旧版本留下的整份备份是本模块造的，卸载时一并清掉（§32：本模块名下零残留）。
  if [ -f "$AGH_STALE" ]; then
    rm -f "$AGH_STALE"
  fi
  if ! agh_has_inject; then
    return 0
  fi
  if ! _agh_strip; then
    _agh_log "ERROR 撤回 AdGuardHome 上游条目失败，条目仍在它的配置里"
    return 1
  fi
  rm -f "$(_agh_state)/agh.upstream"
  if ! _agh_running; then
    _agh_log "已撤回 AdGuardHome 上游条目（它当前未运行，下次启动即生效）"
    return 0
  fi
  if agh_restart; then
    _agh_log "已撤回 AdGuardHome 上游条目并重载"
  else
    _agh_log "WARN 已撤回 AdGuardHome 上游条目，但重载失败，下次开机或手动启动会生效"
  fi
  return 0
}
