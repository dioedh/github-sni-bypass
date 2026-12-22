#!/system/bin/sh
# lib/state.sh —— 运行期状态的唯一目录（v3.7.0）
#
# 以前的布局：53 个 ghsni-* 散在 /data/adb 根目录，5 个散在 /data/local/tmp。
# 问题有两个：用户侧看着像「模块把垃圾释放得到处都是」；清理时靠一长串 rm 列表，
# 漏一个就留渣。
# 现在全部收进 /data/adb/github-sni-bypass/ 一个目录：
#   - /data/adb 下只多这一项，跟模块目录并列，视觉上就是两项；
#   - 卸载/清理只要删目录，不存在漏项；
#   - 状态不在模块目录里，magisk --install-module 整体替换模块目录时不会丢。
#
# 目录内命名保持原名（hosts / dyn / log …）。旧布局的搬迁代码已删除：不再为历史版本留兼容层。

STATE_DIR=${STATE_DIR:-/data/adb/github-sni-bypass}

# ghrp 日志的唯一落点。不能放 STATE_DIR 里：
# /data/adb 是 0700 的 root 目录，降权到 uid 2000 的 ghrp 连穿过都不行，
# 任何 /data/adb 下的文件都打不开（实测把文件 chcon 成 shell_data_file 也救不了，
# 挡在目录这一层）。日志会在第一次轮转后永久静默——现场 ghrp.log 停在 8388555
# 字节、mtime 冻结、进程 fd 里没有日志句柄，就是这条链。
# /data/local/tmp 是 shell_data_file、uid2000 可读写，hint 热文件本来就在那里。
GHLOG_PATH=${GHLOG_PATH:-/data/local/tmp/ghrp.log}

state_init() {
  mkdir -p "$STATE_DIR" 2>/dev/null
  # 0711 而不是 0700：ghrp 以 uid 2000 跑，要能「穿过」目录读它自己的状态文件。
  # others 没有 r，列不出目录内容，ca.key 仍是 0600，降权进程读不到私钥。
  chmod 711 "$STATE_DIR" 2>/dev/null
}

# 存储写入的唯一入口：新内容先落临时文件 → 确认非空 → 原子替换。
# 直接 `> 目标` 会先把原文件截成 0 字节再写，这中间任何读取都拿到空内容；
# 存储是唯一真源，顺序必须是「新的到位，旧的才让位」，宁可这次不更新，也不许出现空窗。
# 用法：store_put <目标文件> <内容>
#       store_put <目标文件> - < 内容
store_put() {
  _sp_f=$1; _sp_v=$2
  _sp_d=${_sp_f%/*}
  mkdir -p "$_sp_d" 2>/dev/null
  _sp_t="$_sp_d/.${_sp_f##*/}.$$"
  if [ "$_sp_v" = "-" ]; then
    cat > "$_sp_t" 2>/dev/null
  else
    printf '%s\n' "$_sp_v" > "$_sp_t" 2>/dev/null
  fi
  # 只判 -s 不够：空串会写进一个换行，1 字节同样是 -s 为真，照样把原文件清成空行。
  # 所以必须确认里面有实字符，否则视为这次没有新内容，直接放弃、原文件原样保留。
  if [ -s "$_sp_t" ] && grep -q '[^[:space:]]' "$_sp_t" 2>/dev/null; then
    chmod 755 "$_sp_t" 2>/dev/null
    mv -f "$_sp_t" "$_sp_f" 2>/dev/null && return 0
  fi
  rm -f "$_sp_t" 2>/dev/null
  return 1
}

# 死垃圾回收。只删「确定没用」的东西，不碰任何在用的状态：
#   1) pb.<pid> 工作目录：进程不在了就是被强杀留下的（trap 挡不住 SIGKILL）
state_gc() {
  [ -d "$STATE_DIR" ] || return 0
  _sg_now=$(date +%s 2>/dev/null)
  case "$_sg_now" in ''|*[!0-9]*) _sg_now=0 ;; esac

  for _sg in "$STATE_DIR"/pb.*; do
    [ -d "$_sg" ] || continue
    _sgn=${_sg##*/}
    _sgp=${_sgn#pb.}
    case "$_sgp" in
      ''|*[!0-9]*) rm -rf "$_sg" 2>/dev/null ;;
      *) [ -d "/proc/$_sgp" ] || rm -rf "$_sg" 2>/dev/null ;;
    esac
  done

  # 一次性临时件（切法校验日志的轮转件）。cidr 不在这里删：
  # hosts-conf 的动态 /32 对账会临时写它再立刻读，回收会打断那一步。
  rm -f "$STATE_DIR"/dvt.log.1 2>/dev/null
  return 0
}

# 缓存排图：只留「公共页面资源」，下载物一律清掉。
# 旧对象没有 host / path 记录（meta 里只有 status/header/size/at/ttl），
# 只能按 Content-Type 认：release 资产、源码包、LFS 都是
# octet-stream / zip / gzip / tar。写入侧的 isDownload() 挡新的，
# 这里负责把升级前已落盘的旧对象清干净——否则那 64MB 永远不会自己消失。
cache_prune() {
  _cp_dir="$STATE_DIR/http"
  [ -d "$_cp_dir" ] || return 0
  _cp_n=0
  for _cp_m in "$_cp_dir"/*.meta; do
    [ -f "$_cp_m" ] || continue
    _cp_ct=$(sed -n 's/.*"Content-Type":\["\([^"]*\)".*/\1/p' "$_cp_m" 2>/dev/null | head -1 | tr 'A-Z' 'a-z')
    case "$_cp_ct" in
      application/octet-stream*|application/zip*|application/x-gzip*|application/gzip*|application/x-tar*)
        rm -f "$_cp_m" "${_cp_m%.meta}.body" 2>/dev/null && _cp_n=$((_cp_n + 1))
        ;;
    esac
  done
  if [ "$_cp_n" -gt 0 ] && type log >/dev/null 2>&1; then
    log "缓存排图：清掉 $_cp_n 个下载物对象"
  fi
  return 0
}
