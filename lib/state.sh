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
