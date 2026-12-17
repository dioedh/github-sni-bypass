#!/system/bin/sh
# lib/state.sh —— 运行期状态的唯一目录（v3.7.0）
#
# 以前的布局：53 个 ghsni-* 散在 /data/adb 根目录，5 个散在 /data/local/tmp。
# 问题有两个：用户侧看着像「模块把垃圾释放得到处都是」；清理时靠一长串 rm 列表，
# 漏一个就留渣。
# 现在全部收进 /data/adb/ghsni/ 一个目录：
#   - /data/adb 下只多这一项，跟模块目录并列，视觉上就是两项；
#   - 卸载/清理只要删目录，不存在漏项；
#   - 状态不在模块目录里，magisk --install-module 整体替换模块目录时不会丢。
#
# 目录内命名保持原名去掉 ghsni- 前缀（hosts / dyn / log …），
# 老设备升级时由 state_migrate 一次性搬进来，不需要重新探测。

STATE_DIR=${STATE_DIR:-/data/adb/ghsni}

state_init() {
  mkdir -p "$STATE_DIR" 2>/dev/null
  # 0711 而不是 0700：ghrp 以 uid 2000 跑，要能「穿过」目录写 ghrp.log。
  # others 没有 r，列不出目录内容，ca.key 仍是 0600，降权进程读不到私钥。
  chmod 711 "$STATE_DIR" 2>/dev/null
}

state_migrate() {
  state_init || return 0
  for _sm in /data/adb/ghsni-*; do
    [ -e "$_sm" ] || continue
    _smb=${_sm##*/ghsni-}
    if [ -e "$STATE_DIR/$_smb" ]; then
      rm -rf "$_sm" 2>/dev/null
    else
      mv -f "$_sm" "$STATE_DIR/$_smb" 2>/dev/null
    fi
  done
  for _sm in /data/adb/ghsni.log /data/adb/ghsni.log.[0-9]*; do
    [ -f "$_sm" ] || continue
    _smb=log${_sm#/data/adb/ghsni.log}
    if [ -e "$STATE_DIR/$_smb" ]; then
      rm -f "$_sm" 2>/dev/null
    else
      mv -f "$_sm" "$STATE_DIR/$_smb" 2>/dev/null
    fi
  done
  for _sm in /data/local/tmp/ghsni-* /data/local/tmp/.ghsni-*; do
    [ -e "$_sm" ] || continue
    # ghsni-hint 是在役热快照（ghrp 通过 -hintfile 每轮热重载读它），不是旧布局残留：
    # 这条通配曾经把它扫走，ghrp 随即报「热重载快照读取失败 … no such file」（2026-12-16 实测）。
    case "${_sm##*/}" in ghsni-hint) continue ;; esac
    _smb=${_sm##*/}
    _smb=${_smb#.}
    _smb=${_smb#ghsni-}
    if [ -e "$STATE_DIR/$_smb" ]; then
      rm -rf "$_sm" 2>/dev/null
    else
      mv -f "$_sm" "$STATE_DIR/$_smb" 2>/dev/null
    fi
  done
  return 0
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