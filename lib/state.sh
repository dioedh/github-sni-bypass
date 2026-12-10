#!/system/bin/sh
# lib/state.sh —— 运行期状态的唯一目录（v3.7.0）
#
# 以前的布局：53 个 ghsni-* 散在 /data/adb 根目录，5 个散在 /data/local/tmp。
# 问题有两个：用户侧看着像「模块把垃圾释放得到处都是」；清理时靠一长串 rm 列表，
# 漏一个就留渣（历史上已经漏过 ghsni-linedead 与 lfail.*）。
# 现在全部收进 /data/adb/ghsni/ 一个目录：
#   - /data/adb 下只多这一项，跟模块目录并列，视觉上就是两项；
#   - 卸载/清理只要删目录，不存在漏项；
#   - 状态不在模块目录里，magisk --install-module 整体替换模块目录时不会丢。
#
# 目录内命名保持原名去掉 ghsni- 前缀（pins / hosts / dyn / log / lfail.<域> …），
# 老设备升级时由 state_migrate 一次性搬进来，不需要重新探测。

STATE_DIR=${STATE_DIR:-/data/adb/ghsni}
# 打点类状态（冷却、重测、失败计数）超过这个秒数就没有意义了
STATE_DT_TTL=${STATE_DT_TTL:-86400}

state_init() {
  mkdir -p "$STATE_DIR" 2>/dev/null
  chmod 700 "$STATE_DIR" 2>/dev/null
}

# 旧布局一次性迁移。三处来源：/data/adb/ghsni-<名>、/data/adb/ghsni.log*、/data/local/tmp/{,.}ghsni-<名>。
# 目标已存在时以新目录为准，旧的直接删（说明上一次迁移只做了一半）。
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
#   1) pw.<pid> / pb.<pid> 工作目录：进程不在了就是被强杀留下的（trap 挡不住 SIGKILL）
#   2) pwcool / pwfail / dretest 打点：超过 STATE_DT_TTL 自动失效
#   3) dretest 打点：只对仍在直连放行名单里的 IP 有意义，其余一律删
state_gc() {
  [ -d "$STATE_DIR" ] || return 0
  _sg_now=$(date +%s 2>/dev/null)
  case "$_sg_now" in ''|*[!0-9]*) _sg_now=0 ;; esac

  for _sg in "$STATE_DIR"/pw.* "$STATE_DIR"/pb.* "$STATE_DIR"/520f.*; do
    [ -d "$_sg" ] || continue
    _sgn=${_sg##*/}
    _sgp=${_sgn#pw.}
    _sgp=${_sgp#pb.}
    _sgp=${_sgp#520f.}
    case "$_sgp" in
      ''|*[!0-9]*) rm -rf "$_sg" 2>/dev/null ;;
      *) [ -d "/proc/$_sgp" ] || rm -rf "$_sg" 2>/dev/null ;;
    esac
  done

  if [ "$_sg_now" -gt 0 ]; then
    for _sg in "$STATE_DIR"/pwcool-* "$STATE_DIR"/pwfail-* "$STATE_DIR"/dretest-*; do
      [ -f "$_sg" ] || continue
      _sgt=$(cat "$_sg" 2>/dev/null)
      case "$_sgt" in
        ''|*[!0-9]*) rm -f "$_sg" 2>/dev/null; continue ;;
      esac
      [ $(( _sg_now - _sgt )) -gt "$STATE_DT_TTL" ] && rm -f "$_sg" 2>/dev/null
    done
  fi

  _sg_ds=${DYN_DIRECT_SET:-$STATE_DIR/directset}
  for _sg in "$STATE_DIR"/dretest-*; do
    [ -f "$_sg" ] || continue
    _sgip=$(echo "${_sg##*/dretest-}" | tr '_' '.')
    grep -qxF "$_sgip" "$_sg_ds" 2>/dev/null || rm -f "$_sg" 2>/dev/null
  done

  # 一次性临时件（切法校验日志的轮转件）。cidr 不在这里删：
  # hosts-conf 的动态 /32 对账会临时写它再立刻读，回收会打断那一步。
  rm -f "$STATE_DIR"/dvt.log.1 2>/dev/null
  return 0
}