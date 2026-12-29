#!/system/bin/sh
# ---------------------------------------------------------------------------
# selfcheck.sh —— 模块自检链（骨架自带，§38）
#
# 为什么长在模块里：模块是独立产物，交付出去以后没有执行者、没有 PC、没有 adb。
# 检测要是只能靠人在外面一条条敲命令触发，那这个模块就永远得带着一个"操作员"。
# 所以检测链放在模块自己身上：开机后自己按下面的顺序跑一遍，结论落盘；
# 执行者 / 用户只读结论，不代跑、不逐项触发。
#
# 结论文件：/data/adb/<id>/run/selfcheck.txt
#   第 1 行：<boot_id> <开机秒数> <模块版本>        ← 不带时钟时间（开机早期时钟没对齐）
#   中间行：名称|OK|说明   或   名称|FAIL|说明
#   最后行：结论|OK|n 项全通过 耗时 Ns   或   结论|FAIL|m 项失败 耗时 Ns
# 退出码：0 = 全 OK；非 0 = 有 FAIL
#
# 边界（和 §26 / §36 分开）：
#   - 一次开机只跑一次（同一 boot_id 有标记就跳过），跑完就退出，不常驻、不循环、不做拉活；
#   - 每项都有上限，超时按 FAIL 记，绝不把开机卡住；
#   - 只读为主：不改系统状态、不改模块判定依据（§30），发现坏了只写结论，不自行"修好再说"。
#
# 加自己的检查项：照着 _item 的用法往下加，顺序就是你想让它跑的先后。
# ---------------------------------------------------------------------------
: "${MODDIR:=${0%/*}}"
: "${MODPATH:=$MODDIR}"

umask 022

# ---- 认身份：优先用安装期注入的 MODID，没有才从 MODDIR 推 ----
_ID=''
if [ -n "$MODID" ]; then
  _ID=$MODID
else
  case "$MODDIR" in
    /data/adb/modules/*) _ID=${MODDIR#/data/adb/modules/} ;;
  esac
fi
case "$_ID" in
  ''|[!a-z]*|*[!a-z0-9._-]*) _ID='' ;;
esac
[ -n "$_ID" ] || exit 0

_RUN=/data/adb/$_ID/run
mkdir -p "$_RUN" 2>/dev/null || exit 0
_OUT="$_RUN/selfcheck.txt"

_BOOT=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
[ -n "$_BOOT" ] || _BOOT='unknown'

# 同一开机只跑一次：标记存在即退出（热重启重拉、两路拉起都靠这个去重）
_MARK="$_RUN/selfcheck.$_BOOT"
if [ -e "$_MARK" ]; then
  exit 0
fi
# 单实例：抢不到锁说明另一份正在跑，直接退
_LOCK="$_RUN/selfcheck.lock"
mkdir "$_LOCK" 2>/dev/null || exit 0
trap 'rmdir "$_LOCK" 2>/dev/null' EXIT INT TERM

_VER=$(sed -n 's/^version=//p' "$MODDIR/module.prop" 2>/dev/null | head -n 1)
_UP0=$(cut -d. -f1 /proc/uptime 2>/dev/null)
: > "$_OUT" 2>/dev/null || exit 0
echo "$_BOOT $_UP0 $_VER" >> "$_OUT"

_FAIL=0
_OKS=0

# 每项上限（秒）：超时直接判 FAIL，不把开机拖住
_TIMEBOX=20

# _item <名称> <命令...>   —— 退出码 0 记 OK，否则记 FAIL
_item() {
  _name=$1
  shift
  # 名称不许带竖线：结论是 `名称|状态|说明` 三段制，名称里再出现 | 会让读结论的一方切错列
  _name=$(printf '%s' "$_name" | tr '|' '_')
  if command -v timeout >/dev/null 2>&1; then
    if timeout "$_TIMEBOX" "$@" >/dev/null 2>&1; then _r=OK; else _r=FAIL; fi
  else
    if "$@" >/dev/null 2>&1; then _r=OK; else _r=FAIL; fi
  fi
  if [ "$_r" = "OK" ]; then
    _OKS=$((_OKS + 1))
    echo "$_name|OK|通过" >> "$_OUT"
  else
    _FAIL=$((_FAIL + 1))
    echo "$_name|FAIL|退出码非 0 或超时（上限 ${_TIMEBOX}s）" >> "$_OUT"
  fi
}

# ---- 检查项：从下面开始按顺序加 ----

# 1) 模块文件：清单可读
_item '模块文件' test -r "$MODDIR/module.prop"

# 2) 数据目录：自己的数据目录可写（写不进去说明权限或挂载有问题）
_item '数据目录' test -w "$_RUN"

# 3) 引擎与域名清单在位
_item '反代引擎' sh "$MODDIR/lib/probe.sh" engine

# 4) hosts 钉定：系统生效的 hosts 里有 127.0.0.1 github.com
_item 'hosts钉定' sh "$MODDIR/lib/probe.sh" hosts

# 5) 证书入库：CA 指纹文件在系统证书库里
_item '证书入库' sh "$MODDIR/lib/probe.sh" cert

# 6) 443 监听：内核 LISTEN 里有 127.0.0.1:443 或 [::1]:443
_item '443监听' sh "$MODDIR/lib/probe.sh" listen

# 7) 本地 TLS：用系统证书库校验一次叶证书（验信任链，不验端口）
_item '本地TLS' sh "$MODDIR/lib/probe.sh" tls

# ---- 检查项到此结束 ----

# 结论行：一行读完就知道这次开机自检过没过
_UP1=$(cut -d. -f1 /proc/uptime 2>/dev/null)
_DT=$(( ${_UP1:-0} - ${_UP0:-0} ))
if [ "$_FAIL" -eq 0 ]; then
  echo "结论|OK|${_OKS} 项全通过 耗时 ${_DT}s" >> "$_OUT"
else
  echo "结论|FAIL|${_FAIL} 项失败 耗时 ${_DT}s" >> "$_OUT"
fi

# 标记这次开机已经自检过（放在最后：中途被杀就下次开机重跑，不留"跑过"的假记录）
echo "$_UP1" > "$_MARK" 2>/dev/null

if [ "$_FAIL" -eq 0 ]; then
  exit 0
fi
exit 1
