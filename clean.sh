#!/system/bin/sh
# 独立清理脚本（模块目录被手动删除后的兜底）
#
# uninstall.sh 只在 Magisk 卸载模块时被调用；如果你直接 rm -rf 掉了
# /data/adb/modules/github-sni-bypass，卸载逻辑根本不会执行，iptables 规则
# 和进程会留在系统里。这个脚本不依赖模块目录，单独拷出来就能跑。
#
# 用法：
#   adb push clean.sh /data/local/tmp/
#   adb shell su -c "sh /data/local/tmp/clean.sh"
#   然后 adb reboot

LOG=/data/adb/ghsni.log
PIDF=/data/local/tmp/ghsni-st.pid
CIPORT=1081
[ -f /data/adb/modules/github-sni-bypass/config.conf ] && . /data/adb/modules/github-sni-bypass/config.conf && CIPORT=${CIPORT:-1081}

# v3.3.1：clean.sh 必须在模块目录被删后仍能跑，所以不 source 共享库，这里是唯一一份内联容量守卫
log() {
  echo "[clean] $*"
  _cmax=${LOG_MAX:-204800}
  [ -f "$LOG" ] && [ "$(wc -c < "$LOG" 2>/dev/null || echo 0)" -gt "$_cmax" ] 2>/dev/null && mv -f "$LOG" "$LOG.1" 2>/dev/null
  echo "$(date '+%Y-%m-%d %H:%M:%S') [clean] $*" >>"$LOG" 2>/dev/null
}

# 1. 停哨兵（先停，否则它会立刻把 ciadpi 和规则拉回来）
if [ -f "$PIDF" ]; then
  sp=$(cat "$PIDF" 2>/dev/null)
  if [ -n "$sp" ] && kill -0 "$sp" 2>/dev/null; then
    kill "$sp" 2>/dev/null
    log "哨兵已停止 pid=$sp"
  fi
  rm -f "$PIDF"
fi
# 兜底：按命令行特征找残留哨兵（v1.6.1：原来匹配 ghsni-st.pid，哨兵命令行里没有这个串，永远找不到）
# v3.1.0：只认本模块目录。原来裸匹配 sentinel.sh，实测会把隔壁 /data/adb/agh-coexist 的同名哨兵
# 一起杀掉（它也叫 sentinel.sh），属于跨模块误伤；历史版本用 `sh ./sentinel.sh` 启动的，
# 用 /proc/<pid>/cwd 是否指向本模块目录来收口。
for p in $(pgrep -f "sentinel" 2>/dev/null); do
  case "$(tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null)" in
    *"/data/adb/modules/github-sni-bypass/sentinel.sh"*) ;;
    *)
      _cwd=$(readlink "/proc/$p/cwd" 2>/dev/null)
      case "$_cwd" in
        /data/adb/modules/github-sni-bypass*) ;;
        *) continue ;;
      esac ;;
  esac
  kill "$p" 2>/dev/null
  log "哨兵残留已清理 pid=$p"
done

# 2. 停 ciadpi
if pidof ciadpi >/dev/null 2>&1; then
  for p in $(pidof ciadpi); do
    kill "$p" 2>/dev/null
    log "ciadpi 已停止 pid=$p"
  done
fi
rm -f /data/local/tmp/ciadpi.pid
rm -f /data/local/tmp/ghsni-svc.lock
rm -rf /data/local/tmp/ghsni-svc.lock.d

# 3. 删本模块的 443 重定向规则（v1.6.1：只删指到本端口的，不碰用户别的代理模块）
del=0
while :; do
  r=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -- "--dport 443" | grep -- "--to-ports $CIPORT" | head -n 1)
  [ -z "$r" ] && break
  set -- $r
  shift
  iptables -t nat -D "$@" 2>/dev/null || break
  del=$((del+1))
done
log "iptables 443 规则已删 $del 条"

# 4. uid 0 例外规则（如果当初写了）
while iptables -t nat -C OUTPUT -p tcp -m owner --uid-owner 0 -j RETURN 2>/dev/null; do
  iptables -t nat -D OUTPUT -p tcp -m owner --uid-owner 0 -j RETURN 2>/dev/null
done
# v2.2.1：uid 0 例外已改为放过 53 的形式，两种规格都清
while iptables -t nat -C OUTPUT -p tcp ! --dport 53 -m owner --uid-owner 0 -j RETURN 2>/dev/null; do
  iptables -t nat -D OUTPUT -p tcp ! --dport 53 -m owner --uid-owner 0 -j RETURN 2>/dev/null
done

# 5. hosts 兜底（v1.3.4）：只解「绑的是本模块文件」那一层
# v1.6.1：以前只要有挂载就 umount。本机 /system/etc/hosts 本身是 dm-NN 的文件挂载点，
# 无条件 umount 会把系统自己的 hosts 卸掉（重启前解析全乱）。改成比 inode。
a=$(stat -c '%d:%i' /system/etc/hosts 2>/dev/null)
b=$(stat -c '%d:%i' /data/adb/ghsni-hosts 2>/dev/null)
if [ -n "$a" ] && [ -n "$b" ] && [ "$a" = "$b" ]; then
  umount /system/etc/hosts 2>/dev/null && log "hosts bind 已解除"
else
  log "hosts 挂的不是本模块文件（或是系统自带挂载点），不动它"
fi
rm -f /data/adb/ghsni-hosts /data/adb/ghsni-hosts-base /data/adb/ghsni-pins /data/adb/ghsni-probe /data/adb/ghsni-acc /data/adb/ghsni-acc-stamp /data/adb/ghsni-acc-bad /data/adb/ghsni-acc-src /data/adb/ghsni-pins-520 /data/adb/ghsni-520-stamp /data/adb/ghsni-520-bad /data/adb/ghsni-520-src /data/adb/ghsni-dyn /data/adb/ghsni-dyn.new /data/adb/ghsni-directset /data/adb/ghsni-race

echo
log "清理完成，建议 adb reboot。"


