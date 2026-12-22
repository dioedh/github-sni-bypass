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

LOG=/data/adb/github-sni-bypass/log
PIDF=/data/adb/github-sni-bypass/st.pid
CIPORT=1081
[ -f /data/adb/modules/github-sni-bypass/conf/config.conf ] && . /data/adb/modules/github-sni-bypass/conf/config.conf && CIPORT=${CIPORT:-1081}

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
# v5.5.8：不再把 /proc/<pid>/cmdline 直接喂给 tr（进程中途退出会让 tr 无限重试 read()，
# 实测空转 12 分钟吃满一核）。本脚本按设计不 source 共享库，所以这里内联同一口径的
# 有界读：head -c 限长，tr 从管道取数，EOF/EPIPE 必然到达。改口径时须同步 lib/proc.sh。
CLEAN_ARGS_MAX=16384
cargs() { head -c "$CLEAN_ARGS_MAX" "/proc/$1/cmdline" 2>/dev/null | tr '\0' ' '; }
for p in $(pgrep -f "sentinel" 2>/dev/null); do
  case "$(cargs "$p")" in
    *"/data/adb/modules/github-sni-bypass/lib/sentinel.sh"*) ;;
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

# 1b. 火狐看护已并入哨兵 tick（v5.7.2 返工，lib/ffwatch.sh 已删除），这里不再单杀。
#     仅清历史残留：老版本装过的机子上可能还有 ffwatch.sh 进程在空转。
for p in $(pgrep -f "lib/ffwatch.sh" 2>/dev/null); do
  case "$(cargs "$p")" in
    *"/data/adb/modules/github-sni-bypass/lib/ffwatch.sh"*) ;;
    *) continue ;;
  esac
  kill "$p" 2>/dev/null
  log "历史火狐看护残留已清理 pid=$p"
done

# 1c. 停启动预热（lib/warmup.sh）。一次性壳，正常 ≤90s 自己退；被强杀留下时按 argv 收。
for p in $(pgrep -f "lib/warmup.sh" 2>/dev/null); do
  case "$(cargs "$p")" in
    *"/data/adb/modules/github-sni-bypass/lib/warmup.sh"*) ;;
    *) continue ;;
  esac
  kill "$p" 2>/dev/null
  log "预热壳已停止 pid=$p"
done

# 2. 停 ciadpi
if pidof ciadpi >/dev/null 2>&1; then
  for p in $(pidof ciadpi); do
    kill "$p" 2>/dev/null
    log "ciadpi 已停止 pid=$p"
  done
fi
rm -f /data/local/tmp/ciadpi.pid
rm -f /data/adb/github-sni-bypass/svc.lock
rm -rf /data/adb/github-sni-bypass/svc.lock.d

# 3. 删本模块的 443 重定向规则（v1.6.1：只删指到本端口的，不碰用户别的代理模块）
del=0
while :; do
  r=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -- "--dport 443" | grep -E -- "--to-ports (\$CIPORT|\$\{COVERPORT:-443\})" | head -n 1)
  [ -z "$r" ] && break
  set -- $r
  shift
  iptables -t nat -D "$@" 2>/dev/null || break
  del=$((del+1))
done
log "iptables 443 规则已删 $del 条"

# 4. uid 0 例外规则（如果当初写了）
# v3.7.5：原来按两条写死的规格 -C 删除，match 顺序与实际规则不一致时删不掉
# （iptables -C 要求规格匹配），会残留一条 root 直连放行。改成按链内容逐条删。
for r in $(iptables -t nat -S OUTPUT 2>/dev/null | grep -- '--uid-owner 0' | grep -- '-j RETURN' | sed 's/^-A /-D /'); do
  iptables -t nat $r 2>/dev/null && log "uid0 例外已删：$r"
done

# 5. hosts 兜底（v1.3.4）：只解「绑的是本模块文件」那一层
# v1.6.1：以前只要有挂载就 umount。本机 /system/etc/hosts 本身是 dm-NN 的文件挂载点，
# 无条件 umount 会把系统自己的 hosts 卸掉（重启前解析全乱）。改成比 inode。
a=$(stat -c '%d:%i' /system/etc/hosts 2>/dev/null)
b=$(stat -c '%d:%i' /data/adb/github-sni-bypass/hosts 2>/dev/null)
if [ -n "$a" ] && [ -n "$b" ] && [ "$a" = "$b" ]; then
  umount /system/etc/hosts 2>/dev/null && log "hosts bind 已解除"
else
  log "hosts 挂的不是本模块文件（或是系统自带挂载点），不动它"
fi
# v3.7.0：状态全部收在 /data/adb/github-sni-bypass/ 一个目录里，整目录删掉即可，不再逐个列文件名。
# 后面两行只清「从旧版升级上来」的残留，新装设备没有这些路径，rm 会静默跳过。
rm -rf /data/adb/github-sni-bypass
rm -rf /data/local/tmp/ghsni-* /data/local/tmp/.ghsni-* /data/local/tmp/ghsni
# ghrp 日志落在 /data/local/tmp（/data/adb 是 0700 root，降权后的 ghrp 写不了），
# 名字不匹配上面的 ghsni-* 通配，必须单独删，否则卸载后留渣。
rm -f /data/local/tmp/ghrp.log

echo
log "清理完成，建议 adb reboot。"


