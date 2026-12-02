#!/system/bin/sh
# 卸载时撤干净：停进程、停哨兵、删 iptables 规则、解除 hosts 钉定
MODDIR=${0%/*}
[ "$MODDIR" = "$0" ] && MODDIR=/data/adb/modules/github-sni-bypass
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
CIPORT=${CIPORT:-1081}

# 先停哨兵，否则它会把服务重新拉起来
if [ -f /data/local/tmp/ghsni-st.pid ]; then
  kill -9 "$(cat /data/local/tmp/ghsni-st.pid)" 2>/dev/null
  rm -f /data/local/tmp/ghsni-st.pid
fi
# v3.1.0：只杀本模块的哨兵。裸匹配 sentinel.sh 会把 /data/adb/agh-coexist 的同名哨兵一起杀掉，
# 卸载本模块却让隔壁模块失去自愈，属于跨模块误伤。
for p in $(ps -A -o PID,ARGS 2>/dev/null | awk '/github-sni-bypass\/sentinel\.sh/ && !/awk/ {print $1}'); do
  kill -9 "$p" 2>/dev/null
done

if [ -f /data/local/tmp/ciadpi.pid ]; then
  kill -9 "$(cat /data/local/tmp/ciadpi.pid)" 2>/dev/null
  rm -f /data/local/tmp/ciadpi.pid
fi
for p in $(pidof ciadpi); do kill -9 "$p" 2>/dev/null; done

# 删掉本模块的重定向规则（v1.6.1：只删「指到本端口」的那些）
# 以前是「凡是带 --dport 443 的规则全删」，用户再装别的代理模块时会把对方的规则一起清掉。
n_del=0
while :; do
  line=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -- "--dport 443" | grep -- "--to-ports $CIPORT" | head -n 1)
  [ -z "$line" ] && break
  set -- $line
  shift
  iptables -t nat -D "$@" 2>/dev/null || break
  n_del=$((n_del + 1))
done
while iptables -t nat -D OUTPUT -p tcp -m owner --uid-owner 0 -j RETURN 2>/dev/null; do :; done
# v2.2.1：uid 0 例外已改为放过 53 的形式，卸载时两种规格都要清
while iptables -t nat -D OUTPUT -p tcp ! --dport 53 -m owner --uid-owner 0 -j RETURN 2>/dev/null; do :; done

# v1.6.5：撤掉 MSS clamp 的 mangle 规则（按 comment 精确删，不动别的模块）
n_mss=0
iptables -t mangle -S OUTPUT 2>/dev/null | grep -- 'ghsni-mss' | while read -r line; do
  set -- $line
  shift
  iptables -t mangle -D "$@" 2>/dev/null
done

# v3.3.8：撤掉 QUIC(UDP/443) 拦截规则，否则卸载后 GitHub 的 QUIC 仍被拒
iptables -S OUTPUT 2>/dev/null | grep -- 'ghsni-quic' | while read -r line; do
  set -- $line
  shift
  iptables -D "$@" 2>/dev/null
done

# v3.4.0：停钉定看门狗，并清掉它的失败计数/冷却状态，避免重装后沿用旧判定
if [ -f /data/local/tmp/pinwatch.pid ]; then
  kill -9 "$(cat /data/local/tmp/pinwatch.pid)" 2>/dev/null
  rm -f /data/local/tmp/pinwatch.pid
fi
for p in $(ps -A -o PID,ARGS 2>/dev/null | awk '/github-sni-bypass\/pinwatch\.sh/ && !/awk/ {print $1}'); do
  kill -9 "$p" 2>/dev/null
done
rm -f /data/adb/ghsni-pwfail-* /data/adb/ghsni-pwcool-*

# hosts 钉定：先解除 bind，再清生成的文件（不清的话下次装会以旧状态为准）
# 只卸「绑的是我们自己的文件」那一层，别误卸系统自带的 /system/etc/hosts 挂载点
a=$(stat -c '%d:%i' /system/etc/hosts 2>/dev/null)
b=$(stat -c '%d:%i' /data/adb/ghsni-hosts 2>/dev/null)
if [ -n "$a" ] && [ -n "$b" ] && [ "$a" = "$b" ]; then
  umount /system/etc/hosts 2>/dev/null
fi
rm -f /data/adb/ghsni-hosts /data/adb/ghsni-hosts-base /data/adb/ghsni-pins /data/adb/ghsni-probe /data/adb/ghsni-acc /data/adb/ghsni-acc-stamp /data/adb/ghsni-acc-bad /data/adb/ghsni-acc-src /data/adb/ghsni-pins-520 /data/adb/ghsni-520-stamp /data/adb/ghsni-520-bad /data/adb/ghsni-520-src /data/adb/ghsni-dyn /data/adb/ghsni-dyn.new /data/adb/ghsni-directset /data/adb/ghsni-race /data/adb/ghsni-pool-bad
# v1.6.5：切法状态与 MSS 值也要清——留着会让重装后沿用旧 cur / 旧坏名单
rm -f /data/adb/ghsni-desync /data/adb/ghsni-mss-val

rm -f /data/local/tmp/ghsni-svc.lock
rm -rf /data/local/tmp/ghsni-svc.lock.d

# v3.3.6：连轮转文件一起清。原来只删 ghsni.log，log.1 / log.t 会留 200 KB 以上在 /data/adb
rm -f /data/adb/ghsni.log /data/adb/ghsni.log.1 /data/adb/ghsni.log.t /data/adb/ghsni.log.*

