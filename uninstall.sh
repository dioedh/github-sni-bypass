#!/system/bin/sh
# 卸载时撤干净：停进程、停哨兵、删 iptables 规则、解除 hosts 绑定
# 绝对化：用相对路径启动（cd 到模块目录后 sh ./service.sh）时 "${0%/*}" 是 "."，
# 会让「按模块路径找进程」这类判断全部失效——实测哨兵被数成 0 个、重复实例清不掉。
[ -n "$MODDIR" ] || MODDIR=$(cd "${0%/*}" 2>/dev/null && pwd)
[ -f "$MODDIR/module.prop" ] || MODDIR=/data/adb/modules/github-sni-bypass
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
CIPORT=${CIPORT:-1081}

# 先停哨兵，否则它会把服务重新拉起来
if [ -f /data/adb/ghsni/st.pid ]; then
  kill -9 "$(cat /data/adb/ghsni/st.pid)" 2>/dev/null
  rm -f /data/adb/ghsni/st.pid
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

# v4.2.8：撤掉 Pages 接管规则（ghsni-pages），否则卸载后 Pages 段仍被指到 127.0.0.1:443
# v4.2.8：撤掉反代出站的 uid 分流规则（按 uid 匹配，与本模块 443 枚举规则无关）
while iptables -t nat -D OUTPUT -m owner --uid-owner "${GHRP_UID:-2000}" -p tcp -m tcp --dport 443 -j REDIRECT --to-ports "${CIPORT:-1081}" 2>/dev/null; do :; done
iptables -t nat -S OUTPUT 2>/dev/null | grep -- '--comment ghsni-pages' | while read -r line; do
  set -- $line
  shift
  iptables -t nat -D "$@" 2>/dev/null
done
# v3.4.5：撤掉直连放行规则（ghsni-direct），否则卸载后这些 IP 仍然不做分片
iptables -t nat -S OUTPUT 2>/dev/null | grep -- 'ghsni-direct' | while read -r line; do
  set -- $line
  shift
  iptables -t nat -D "$@" 2>/dev/null
done

# hosts 绑定：先解除 bind，再清生成的文件（不清的话下次装会以旧状态为准）
# 只卸「绑的是我们自己的文件」那一层，别误卸系统自带的 /system/etc/hosts 挂载点
a=$(stat -c '%d:%i' /system/etc/hosts 2>/dev/null)
b=$(stat -c '%d:%i' /data/adb/ghsni/rs-hosts 2>/dev/null)
if [ -n "$a" ] && [ -n "$b" ] && [ "$a" = "$b" ]; then
  umount /system/etc/hosts 2>/dev/null
fi
# v3.7.0：运行期状态全在 /data/adb/ghsni/ 一个目录里，整目录删掉就干净了。
# 以前是一长串 rm 列表，每次新增状态文件都要记得来改这里，漏一次就留渣。现在没有这个维护点。
rm -rf /data/adb/ghsni
# 旧布局（≤v3.6.8）散在 /data/adb 根与 /data/local/tmp 的残留，一并清掉
rm -f /data/adb/ghsni-* /data/adb/ghsni.log /data/adb/ghsni.log.[0-9]*
rm -rf /data/local/tmp/ghsni-* /data/local/tmp/.ghsni-*

