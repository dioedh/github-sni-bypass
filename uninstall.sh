#!/system/bin/sh
# 卸载时撤干净：停进程、停哨兵、删 iptables 规则、解除 hosts 绑定
# 绝对化：用相对路径启动（cd 到模块目录后 sh ./service.sh）时 "${0%/*}" 是 "."，
# 会让「按模块路径找进程」这类判断全部失效——实测哨兵被数成 0 个、重复实例清不掉。
[ -n "$MODDIR" ] || MODDIR=$(cd "${0%/*}" 2>/dev/null && pwd)
[ -f "$MODDIR/module.prop" ] || MODDIR=/data/adb/modules/github-sni-bypass
[ -f "$MODDIR/conf/config.conf" ] && . "$MODDIR/conf/config.conf"
[ -f "$MODDIR/lib/cover.sh" ] && . "$MODDIR/lib/cover.sh"
# 停 ciadpi 的唯一实现（TERM → 等 3s → KILL）：-y 参数表只在正常退出时落盘。
[ -f "$MODDIR/lib/proc.sh" ] && . "$MODDIR/lib/proc.sh"
CIPORT=${CIPORT:-1081}

# 先停哨兵，否则它会把服务重新拉起来
if [ -f /data/adb/github-sni-bypass/st.pid ]; then
  kill -9 "$(cat /data/adb/github-sni-bypass/st.pid)" 2>/dev/null
  rm -f /data/adb/github-sni-bypass/st.pid
fi
# v3.1.0：只杀本模块的哨兵。裸匹配 sentinel.sh 会把 /data/adb/agh-coexist 的同名哨兵一起杀掉，
# 卸载本模块却让隔壁模块失去自愈，属于跨模块误伤。
for p in $(ps -A -o PID,ARGS 2>/dev/null | awk '/github-sni-bypass\/[^ ]*sentinel\.sh/ && !/awk/ {print $1}'); do
  kill -9 "$p" 2>/dev/null
done

if [ -f /data/local/tmp/ciadpi.pid ]; then
  rm -f /data/local/tmp/ciadpi.pid
fi
# 卸载也要优雅停：参数表留在 /data/adb 的存储里，重装后不必从零重试每条 IP。
ciadpi_stop

# 删掉本模块的重定向规则（v1.6.1：只删「指到本端口」的那些）
# 以前是「凡是带 --dport 443 的规则全删」，用户再装别的代理模块时会把对方的规则一起清掉。
n_del=0
while :; do
  line=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -- "--dport 443" | grep -E -- "--to-ports (\$CIPORT|\$\{COVERPORT:-443\})" | head -n 1)
  [ -z "$line" ] && break
  set -- $line
  shift
  iptables -t nat -D "$@" 2>/dev/null || break
  n_del=$((n_del + 1))
done
while iptables -t nat -D OUTPUT -p tcp -m owner --uid-owner 0 -j RETURN 2>/dev/null; do :; done
# v2.2.1：uid 0 例外已改为放过 53 的形式，卸载时两种规格都要清
while iptables -t nat -D OUTPUT -p tcp ! --dport 53 -m owner --uid-owner 0 -j RETURN 2>/dev/null; do :; done
# v6.0.6：v6.0.5 及更早的 ipt_uid0_sync 用 mkdir 目录锁，kill -9 后会残留，
# 卸载必须收走，否则残留锁对后续任何版本都是「拿不到锁」状态（零残留口径，§32）
rm -rf /data/local/tmp/ghsni-ipt.lock.d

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

# 撤掉反代出站 uid 分流规则与不分片段放行（AE_OUT / OUTPUT 双链，统一走 cover.sh 实现）
type ghrp_out_purge >/dev/null 2>&1 && ghrp_out_purge
# v3.4.5：撤掉历史直连放行规则（ghsni-direct）孤儿，否则旧设备残留 IP 仍不做分片
iptables -t nat -S OUTPUT 2>/dev/null | grep -- 'ghsni-direct' | while read -r line; do
  set -- $line
  shift
  iptables -t nat -D "$@" 2>/dev/null
done

# hosts 绑定：先解除 bind，再清生成的文件（不清的话下次装会以旧状态为准）
# 只卸「绑的是我们自己的文件」那一层，别误卸系统自带的 /system/etc/hosts 挂载点
a=$(stat -c '%d:%i' /system/etc/hosts 2>/dev/null)
b=$(stat -c '%d:%i' /data/adb/github-sni-bypass/rs-hosts 2>/dev/null)
if [ -n "$a" ] && [ -n "$b" ] && [ "$a" = "$b" ]; then
  umount /system/etc/hosts 2>/dev/null
fi

# 证书库：解除 post-fs-data 挂上的系统库 bind；摘用户库条目并清残留。
# 不卸这层，本次会话内系统/浏览器仍读到被替换的库，卸载后表现为证书还在被信任。
while umount /apex/com.android.conscrypt/cacerts 2>/dev/null; do :; done
while umount /system/etc/security/cacerts 2>/dev/null; do :; done

# 用户库条目：经官方 TrustedCertificateStore.deleteCertificateEntry 摘除登记的
# user: alias；再按 hash 清 Conscrypt 用户库里的残留文件兜底。
_UHELPER="$MODDIR/bin/cert-helper.dex"
_UCA=/data/adb/github-sni-bypass/ca/ca.crt
_UCH=$(cat /data/adb/github-sni-bypass/ca/hash 2>/dev/null)
_UCHP=${_UCH%%.*}
if [ -f "$_UHELPER" ] && [ -f "$_UCA" ]; then
  /system/bin/app_process64 -Djava.class.path="$_UHELPER" / CertHelper remove "$_UCA" >/dev/null 2>&1
fi
if [ -n "$_UCHP" ]; then
  rm -f /data/misc/user/*/cacerts-added/"$_UCHP".* 2>/dev/null
  rm -f /data/misc/keychain/cacerts-added/"$_UCHP".* 2>/dev/null
fi

# 火狐 Gecko 强制层回退（原来完全没清，属于卸载留渣）：
# user.js 被不可变位锁着，必须先 chattr -i，否则删不掉、改不动，卸载后仍在强制企业根。
# 同时清 prefs.js 里我们加的两条。sed -i 会重建文件、属主变 root，所以逐个还原属主。
for _ufj in /data/data/"$FF_PKG"/files/mozilla/*/user.js; do
  [ -f "$_ufj" ] || continue
  chattr -i "$_ufj" 2>/dev/null
  _ufju=$(stat -c %u "$_ufj" 2>/dev/null); _ufjg=$(stat -c %g "$_ufj" 2>/dev/null)
  sed -i '/security.enterprise_roots.enabled/d; /security.enterprise_roots.auto-enabled/d; /security.certerrors.mitm.auto_enable_enterprise_roots/d' "$_ufj" 2>/dev/null
  if [ -s "$_ufj" ]; then
    [ -n "$_ufju" ] && chown "$_ufju:$_ufjg" "$_ufj" 2>/dev/null
    chmod 755 "$_ufj" 2>/dev/null
  else
    rm -f "$_ufj" 2>/dev/null
  fi
done
for _ufp in /data/data/"$FF_PKG"/files/mozilla/*/prefs.js; do
  [ -f "$_ufp" ] || continue
  _ufpu=$(stat -c %u "$_ufp" 2>/dev/null); _ufpg=$(stat -c %g "$_ufp" 2>/dev/null); _ufpc=$(stat -c %C "$_ufp" 2>/dev/null)
  sed -i '/security.enterprise_roots.enabled/d; /security.certerrors.mitm.auto_enable_enterprise_roots/d' "$_ufp" 2>/dev/null
  [ -n "$_ufpu" ] && chown "$_ufpu:$_ufpg" "$_ufp" 2>/dev/null
  chmod 755 "$_ufp" 2>/dev/null
  [ -n "$_ufpc" ] && chcon "$_ufpc" "$_ufp" 2>/dev/null
done

# 火狐第三方根开关回退：删掉模块写入的键，回到默认未设置（等价 false）。
# 同样只在火狐未运行时改；保留属主/权限/SELinux 隔离标签。运行中跳过，避免被回写覆盖。
# 库按 FF_PREFS_DIR 枚举，凡含该键的文件都回退（写和删必须是同一口径，否则会留一个 true）。
if [ -d "$FF_PREFS_DIR" ] && ! pidof "$FF_PKG" >/dev/null 2>&1; then
  for _uff in "$FF_PREFS_DIR"/*.xml; do
    [ -f "$_uff" ] || continue
    grep -q "name=\"$FF_PREF_KEY\"" "$_uff" 2>/dev/null || continue
    chattr -i "$_uff" 2>/dev/null
    _ufu=$(stat -c %u "$_uff" 2>/dev/null)
    _ufg=$(stat -c %g "$_uff" 2>/dev/null)
    _ufc=$(stat -c %C "$_uff" 2>/dev/null)
    sed -i "/name=\"$FF_PREF_KEY\"/d" "$_uff"
    [ -n "$_ufu" ] && chown "$_ufu:$_ufg" "$_uff" 2>/dev/null
    chmod 755 "$_uff" 2>/dev/null
    if [ -n "$_ufc" ]; then chcon "$_ufc" "$_uff" 2>/dev/null; else restorecon "$_uff" 2>/dev/null; fi
  done
fi

# ghrp 的资源存储入口是 bind 挂载：必须先摘挂再删真身，否则删掉的是挂载点视图、
# 真身 inode 仍被挂着的那个目录占着，卸载后留一个指向已删目录的挂载（§32 安装卸载对称）。
umount /data/local/ghsni-store 2>/dev/null
rmdir /data/local/ghsni-store 2>/dev/null
# v3.7.0：运行期状态全在 /data/adb/github-sni-bypass/ 一个目录里，整目录删掉就干净了。
# 以前是一长串 rm 列表，每次新增状态文件都要记得来改这里，漏一次就留渣。现在没有这个维护点。
rm -rf /data/adb/github-sni-bypass
# 骨架约定的打点数据根 /data/adb/<id>/run（service.sh / post-fs-data.sh 写打点的位置），一并清掉。
# 旧布局（≤v3.6.8）散在 /data/adb 根与 /data/local/tmp 的残留，一并清掉
rm -rf /data/local/tmp/ghsni-* /data/local/tmp/.ghsni-* /data/local/tmp/ghsni
# ghrp 日志落在 /data/local/tmp（/data/adb 是 0700 root，降权后的 ghrp 写不了），
# 名字不匹配上面的 ghsni-* 通配，必须单独删，否则卸载后留渣。
rm -f /data/local/tmp/ghrp.log

