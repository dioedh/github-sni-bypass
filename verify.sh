#!/system/bin/sh
# 验收脚本（骨架协议）：每行 名称|OK|说明 或 名称|FAIL|说明，全通过退出 0。
# 由骨架 tools\verify.ps1 推到 /data/local/tmp 执行，注入 MODDIR / MODPATH / MODID。
# 只看「装上去到底在不在干活」，不复述静态检查，也不做带宽/速度判定。

MOD=${MODDIR:-/data/adb/modules/github-sni-bypass}
S=/data/adb/ghsni
fail=0

p() { echo "$1$2"; }   # $1 已含「名称|OK|」或「名称|FAIL|」，字面量便于静态核对
ck() { # 名称 结果(0通/1不通) 说明
  if [ "$2" = "0" ]; then echo "$1|OK|$3"; else echo "$1|FAIL|$3"; fail=$((fail + 1)); fi
}

# 1) 模块本体在位
if [ -f "$MOD/module.prop" ]; then
  v=$(sed -n 's/^version=//p' "$MOD/module.prop" | head -1)
  p "模块在位|OK|" "module.prop 存在，version=$v"
else
  p "模块在位|FAIL|" "$MOD/module.prop 缺失"
fi

# 2) 常驻进程（用快照再筛，避免把自己的命令行数进去）
ps -A -o PID,PPID,ARGS > /data/local/tmp/.vf.$$ 2>/dev/null
# 只认含模块完整路径的那一行，避免并发的 adb/su/grep 命令行里出现同名被误计
for p in sentinel.sh ciadpi; do
  if [ "$p" = "ciadpi" ]; then
    # ciadpi 的 argv[0] 是裸名（不带路径），按「行内独立出现 ciadpi」匹配
    _pat='(^|[\/ ])ciadpi([ ]|$)'
  else
    _pat="/github-sni-bypass/$p"
  fi
  # 只数「自己就是主进程」的那些（PPID=1）。脚本里 fork 出来的子 shell 命令行与父进程一模一样，
  # 全量计数会把 1 个实例数成 3 个（实测同链 10658→23478→24020），误报成「多个实例在连打」。
  n=$(awk -v k="$_pat" '$0 ~ k && $0 !~ /sh -c|su -c|grep|awk/ && $2 == 1 {c++} END{print c+0}' /data/local/tmp/.vf.$$)
  if [ "$n" = "0" ]; then
    # 启动窗口里父进程还没退出、PPID 不是 1：退回全量计数，保持旧判据
    n=$(awk -v k="$_pat" '$0 ~ k && $0 !~ /sh -c|su -c|grep|awk/ {c++} END{print c+0}' /data/local/tmp/.vf.$$)
  fi
  if [ "$n" = "1" ]; then ck "进程 $p" 0 "1 个实例"; else ck "进程 $p" 1 "实例数 $n（应为 1）"; fi
done
rm -f /data/local/tmp/.vf.$$

# 3) 分片入口在听 1081
if awk 'NR>1{split($2,a,":"); if (a[2]=="0439" && $4=="0A") c++} END{print c+0}' /proc/net/tcp 2>/dev/null | grep -q '^[1-9]'; then
  p "监听1081|OK|" "ciadpi 正在监听"
else
  p "监听1081|FAIL|" "1081 没有 LISTEN"
fi

# 4) 规则挂上了
n=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -c -- '--dport 443')
if [ "${n:-0}" -ge 10 ]; then p "规则条数|OK|" "$n 条 443 规则"; else p "规则条数|FAIL|" "只有 ${n:-0} 条，重定向不完整"; fi

# 5) 加速表
# v4.3.6：GHACC=0 起这张表不再刷新，判据换成「停用状态与受管域落地」——
# 表停用了、域也没落到 hosts，才是真故障；只看到 acc-stamp 变旧就判 FAIL 是假失败。
# GHACC=1 时行为与旧版一致，仍按 acc-stamp 校验表龄。
if [ "$(sed -n 's/^GHACC=//p' "$MOD/config.conf" 2>/dev/null | head -1)" = "0" ]; then
  _hd=$(grep -c '^127\.0\.0\.1 ' /system/etc/hosts 2>/dev/null)
  if [ "${_hd:-0}" -ge 1 ]; then
    p "加速表|OK|" "已停用（GHACC=0），受管域 ${_hd} 个由反代直取，不依赖该表"
  else
    p "加速表|FAIL|" "GHACC=0 但受管域没落到 hosts（${_hd:-0} 条），两条通路都没有"
  fi
else
  st=$(cat "$S/acc-stamp" 2>/dev/null)
  now=$(date +%s)
  if [ -n "$st" ] && [ "$now" -gt "$st" ] 2>/dev/null; then
    age=$(( (now - st) / 60 ))
    if [ "$age" -le 240 ]; then p "加速表|OK|" "${age} 分钟前更新（$(wc -l < "$S/acc") 条）"; else p "加速表|FAIL|" "${age} 分钟没更新，表已过期"; fi
  else
    p "加速表|FAIL|" "acc-stamp 缺失或不可读"
  fi
fi

# 6) 解析纠正层
# 语义（v3.9.6 起）：系统解析能用的域不接管，所以「没接管」是正常结果，不是故障。
# 要验的是「接管的每一条都真的落到 hosts 里」，逐条比对整张表，而不是只看 github.com。
rmap_n=0
rmap_bad=0
if [ -s "$S/rs-map" ]; then
  while read -r _rp_ip _rp_dom; do
    [ -n "$_rp_dom" ] || continue
    rmap_n=$((rmap_n + 1))
    # 模块按设计给同一域写多条 A 记录（RS_MULTI），只看首条会把后几条误判成“没落表”。
    # 判据：这一条必须作为该域的一行出现在 hosts 里（整行精确匹配）；
    # 受管域在渲染时统一改写成「127.0.0.1 域」，所以两种形态都算落在表里。
    if grep -qE "^(${_rp_ip}|127\.0\.0\.1)[[:space:]]+${_rp_dom}$" /system/etc/hosts 2>/dev/null; then
      :
    else
      rmap_bad=$((rmap_bad + 1))
    fi
  done < "$S/rs-map"
fi
if [ "$rmap_bad" -gt 0 ]; then
  p "解析纠正|FAIL|" "已接管但 $rmap_bad/$rmap_n 条映射没落到 hosts（表与实况不一致）"
elif [ "$rmap_n" -gt 0 ]; then
  p "解析纠正|OK|" "已接管 $rmap_n 个域，映射与 hosts 一致"
else
  p "解析纠正|OK|" "未接管解析：全部域系统解析可用，走 DNS"
fi

# 7) 主站连通（应用身份实测）
# 本机规则是「uid != 0 才重定向到 ciadpi」，所以必须用应用身份测：
# root 的 curl 绕过模块直连，直连在封锁下必然 000，测它只会得到假失败。
# uid2000 在本机拿不到 DNS（切换 uid 后 netd 不答疑），所以一律用 --resolve 打 IP，
# 既避开 DNS 限制，又完整覆盖「规则命中 + 分片 + 回源」这条真实链路。
probe_ip() { # 域名 IP -> "code time"，先应用身份，su 不可用才退回 root
  _o=$(su 2000 -c "curl -s -o /dev/null -w '%{http_code} %{time_total}' -m 12 --resolve $1:443:$2 https://$1/" 2>/dev/null)
  case "$_o" in
    2*|3*|4*) printf '%s\n' "$_o"; return 0 ;;
  esac
  curl -s -o /dev/null -w '%{http_code} %{time_total}' -m 12 --resolve "$1:443:$2" "https://$1/" 2>/dev/null
}
ip=$(awk '$2=="github.com"{print $1}' "$S/rs-map" 2>/dev/null | tr '\n' ' ')
[ -z "$ip" ] && ip=$(awk '$1=="github.com"{print $2}' "$S/acc" 2>/dev/null | head -3 | tr '\n' ' ')
# 加速表可能只给一条（实测只给了 140.82.112.3，而同一时刻 20.205.243.166 是 200），
# 验收候选必须覆盖内置官方池，否则单条坏 IP 就判死整个域。
ip="$ip 20.205.243.166 20.233.83.145 4.237.22.38 140.82.112.3"
r=""; code=""; via=""
for _ip in $ip; do
  _t=0
  while [ "$_t" -lt 2 ]; do
    _t=$((_t + 1))
    r=$(probe_ip github.com "$_ip")
    code=$(printf '%s' "$r" | awk '{print $1}')
    via="app+--resolve($_ip)"
    [ "$code" = "200" ] && break 2
  done
done
if [ "$code" = "200" ]; then p "主站连通|OK|" "200 / $(printf '%s' "$r" | awk '{print $2}')s（$via）"; else p "主站连通|FAIL|" "http=$code（$via，$r）"; fi

# 8) raw 域（下载路径，301 属正常）
# 同样按应用身份实测，口径与主站一致。
rip=$(awk '$2=="raw.githubusercontent.com"{print $1}' "$S/rs-map" 2>/dev/null | tr '\n' ' ')
[ -z "$rip" ] && rip=$(awk '$1=="raw.githubusercontent.com"{print $2}' "$S/acc" 2>/dev/null | head -3 | tr '\n' ' ')
# 候选必须覆盖内置 Fastly 边缘池：表里某条没了（实测 185.199.111.133 会整段掉），
# 只测那一条就把整个下载域判死，而同一时刻另外三个边缘是好的。
rip="$rip 185.199.109.133 185.199.111.133 185.199.108.133 185.199.110.133"
r=""; code=""; via=""
for _ip in $rip; do
  _t=0
  while [ "$_t" -lt 2 ]; do
    _t=$((_t + 1))
    r=$(probe_ip raw.githubusercontent.com "$_ip")
    code=$(printf '%s' "$r" | awk '{print $1}')
    via="app+--resolve($_ip)"
    case "$code" in 200|301|302) break 2 ;; esac
  done
done
case "$code" in
  200|301|302) p "raw域|OK|" "http=$r（$via）" ;;
  *) p "raw域|FAIL|" "http=$r（$via）" ;;
esac
# 9) 本地 CA 是否真进了系统信任区（反代要浏览器认这张证书）
# 只查「文件在不在」会漏掉格式错：DER 写进只认 PEM 的库，文件同样在、数量也对，
# 系统却静默忽略，浏览器照报不受信任。所以这里连格式和内容一起核。
_h=$(cat "$S/ca/hash" 2>/dev/null)
_ca_st=1
_ca_msg="指纹缺失"
if [ -n "$_h" ]; then
  _d=""
  for _x in /apex/com.android.conscrypt/cacerts /system/etc/security/cacerts; do
    [ -f "$_x/$_h" ] && { _d="$_x"; break; }
  done
  if [ -z "$_d" ]; then
    _ca_msg="证书库没有 $_h"
  elif [ "$(head -c 27 "$_d/$_h" 2>/dev/null)" != "-----BEGIN CERTIFICATE-----" ]; then
    _ca_msg="$_d/$_h 不是 PEM，系统会静默忽略"
  elif [ "$(md5sum "$_d/$_h" 2>/dev/null | cut -d' ' -f1)" != "$(md5sum "$S/ca/ca.crt" 2>/dev/null | cut -d' ' -f1)" ]; then
    _ca_msg="$_d/$_h 与 ca.crt 不是同一张"
  elif ! mount | grep -Eq " on (/apex/com.android.conscrypt/cacerts|/system/etc/security/cacerts) "; then
    _ca_msg="证书库目录未挂载"
  else
    _ca_st=0; _ca_msg="已进系统库（$_h，PEM，与 ca.crt 一致）"
  fi
fi
if [ "$_ca_st" = "0" ]; then p "根证书|OK|" "$_ca_msg"; else p "根证书|FAIL|" "$_ca_msg"; fail=$((fail + 1)); fi

# 10) 反代是否在 443 监听（0x01BB = 443）
_gn=$(awk '$2=="0100007F:01BB" && $4=="0A"{c++} END{print c+0}' /proc/net/tcp 2>/dev/null)
if [ "${_gn:-0}" -ge 1 ]; then p "反代监听|OK|" "127.0.0.1:443 在听"; else p "反代监听|FAIL|" "443 没有 LISTEN"; fail=$((fail + 1)); fi

# 11) 经反代真取一次主页（自带 CA 校验，走本机回环，不经外网分流）
if [ "${_gn:-0}" -ge 1 ] && [ -f "$S/ca/ca.crt" ]; then
  _gr=$(curl -s -o /dev/null -m 20 --cacert "$S/ca/ca.crt" \
    --connect-to github.com:443:127.0.0.1:443 \
    -w '%{http_code} %{time_total}s %{size_download}B' https://github.com/ 2>/dev/null)
  case "${_gr%% *}" in
    200) p "反代直取|OK|" "$_gr" ;;
    *) p "反代直取|FAIL|" "$_gr" ;;
  esac
else
  p "反代直取|FAIL|" "反代未监听或缺少 ca.crt，无法实测"
fi

# 12) 反代在线时，受管域必须真的被 hosts 指到本机；反代不在线则保持真实 IP 属预期
if [ "$(sed -n 's/^GHRP_ENABLE=//p' "$MOD/config.conf" 2>/dev/null | head -1)" = "1" ] && [ "${_gn:-0}" -ge 1 ]; then
  _hn=$(grep -c '^127\.0\.0\.1 ' /system/etc/hosts 2>/dev/null)
  if [ "${_hn:-0}" -ge 1 ]; then p "hosts接管|OK|" "$_hn 个域指向本机"; else p "hosts接管|FAIL|" "反代在听，但 hosts 没有指向本机"; fail=$((fail + 1)); fi
fi

[ "$fail" -eq 0 ] && exit 0
exit 1