#!/system/bin/sh
# 开机把 PIN_LIST 的钉定装上，只走 hosts（v1.3.4）
# 不写 AdGuardHome、不依赖任何其他模块：AGH 装没装、开没开都跟这里无关。
MODDIR=${0%/*}
[ "$MODDIR" = "$0" ] && MODDIR=/data/adb/modules/github-sni-bypass
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
[ -f "$MODDIR/lib/env.sh" ] && . "$MODDIR/lib/env.sh"
[ -f "$MODDIR/hosts-conf.sh" ] && . "$MODDIR/hosts-conf.sh"

# v1.4.8：开机也把钉定分散一次。原来只有换节点时才分散，重启后就退回「几个域压同一个 IP」，
# 那个 IP 一抽风，raw / 头像 / 对象三条一起断。
# 分散这件事本身就是一次写 hosts，所以走分散就不再单独 write_hosts，免得写两遍刷两行日志。
# v1.5.6：Fastly 段（151.101.*）对 avatars / objects 实测不稳，只许钉 raw。
# 开机分散时如果把这个判定漏掉，池里发现来的 151.101.48 / .112 会被铺到 avatars / objects，
# 每次重启都会把 v1.5.4 修好的东西又铺回去。本脚本不加载 probe.sh（避免带进整套探测依赖），
# 所以这里独立一份；默认值与 probe.sh 的 PB_FASTLY 保持一致，口径不会漂。
is_fastly() { # ip
  case "$1" in 151.101.*) return 0 ;; esac
  case " ${ST_FASTLY_IPS:-151.101.16.133} " in *" $1 "*) return 0 ;; *) return 1 ;; esac
}

# v1.6.11：写 hosts 前先把图片组对齐到 avatars 的钉定（幂等，纯本地改写，不联网）
hosts_align_groups

ips=""; fips=""
if [ "$HOSTS_SPREAD" != "0" ] && [ -f "$STATE" ]; then
  for ent in $PIN_LIST; do
    d=${ent%%=*}
    [ -z "$d" ] && continue
    ip=$(pr_get_fixed "$d")
    [ -z "$ip" ] && continue
    if is_fastly "$ip"; then
      case " $fips " in *" $ip "*) ;; *) fips="$fips $ip" ;; esac
      continue
    fi
    case " $ips " in *" $ip "*) continue ;; esac
    ips="$ips $ip"
  done
fi

# v1.5.6：分散前先记下 raw 原钉在哪，分散会按轮转把 raw 也改掉，
# 之后再判断就晚了（实测：raw 原本在 Fastly，分散后被打回 185.199，raw 的 Fastly 分支根本没走）。
rawwas=$(pr_get_fixed raw.githubusercontent.com)
if [ "$(echo $ips | wc -w)" -ge 2 ]; then
  # v1.5.9：下面会把 raw 单独改到 Fastly 段时，这里先别让 raw 预占 185.199 的 IP，
  # 否则那个 IP 空着、avatars/objects 又挤到同一个（和 rotate.sh 的 Fastly 分支同一种情况）。
  if [ -n "$fips" ] && is_fastly "$rawwas"; then SPREAD_SKIP_RAW=1; fi
  hosts_set_spread $ips
  rc=$?
  SPREAD_SKIP_RAW=0
  echo "$(date '+%F %T') [dns] 钉定已分散：$ips"
else
  write_hosts
  rc=$?
fi

# raw 域单独交给 Fastly 段（分散列表里已经把它们剔掉了）。只对「分散前就在 Fastly 段」的 raw 生效，
# 免得把已经钉在 185.199 段的好 raw 硬拽到 Fastly 上。
fraw=$(echo $fips | awk '{print $1}')
if [ -n "$fraw" ] && is_fastly "$rawwas"; then
  # v3.0.8：原来这里无条件把 raw 钉到 Fastly 首个 IP，只要那个 IP 当刻不可用，
  # raw 就会一路 000 到下一次 rotate 纠正为止（实测能挂两小时）。钉之前先验一次：
  # dyn_direct_ok 会先撤掉该 IP 的 /32 再 curl --resolve 直连，测的是 IP 本身活不活，
  # 结果带 ST_DIRECT_CACHE 秒缓存，开机多探一次的开销可忽略。
  if dyn_direct_ok "$fraw" raw.githubusercontent.com; then
    hosts_set_one raw.githubusercontent.com "$fraw"
    echo "$(date '+%F %T') [dns] raw 单独钉在 Fastly 段：$fraw（直连 ${DYND_CODE:-?}，其余域走非 Fastly 段）"
  elif [ "$fraw" != "$rawwas" ] && dyn_direct_ok "$rawwas" raw.githubusercontent.com; then
    hosts_set_one raw.githubusercontent.com "$rawwas"
    echo "$(date '+%F %T') [dns] Fastly 首选 $fraw 不可用，raw 保留在原钉定 $rawwas（直连 ${DYND_CODE:-?}）"
  else
    echo "$(date '+%F %T') [dns] 警告：Fastly 段 $fraw 与 $rawwas 均不可用，raw 暂保持现钉定，交给 rotate 重选"
  fi
fi

# 自检：挂上了 + 标签对，两个条件都满足才算生效
if [ "$HOSTS_PIN" = "0" ]; then
  echo "$(date '+%F %T') [dns] HOSTS_PIN=0，本次不写 hosts"
  exit 0
fi
if mount 2>/dev/null | grep -q " /system/etc/hosts "; then
  lab=$(ls -lZ /system/etc/hosts 2>/dev/null | awk '{print $5}')
  case "$lab" in
    *system_file*) echo "$(date '+%F %T') [dns] 生效：$(wc -l <"$STATE") 条钉定已挂到 /system/etc/hosts（$lab）" ;;
    *) echo "$(date '+%F %T') [dns] 警告：已挂载但标签是 $lab，系统会忽略这个 hosts（chcon 失败？）" ;;
  esac
  exit 0
fi
echo "$(date '+%F %T') [dns] 失败：hosts 未挂上（rc=$rc）"
exit 1
