#!/system/bin/sh
MODDIR=${0%/*}
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"

YAML=/data/adb/agh/bin/AdGuardHome.yaml
AGH_USER=${AGH_USER:-root}
AGH_PASS=${AGH_PASS:-root}

log() { echo "$(date '+%F %T') [dns] $*"; }

if [ ! -f "$YAML" ]; then
  log "未发现 AdGuardHome（$YAML），跳过 DNS 钉定"
  exit 0
fi

PORT=$(sed -n '/^http:/,/^[a-z]/p' "$YAML" | grep -m1 'address:' | sed -E 's#.*:([0-9]+).*#\1#')
if [ -z "$PORT" ]; then
  log "解析不到 AGH 管理端口，跳过"
  exit 0
fi

AUTH="$AGH_USER:$AGH_PASS"
API="http://127.0.0.1:$PORT/control"

# 等 AGH 起来（最多 60 秒）
n=0
while [ $n -lt 20 ]; do
  code=$(curl -s -o /dev/null -m 3 -u "$AUTH" -w '%{http_code}' "$API/status")
  [ "$code" = "200" ] && break
  sleep 3; n=$((n+1))
done
if [ "$code" != "200" ]; then
  log "AGH API 未就绪（http=$code），跳过 DNS 钉定"
  exit 0
fi

AGH_DEL_IPS="185.199.108.133 185.199.109.133 185.199.110.133 185.199.111.133"

echo "$PIN_LIST" | while IFS= read -r line; do
  [ -z "$line" ] && continue
  d=${line%%=*}
  ip=${line#*=}
  [ -z "$d" ] && continue
  # AGH 的 delete 必须带 answer，才会删掉该 domain+answer 的所有匹配项
  for old in $AGH_DEL_IPS "$ip"; do
    curl -s -o /dev/null -m 5 -u "$AUTH" -H 'Content-Type: application/json' \
      -X POST -d "{\"domain\":\"$d\",\"answer\":\"$old\"}" "$API/rewrite/delete"
  done
  out=$(curl -s -o /dev/null -m 5 -u "$AUTH" -H 'Content-Type: application/json' \
    -X POST -d "{\"domain\":\"$d\",\"answer\":\"$ip\"}" -w '%{http_code}' "$API/rewrite/add")
  log "$d -> $ip (http=$out)"
done

# 清 DNS 缓存，避免旧解析还在
curl -s -o /dev/null -m 5 -u "$AUTH" -X POST "$API/cache_clear" && log "cache cleared"
