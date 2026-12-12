#!/system/bin/sh
# gist 工具（v1.3.4）
#
# 为什么是这个东西：gist.github.com 的网页是按 SNI 值精确阻断的（2026-11-28 实测，
# 7 个候选 IP、5 套分片策略全部 TLS 重置 rc=35），改 DNS、换 IP、换分片都没用。
# 但内容通路是通的：
#   gist.githubusercontent.com → 301（raw 下载）
#   api.github.com/gists       → 200（元数据、创建、读取）
# 所以这个脚本让你不用打开网页也能读/列/建 gist。
#
# 用法：
#   sh gist.sh check                 看 gist 网页与两条内容通路当前状态
#   sh gist.sh get <gist id>         把该 gist 所有文件下到 /sdcard/Download/gist/<id>/
#   sh gist.sh list <用户名>         列某人的公开 gist
#   sh gist.sh mine                  列自己的 gist（需要 GIST_TOKEN）
#   sh gist.sh create <文件> [描述]   用本地文件新建 gist（需要 GIST_TOKEN，默认公开）
#
# GIST_TOKEN 写在 config.conf（GitHub Settings → Developer settings → Personal access
# tokens，只需要 gist 权限）。不想写配置文件就临时用：GIST_TOKEN=xxx sh gist.sh mine

# 绝对化：用相对路径启动（cd 到模块目录后 sh ./service.sh）时 "${0%/*}" 是 "."，
# 会让「按模块路径找进程」这类判断全部失效——实测哨兵被数成 0 个、重复实例清不掉。
MODDIR=$(cd "${0%/*}" 2>/dev/null && pwd)
[ -f "$MODDIR/module.prop" ] || MODDIR=/data/adb/modules/github-sni-bypass
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"
TOKEN=${GIST_TOKEN:-}
API=https://api.github.com
RAW=https://gist.githubusercontent.com
OUTDIR=/sdcard/Download/gist

log() { echo "$*"; }

need_token() {
  if [ -z "$TOKEN" ]; then
    log "这个操作需要 token。在 config.conf 里写 GIST_TOKEN=xxx（只需要 gist 权限）"
    return 1
  fi
  return 0
}

cmd_check() {
  log "== gist 各通路状态 =="
  c=$(su 2000 -c "curl -s -o /dev/null -m 10 -w '%{http_code}' https://gist.github.com/" 2>/dev/null)
  log "  gist.github.com（网页）        ${c:-000}   ← 按 SNI 阻断，预期不通"
  c=$(su 2000 -c "curl -s -o /dev/null -m 10 -w '%{http_code}' $API/gists/public" 2>/dev/null)
  log "  api.github.com/gists（元数据） ${c:-000}"
  c=$(su 2000 -c "curl -s -o /dev/null -m 10 -w '%{http_code}' $RAW/" 2>/dev/null)
  log "  gist.githubusercontent.com    ${c:-000}   （301 属正常）"
  log "  结论：网页打不开是预期内的，读写用 get / create"
}

cmd_get() {
  id=$1
  [ -z "$id" ] && { log "用法：sh gist.sh get <gist id>"; return 1; }
  # id 允许直接贴完整 URL
  case "$id" in *gist.github.com/*) id=$(echo "$id" | sed -E 's#.*gist.github.com/([^/]+/)?([^/]+).*#\2#');; esac
  d="$OUTDIR/$id"
  mkdir -p "$d"
  tmp=/data/local/tmp/.gist-$id.json
  code=$(curl -s -m 20 -o "$tmp" -w '%{http_code}' "$API/gists/$id")
  if [ "$code" != "200" ]; then log "拉取 $id 失败 http=$code"; rm -f "$tmp"; return 1; fi
  # 把 filename 与 raw_url 成对抽出来
  grep -oE '"(filename|raw_url)": *"[^"]*"' "$tmp" | sed -E 's/^"([^"]+)": *"([^"]*)"$/\1|\2/' > "$tmp.pairs"
  n=0
  while IFS='|' read -r k v; do
    case "$k" in
      filename) fn=$v ;;
      raw_url)
        n=$((n+1))
        [ -z "$fn" ] && fn="file$n"
        curl -s -m 30 -o "$d/$fn" "$v" && log "  $d/$fn（$(wc -c <"$d/$fn") 字节）"
        ;;
    esac
  done < "$tmp.pairs"
  rm -f "$tmp" "$tmp.pairs"
  log "完成，共 $n 个文件 → $d"
}

cmd_list() {
  who=$1
  if [ -n "$who" ]; then
    url="$API/users/$who/gists?per_page=30"
  else
    need_token || return 1
    url="$API/gists?per_page=30"
  fi
  tmp=/data/local/tmp/.gist-list.json
  if [ -n "$TOKEN" ]; then
    code=$(curl -s -m 20 -H "Authorization: Bearer $TOKEN" -o "$tmp" -w '%{http_code}' "$url")
  else
    code=$(curl -s -m 20 -o "$tmp" -w '%{http_code}' "$url")
  fi
  [ "$code" != "200" ] && { log "列取失败 http=$code"; rm -f "$tmp"; return 1; }
  # 每段取 id + description
  tr ',' '\n' < "$tmp" | grep -E '"(id|description)":' | sed -E 's/^ *"([^"]+)": *"([^"]*)".*/\1: \2/'
  rm -f "$tmp"
}

cmd_create() {
  f=$1; desc=$2
  [ -z "$f" ] && { log "用法：sh gist.sh create <文件> [描述]"; return 1; }
  [ -f "$f" ] || { log "找不到文件 $f"; return 1; }
  need_token || return 1
  base=$(basename "$f")
  content=$(sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' "$f" | awk '{printf "%s\\n", $0}')
  desc_json=$(echo "${desc:-$base}" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')
  body="{\"description\":\"$desc_json\",\"public\":true,\"files\":{\"$base\":{\"content\":\"$content\"}}}"
  tmp=/data/local/tmp/.gist-create.json
  code=$(curl -s -m 20 -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    -X POST -d "$body" -o "$tmp" -w '%{http_code}' "$API/gists")
  if [ "$code" = "201" ]; then
    log "创建成功（网页链接打不开是正常的，用 id 取内容）："
    grep -oE '"id": *"[^"]*"' "$tmp" | head -n 1 | sed -E 's/^"id": *"([^"]*)"$/  id=\1/'
    grep -oE '"html_url": *"[^"]*"' "$tmp" | head -n 1 | sed -E 's/^"html_url": *"([^"]*)"$/  \1/'
  else
    log "创建失败 http=$code"; head -c 300 "$tmp"; echo
  fi
  rm -f "$tmp"
}

case "$1" in
  check) cmd_check ;;
  get) cmd_get "$2" ;;
  list) cmd_list "$2" ;;
  mine) cmd_list ;;
  create) cmd_create "$2" "$3" ;;
  *) log "用法：sh gist.sh check | get <id> | list <用户名> | mine | create <文件> [描述]" ;;
esac
