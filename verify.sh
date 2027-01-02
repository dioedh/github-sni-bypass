#!/system/bin/sh
# ---------------------------------------------------------------------------
# verify.sh —— 模块效果验收（每行 名称|OK|说明 或 名称|FAIL|说明，退出码跟着结果走）
#
# 判据只看「用户能不能用」，不看前提条件：
#   - 前提（进程、端口、证书、地址）失败时由下方 diag 段附在说明里，不单独占一行。
#
# 【必须用 su 2000 发请求】
# 接管链首条是 `-m owner --uid-owner 0 -j RETURN`，root 的出站连接不经过引擎。
# verify.sh 自己是 root 跑的，直接 curl 测到的是「直连能不能上」，与模块无关，
# 会给出假绿。所以所有取回类检查都套一层 su 2000，走真实应用的路径。
# ---------------------------------------------------------------------------

MODDIR=${MODDIR:-${0%/*}}
STATE=${STATE:-/data/adb/${MODID:-github-sni-bypass}}
# 火狐层判据要用 FF_PKG / FF_PREF_KEY：口径与模块运行期同源，从 conf/config.conf 取，
# 不在本脚本里另抄一份（§7 单一真源）。
[ -f "$MODDIR/conf/config.conf" ] && . "$MODDIR/conf/config.conf"
_rc=0

ok()   { echo "$1|OK|$2"; }
fail() { echo "$1|FAIL|$2"; _rc=1; }

# 一次取回：回 code、首字节、字节数三件。超时给 20 秒，够慢网跑完一个首页。
# 第二参数是附加 curl 选项（例如 '-r 0-1023'），必须原样拼进去，不能丢。
fetch() {
  su 2000 -c "curl -s -o /dev/null --max-time 20 $2 \
    -w '%{http_code} %{time_starttransfer} %{size_download}' '$1'" 2>/dev/null
}

# ---- 1. 接管在位 ----
# 要看三件：OUTPUT 有跳转、链里有 443 的 REDIRECT、链首有 uid 0 放行。
# 少任何一件，要么流量不进来，要么把引擎自己卷成死循环。
if iptables -t nat -S OUTPUT 2>/dev/null | grep -q -- '-j GHFAST'; then
  _redir=$(iptables -t nat -S GHFAST 2>/dev/null | grep -c -- '--dport 443 -j REDIRECT')
  _root=$(iptables -t nat -S GHFAST 2>/dev/null | grep -c -- '--uid-owner 0 -j RETURN')
  if [ "$_redir" -ge 1 ] && [ "$_root" -ge 1 ]; then
    ok "接管在位" "OUTPUT 已挂 GHFAST，443 REDIRECT 在位，root 放行在位"
  else
    fail "接管在位" "REDIRECT=$_redir 放行=$_root（应各 ≥1）"
  fi
else
  fail "接管在位" "nat OUTPUT 没有 GHFAST 跳转，流量根本没进引擎"
fi

# ---- 2. 引擎监听 ----
if ss -lnt 2>/dev/null | grep -q '127.0.0.1:443'; then
  ok "引擎监听" "127.0.0.1:443 已监听"
else
  fail "引擎监听" "127.0.0.1:443 无监听（引擎没起来或被顶掉）"
fi

# ---- 3. 主站取回 ----
# 判据：2xx + 首字节 ≤ 5 秒 + 正文 ≥ 50KB（GitHub 首页未登录约 200KB 上下）。
read _code _ttfb _size <<EOF
$(fetch https://github.com/)
EOF
if [ "$_code" = "200" ] && [ "$_size" -ge 51200 ] 2>/dev/null; then
  ok "主站取回" "github.com 首页 200，首字节 ${_ttfb}s，正文 ${_size} 字节"
else
  fail "主站取回" "github.com 回 code=${_code} 首字节=${_ttfb}s 正文=${_size} 字节"
fi

# ---- 4. 子域取回 ----
# 主域能上不等于子域能上：raw 走的是另一批边缘，历史故障都出在这里。
read _code2 _ttfb2 _size2 <<EOF
$(fetch https://raw.githubusercontent.com/torvalds/linux/master/README)
EOF
if [ "$_code2" = "200" ] && [ "$_size2" -ge 100 ] 2>/dev/null; then
  ok "子域取回" "raw.githubusercontent.com 200，首字节 ${_ttfb2}s，正文 ${_size2} 字节"
else
  fail "子域取回" "raw.githubusercontent.com 回 code=${_code2} 正文=${_size2} 字节"
fi

# ---- 5. 下载域取回 ----
# 三个下载域固定先走镜像站。这里只取前 1KB（-r 0-1023），目的是验证「能拿到字节」，
# 不是测整包速度。
# 对象必须是小仓库：镜像站对超大包（如 torvalds/linux 那种 200MB+ 的 tar.gz）不回响应头
# （2027-01-02 实测 http2: timeout awaiting response headers），20s 后被 curl 掐断记 000——
# 那测出来的是镜像站对大文件的行为，不是「下载域对接是否正常」。按既定口径只验真实
# 使用路径的小对象，超大文件不纳入判据。
read _code3 _ttfb3 _size3 <<EOF
$(fetch 'https://codeload.github.com/octocat/Hello-World/tar.gz/refs/heads/master' '-r 0-1023')
EOF
if [ "$_code3" = "206" ] || [ "$_code3" = "200" ]; then
  ok "下载域取回" "codeload 取到 ${_size3} 字节（code=$_code3）"
else
  fail "下载域取回" "codeload 回 code=${_code3}"
fi

# ---- 6. 证书入库 ----
# hash 文件里存的就是证书库文件名本身（<hash>.0），不要再拼后缀。
_hash=$(cat "$STATE/ca/hash" 2>/dev/null | tr -d ' \n')
if [ -n "$_hash" ] && { [ -f "/system/etc/security/cacerts/$_hash" ] || [ -f "/apex/com.android.conscrypt/cacerts/$_hash" ]; }; then
  ok "证书入库" "系统库里有 $_hash"
else
  fail "证书入库" "系统库里找不到 ${_hash:-<无hash>}（证书没装上，HTTPS 会被判不安全）"
fi

# ---- 7. 火狐信任 ----
# 火狐不认系统库里新增的 CA（自带根库），必须同时满足三件：
#   ① 两个 Conscrypt 用户库里各有一张与 ca.der 内容相同的证书；
#   ② Fenix 开关库里 pref_key_allow_third_party_cert_roots 为 true；
#   ③ Gecko profile 的 user.js 里 security.enterprise_roots.enabled 为 true。
# 缺任一件，火狐打开 GitHub 就是 unknown CA 红页，而同刻系统浏览器是绿的——
# 「浏览器报证书不安全」正是这条链断在用户库/开关层时的表现。
_ff_pkg=${FF_PKG:-org.mozilla.firefox}
_ff_key=${FF_PREF_KEY:-pref_key_allow_third_party_cert_roots}
if [ ! -d "/data/data/$_ff_pkg" ]; then
  ok "火狐信任" "本机未安装火狐，无该使用路径"
else
  _ff_bad=""
  _der=$(md5sum "$STATE/ca/ca.der" 2>/dev/null | cut -d' ' -f1)
  [ -n "$_der" ] || _ff_bad="$_ff_bad ca.der缺失"
  for _fd in /data/misc/keychain/cacerts-added /data/misc/user/0/cacerts-added; do
    [ -d "$_fd" ] || { _ff_bad="$_ff_bad 目录缺:${_fd##*/}"; continue; }
    _fh=0
    for _ff in "$_fd"/*; do
      [ -f "$_ff" ] || continue
      [ -n "$_der" ] && [ "$(md5sum "$_ff" 2>/dev/null | cut -d' ' -f1)" = "$_der" ] && { _fh=1; break; }
    done
    [ "$_fh" = "1" ] || _ff_bad="$_ff_bad 用户库无证书:${_fd##*/}"
  done
  for _fp in "/data/data/$_ff_pkg/shared_prefs"/*.xml; do
    [ -f "$_fp" ] || continue
    grep -q "name=\"$_ff_key\"" "$_fp" 2>/dev/null || continue
    grep -q "name=\"$_ff_key\" value=\"true\"" "$_fp" 2>/dev/null || _ff_bad="$_ff_bad 开关库关闭:${_fp##*/}"
  done
  for _fu in "/data/data/$_ff_pkg"/files/mozilla/*/user.js; do
    [ -f "$_fu" ] || continue
    grep -q 'security.enterprise_roots.enabled", true' "$_fu" 2>/dev/null || _ff_bad="$_ff_bad user.js未置true"
  done
  if [ -z "$_ff_bad" ]; then
    ok "火狐信任" "两个用户库有同一张 CA，Fenix 开关与 Gecko user.js 均为 true"
  else
    fail "火狐信任" "缺项:$_ff_bad"
  fi
fi

# ---- 8. AdGuard 上游注入 ----
# 有 AdGuard 在位时 53 由它应答，GitHub 域能不能进本模块全靠上游注入：
# 基域必须逐个指到本模块接管口。缺一条，GitHub 就回它自己的 DoH 上游（实测全超时），页面打不开。
# 发现口径与运行期同源：直接用 lib/agh.sh 的 agh_detect，不在检测脚本里另抄一套路径。
_agh_ok=0
if [ -f "$MODDIR/lib/agh.sh" ]; then
  . "$MODDIR/lib/agh.sh"
  if agh_detect 2>/dev/null && [ ! -f "$AGH_MOD/disable" ] && [ ! -f "$AGH_MOD/remove" ]; then
    _agh_want=$(printf '%s\n' $AGH_DOMAINS | wc -l)
    _agh_got=$(grep -c "127.0.0.1:$AGH_DNS_PORT" "$AGH_YAML" 2>/dev/null)
    _agh_ok=1
    if [ "${_agh_got:-0}" -ge "$_agh_want" ]; then
      ok "AdGuard 上游注入" "AdGuard 在位，${_agh_got}/$_agh_want 个基域已指到 127.0.0.1:$AGH_DNS_PORT"
    else
      fail "AdGuard 上游注入" "AdGuard 在位，但只有 ${_agh_got:-0}/$_agh_want 个基域指到 127.0.0.1:$AGH_DNS_PORT（GitHub 会回它的原上游）"
    fi
  fi
fi
if [ "$_agh_ok" = "0" ]; then
  ok "AdGuard 上游注入" "本机没有启用的 AdGuardHome，走独占 53 形态，本项不适用"
fi

# ---- 9. 53 通路 ----
# 53 上来的查询最后必须落到一个真的在听的端口：有 nat 改道就看改道目标，没有改道就看 127.0.0.1:53。
# 这一项专抓「nat 指到一个没人听的端口」：那种状态下整机按域名解析全断，而上面三项取回只会回 000，
# 从说明里看不出是 53 断的（2027-01-02 现场就是这种：nat 46024 / 实际监听 58576）。
_nat53=$(iptables -t nat -S 2>/dev/null | awk '/dport 53/ && /to-ports/ && !/GHFAST/ {
  for (i = 1; i <= NF; i++) if ($i == "--to-ports") { print $(i + 1); exit } }')
if [ -n "$_nat53" ]; then
  if ss -lntu 2>/dev/null | grep -q "127.0.0.1:$_nat53 "; then
    ok "53 通路" "53 被改道到 127.0.0.1:$_nat53，该端口有人在听"
  else
    fail "53 通路" "53 被改道到 127.0.0.1:$_nat53，但这个端口没人监听（整机按域名解析全断）"
  fi
else
  if ss -lntu 2>/dev/null | grep -q "127.0.0.1:53 "; then
    ok "53 通路" "53 没有改道，127.0.0.1:53 由本模块独占监听"
  else
    fail "53 通路" "53 既没有改道，也没有人监听 127.0.0.1:53"
  fi
fi

# ---- 诊断：只在有 FAIL 时附上，帮定位是哪一环断的 ----
if [ "$_rc" -ne 0 ]; then
  echo "diag|INFO|进程=$(pgrep -f '/bin/ghfast' 2>/dev/null | wc -l) 链规则=$(iptables -t nat -S GHFAST 2>/dev/null | wc -l) CA=$(ls "$STATE/ca" 2>/dev/null | wc -l) 项"
  tail -5 "$STATE/ghfast.log" 2>/dev/null | while read -r l; do echo "diag|INFO|$l"; done
fi

exit $_rc
