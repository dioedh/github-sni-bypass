#!/system/bin/sh
# lib/fftrust.sh —— 火狐信任层唯一实现（shared_prefs 开关 + Gecko 企业根开关 + 看护调度）
#
# 为什么从 service.sh 搬到这里：火狐运行中不能写 shared_prefs（内存缓存退出回写会覆盖），
# 只能挂一个"等它退出"的看护进程。看护原先写成 service.sh 里的 ( ... ) & 子 shell，
# argv 仍然是 `sh /data/adb/modules/github-sni-bypass/service.sh`，于是每热重启一次就多留
# 一个每 5 秒轮询的壳（实测同时挂 3 份，最长挂 1 小时）：既撞「常驻进程单实例」判据，
# 也是纯白耗电。v5.7.2 返工：独立看护 lib/ffwatch.sh 已删除，看护并入哨兵 tick（ff_pref_tick），
# 常驻 sh 收敛为 1 个；火狐在跑时只置待补标记，退出后由哨兵补写。
# 本文件只定义函数，不执行动作，由 service.sh / sentinel.sh 载入。

# Gecko 层：每个 profile 写 user.js（强制层）+ prefs.js（双保险）。
# 2026-12-16 实证：只写 prefs.js 不够——火狐退出回写会把缺省为 default 的键从磁盘清掉，
# 下一轮启动 security.enterprise_roots.enabled 又不见，于是仍报 unknown CA。
# Firefox 唯一压过启动重写的机制是 user.js：Gecko 每次启动先把 user.js 强制应用进内存，
# 且不会被退出回写覆盖。所以开关写进 user.js；prefs.js 保留一层双保险。
ff_pref_js() {
  _ffj=0
  for _ffp in /data/data/"$FF_PKG"/files/mozilla/*/prefs.js; do
    [ -f "$_ffp" ] || continue
    _ffd=$(dirname "$_ffp")
    _pju=$(stat -c %u "$_ffd" 2>/dev/null)
    _pjg=$(stat -c %g "$_ffd" 2>/dev/null)
    _pjc=$(stat -c %C "$_ffd" 2>/dev/null)
    _ffu_j="$_ffd/user.js"
    # user.js：先清掉旧的两行，再幂等写入，避免重复追加。
    if [ -f "$_ffu_j" ]; then
      sed -i '/security.enterprise_roots.enabled/d; /security.enterprise_roots.auto-enabled/d' "$_ffu_j" 2>/dev/null
    fi
    printf '%s\n' 'user_pref("security.enterprise_roots.enabled", true);' >> "$_ffu_j"
    printf '%s\n' 'user_pref("security.enterprise_roots.auto-enabled", true);' >> "$_ffu_j"
    [ -n "$_pju" ] && chown "$_pju:$_pjg" "$_ffu_j" 2>/dev/null
    chmod 600 "$_ffu_j" 2>/dev/null
    [ -n "$_pjc" ] && chcon "$_pjc" "$_ffu_j" 2>/dev/null
    # prefs.js：双保险（运行中被退出回写覆盖时，user.js 兜着）。
    if grep -q 'security.enterprise_roots.enabled' "$_ffp" 2>/dev/null; then
      sed -i 's|user_pref("security.enterprise_roots.enabled", false);|user_pref("security.enterprise_roots.enabled", true);|' "$_ffp"
    else
      printf '%s\n' 'user_pref("security.enterprise_roots.enabled", true);' >> "$_ffp"
    fi
    [ -n "$_pju" ] && chown "$_pju:$_pjg" "$_ffp" 2>/dev/null
    [ -n "$_pjc" ] && chcon "$_pjc" "$_ffp" 2>/dev/null
    grep -q 'security.enterprise_roots.enabled", true' "$_ffu_j" 2>/dev/null && _ffj=$((_ffj+1))
  done
  [ "$_ffj" -gt 0 ] && log "火狐 Gecko 企业根开关已置 true（$_ffj 个 profile：user.js + prefs.js）"
  return 0
}

# ff_pref_libs → 逐个打印「含该键的 prefs 库」。**不许写死单一路径。**
# 根因（2026-12-17 现场取证，SDK 35 / 火狐 162.0.1）：同一个键同刻存在于两个库——
#   fenix_preferences.xml = true，org.mozilla.firefox_preferences.xml = false（火狐自己回写）。
# 旧实现只 sed 前者，后者一直是 false；火狐若读后者，开关实际仍是关的，企业根不导入，
# 前面登记的用户库条目一条也用不上。判据改为「凡含该键的文件都是库」，
# 不含键的旁支库绝不塞条目（塞进去等于伪造火狐没有的配置项）。
ff_pref_libs() {
  for _fpl in "$FF_PREFS_DIR"/*.xml; do
    [ -f "$_fpl" ] || continue
    grep -q "name=\"$FF_PREF_KEY\"" "$_fpl" 2>/dev/null || continue
    printf '%s\n' "$_fpl"
  done
}

# 把单个库里的该键置 true（含缺失时在 </map> 前补一条），属主/权限/上下文跟随文件自身。
ff_pref_fix_one() {
  _fp=$1
  _ffu=$(stat -c %u "$_fp" 2>/dev/null)
  _ffg=$(stat -c %g "$_fp" 2>/dev/null)
  _ffc=$(stat -c %C "$_fp" 2>/dev/null)
  [ -n "$_ffu" ] && [ -n "$_ffg" ] || return 1
  sed -i "s#.*name=\"$FF_PREF_KEY\".*#    <boolean name=\"$FF_PREF_KEY\" value=\"true\" />#" "$_fp"
  rm -f "$_fp.tmp" 2>/dev/null
  chown "$_ffu:$_ffg" "$_fp" 2>/dev/null
  chmod 660 "$_fp" 2>/dev/null
  if [ -n "$_ffc" ]; then chcon "$_ffc" "$_fp" 2>/dev/null; else restorecon "$_fp" 2>/dev/null; fi
  grep -q "name=\"$FF_PREF_KEY\" value=\"true\"" "$_fp" 2>/dev/null
}

ff_pref() {
  [ "${GHRP_FF_PREF:-1}" = "1" ] || return 0
  [ "${GHRP_ENABLE:-0}" = "1" ] || return 0
  if pidof "$FF_PKG" >/dev/null 2>&1; then
    log "火狐运行中，跳过第三方根开关写入（已挂 watcher，退出后补写）"
    ff_pref_watch
    return 0
  fi
  # ① Fenix 层：shared_prefs 里凡含 pref_key_allow_third_party_cert_roots 的库全部置 true。
  #    Fenix 由 Settings 把它映射成 Gecko 的 security.enterprise_roots.enabled。
  _ffn=0
  _fffail=""
  for _fpl in $(ff_pref_libs); do
    _ffn=$((_ffn + 1))
    if ff_pref_fix_one "$_fpl"; then
      log "火狐第三方根开关已置 true（${_fpl##*/}：$FF_PREF_KEY）"
    else
      _fffail="$_fffail ${_fpl##*/}"
      log "ERROR 火狐第三方根开关写入失败或读回不符（${_fpl##*/}）"
    fi
  done
  [ "$_ffn" -gt 0 ] || log "ERROR 火狐 prefs 库里找不到 $FF_PREF_KEY（未生成或版本改名），开关无法保证"
  # ② Gecko 层：每个 profile 的 user.js + prefs.js。
  # 根因（2026-12-15 前台实证）：只置 Fenix 的 shared_pref 时，浏览器打开受管域
  # 仍报「证书颁发者未知/自签名」。EnterpriseRoots 的真正生效点是 Gecko 的
  # security.enterprise_roots.enabled；Fenix 的键是否映射、映射在哪个版本都可能漂。
  # 两处都写，不依赖单一实现；只改这一个键，不动任何其它 pref。
  ff_pref_js
}

# v5.7.2 返工：不再拉独立看护进程（原 lib/ffwatch.sh 的 5 秒轮询循环）。
# 火狐在跑时只置一个待补标记，火狐退出后由哨兵 tick（每轮巡检）补写，常驻 sh 进程由 2 降到 1。
FF_PREF_PEND=${FF_PREF_PEND:-/data/adb/github-sni-bypass/ffpref.pending}

ff_pref_watch() {
  type ff_pref >/dev/null 2>&1 || return 0
  mkdir -p /data/adb/github-sni-bypass 2>/dev/null
  if pidof "$FF_PKG" >/dev/null 2>&1; then
    : > "$FF_PREF_PEND" 2>/dev/null
    log "火狐在运行：只置待补标记，退出后由哨兵补写第三方根开关"
  else
    rm -f "$FF_PREF_PEND" 2>/dev/null
    ff_pref
  fi
}

# 由 sentinel.sh 的 tick 调用：火狐退出后补写一次（标记保证只写一次，不会每轮重复写）。
ff_pref_tick() {
  type ff_pref >/dev/null 2>&1 || return 0
  if pidof "$FF_PKG" >/dev/null 2>&1; then
    : > "$FF_PREF_PEND" 2>/dev/null
    return 0
  fi
  [ -f "$FF_PREF_PEND" ] || return 0
  rm -f "$FF_PREF_PEND" 2>/dev/null
  ff_pref
  log "火狐已退出，补写第三方根开关（含 Gecko 企业根）"
}

# ---- 证书层：用户库幂等装配 + 巡检（本文件是唯一实现，service.sh 不再本地定义）----
HELPER=${HELPER:-$MODDIR/bin/cert-helper.dex}
CA_PEM=${CA_PEM:-/data/adb/github-sni-bypass/ca/ca.crt}
CA_DER=${CA_DER:-/data/adb/github-sni-bypass/ca/ca.der}
CA_HASH=${CA_HASH:-/data/adb/github-sni-bypass/ca/hash}
CA_STAMP=${CA_STAMP:-/data/adb/github-sni-bypass/ca/.installed}
FF_PREFS_DIR=${FF_PREFS_DIR:-/data/data/${FF_PKG}/shared_prefs}

# ff_ca_dirs → 逐个打印「用户库目录」：Conscrypt 默认用户库根。
# 2026-12-17 SDK35 实测：AndroidCAStore（reader）只枚举 /data/misc/keychain/cacerts-added，
# 写到 /data/misc/user/0/cacerts-added 的文件 reader 扫不到（present=0）。writer 与 reader
# 必须同目录；per-user 那份是上一版遗留的游离残留，补装时清掉，不双份留库。
ff_ca_dirs() {
  for _fcd in /data/misc/keychain/cacerts-added; do
    [ -d "$_fcd" ] || continue
    printf '%s\n' "$_fcd"
  done
}

# 清上一版落在 per-user 镜像目录里的游离 CA（reader 不扫那份，留着只会混淆排查）。
ff_ca_purge_peruser() {
  _fcp_h=$(cat "$CA_HASH" 2>/dev/null)
  [ -n "$_fcp_h" ] || return 0
  _fcp_p=${_fcp_h%%.*}
  rm -f /data/misc/user/*/cacerts-added/"$_fcp_p".* 2>/dev/null
}

# ff_ca_ensure_der → 由 ca.crt 现场派生 ca.der（DER 副本），缺了或变了就重写。
# 为什么必须有：audit 的②判据是「用户库目录里存在一张 md5 与 ca.der 相同的证书」。
# ca.der 一旦缺失，这条判据取到的期望值就是空，目录里任何文件都对不上，
# 于是 userstore_empty 恒成立 → 每轮巡检都判缺项 → 每轮都补装。
# 而每轮补装都会刷新根指纹戳，指纹戳一变，正在跑的浏览器就被判「启动早于登记」结束掉。
# 纯 shell 派生，不依赖 openssl / JDK：PEM 正文本身就是 DER 的 base64。
ff_ca_ensure_der() {
  [ -f "$CA_PEM" ] || return 1
  _fced_t=${CA_DER}.$$
  sed -e '/-----/d' "$CA_PEM" 2>/dev/null | base64 -d > "$_fced_t" 2>/dev/null
  [ -s "$_fced_t" ] || { rm -f "$_fced_t" 2>/dev/null; return 1; }
  if cmp -s "$_fced_t" "$CA_DER" 2>/dev/null; then
    rm -f "$_fced_t" 2>/dev/null
  else
    mv -f "$_fced_t" "$CA_DER" 2>/dev/null || { rm -f "$_fced_t" 2>/dev/null; return 1; }
    chmod 644 "$CA_DER" 2>/dev/null
  fi
  return 0
}

# ff_ca_audit → 0 表示全部就绪；1 表示有缺项，缺项名打到 stdout（调用方记日志用）。
# 三处都要查，缺一处都算没到位：
#   ① 官方 store 能枚举出 user: alias（present=1）——比「文件存在」强，文件在而 alias 不在是假绿；
#   ② legacy 用户库目录里有一张内容与 ca.der 完全相同的证书；
#   ③ 火狐两处开关都为 true（Fenix 的 shared_prefs + Gecko 的 user.js）。
ff_ca_audit() {
  _fca_bad=""
  # 判据②的前提：先把 ca.der 派生出来。派生失败才退回「缺项」，不静默当成空值比对。
  ff_ca_ensure_der || _fca_bad="$_fca_bad ca_der_underivable"
  [ -f "$HELPER" ] && [ -f "$CA_PEM" ] || _fca_bad="$_fca_bad helper_or_ca_missing"
  if [ -f "$HELPER" ] && [ -f "$CA_PEM" ]; then
    _fca_o=$(/system/bin/app_process64 -Djava.class.path="$HELPER" / CertHelper status "$CA_PEM" 2>&1)
    echo "$_fca_o" | grep -q '^present=1' || _fca_bad="$_fca_bad alias_absent"
  fi
  _fca_w=$(md5sum "$CA_PEM" 2>/dev/null | cut -d' ' -f1)
  [ -n "$_fca_w" ] && [ "$(cat "$CA_STAMP" 2>/dev/null)" = "$_fca_w" ] || _fca_bad="$_fca_bad stamp_stale"
  _fca_need=$(md5sum "$CA_DER" 2>/dev/null | cut -d' ' -f1)
  # 期望值为空时不做比对：空值比任何文件都「不相等」，会把「派生失败」谎报成「用户库空」，
  # 两种缺项的处置完全不同（前者要查 ca.crt，后者才要补写用户库）。
  if [ -n "$_fca_need" ]; then
    for _fcd in $(ff_ca_dirs); do
      _fca_hit=0
      for _fcf in "$_fcd"/*; do
        [ -f "$_fcf" ] || continue
        [ "$(md5sum "$_fcf" 2>/dev/null | cut -d' ' -f1)" = "$_fca_need" ] && { _fca_hit=1; break; }
      done
      [ "$_fca_hit" = "1" ] || _fca_bad="$_fca_bad userstore_empty:$_fcd"
    done
  fi
  [ -n "$(ff_ca_dirs)" ] || _fca_bad="$_fca_bad userstore_absent"
  # 开关判据按库枚举（不写死单一路径）：同一键可能同时存在于 fenix_preferences.xml 与
  # org.mozilla.firefox_preferences.xml，只查其中一个会把另一个的 false 漏过去，巡检假绿。
  _fca_pl=0
  for _fcp in "$FF_PREFS_DIR"/*.xml; do
    [ -f "$_fcp" ] || continue
    grep -q "name=\"$FF_PREF_KEY\"" "$_fcp" 2>/dev/null || continue
    _fca_pl=$((_fca_pl + 1))
    grep -q "name=\"$FF_PREF_KEY\" value=\"true\"" "$_fcp" 2>/dev/null \
      || _fca_bad="$_fca_bad fenix_pref_off:${_fcp##*/}"
  done
  [ "$_fca_pl" -gt 0 ] || _fca_bad="$_fca_bad fenix_pref_missing"
  _fca_js=0
  for _fcu in /data/data/"$FF_PKG"/files/mozilla/*/user.js; do
    [ -f "$_fcu" ] || continue
    _fca_js=$((_fca_js + 1))
    grep -q 'security.enterprise_roots.enabled", true' "$_fcu" 2>/dev/null \
      || _fca_bad="$_fca_bad gecko_userjs_off"
  done
  [ "$_fca_js" -gt 0 ] || _fca_bad="$_fca_bad gecko_profile_absent"
  [ -n "$_fca_bad" ] || return 0
  echo $_fca_bad
  return 1
}

# ff_ca_install → 幂等补装，任何一步失败返回 1。
# 顺序：清 per-user 游离残留 → 官方 store 登记（写 legacy 用户库一处）→
#       把同一张 CA 补进 legacy 用户库目录 → 权限/上下文跟随目录自适应 →
#       火狐两处开关 → 落根指纹戳。
# 权限口径照 RootCAInjector：chown 跟随目录属主、chmod 644、
#   有 SELinux 标签就沿用目录的标签，没有才 restorecon -RF —— 不硬编码任何标签。
ff_ca_install() {
  [ -f "$HELPER" ] && [ -f "$CA_PEM" ] || { log "ERROR 证书补装缺 helper 或 ca.crt"; return 1; }
  # 用户库那份写的是 DER，先把 ca.der 派生好，否则下面 cp 永远空转、audit 永远判空。
  ff_ca_ensure_der || { log "ERROR 无法从 ca.crt 派生 ca.der（PEM 损坏或 base64 不可用）"; return 1; }
  ff_ca_purge_peruser
  _fci_o=$(/system/bin/app_process64 -Djava.class.path="$HELPER" / CertHelper install "$CA_PEM" 2>&1)
  if ! echo "$_fci_o" | grep -q '^present=1'; then
    log "ERROR 证书登记失败: $(echo "$_fci_o" | grep -E '^(ok=|detail=)' | tr '\n' ' ')"
    return 1
  fi
  _fci_w=$(md5sum "$CA_PEM" 2>/dev/null | cut -d' ' -f1)
  # 指纹戳只在 CA 内容真变化时刷新：它同时是「浏览器需要重启」的判据（ff_trust 拿它和进程启动时间比）。
  # 同一张 CA 被反复补装时若每次都重写时间戳，正在跑的浏览器每轮巡检都会被结束一次。
  if [ -n "$_fci_w" ] && [ "$(cat "$CA_STAMP" 2>/dev/null)" != "$_fci_w" ]; then
    printf '%s\n' "$_fci_w" > "$CA_STAMP" 2>/dev/null
  fi
  _fci_h=$(cat "$CA_HASH" 2>/dev/null)
  [ -n "$_fci_h" ] || _fci_h=$(ls /data/misc/keychain/cacerts-added/* 2>/dev/null | head -n 1)
  [ -n "$_fci_h" ] || { log "ERROR 拿不到证书 hash，无法写 legacy 用户库"; return 1; }
  _fci_h=${_fci_h##*/}
  for _fcd in $(ff_ca_dirs); do
    cmp -s "$CA_DER" "$_fcd/$_fci_h" 2>/dev/null || cp -f "$CA_DER" "$_fcd/$_fci_h" 2>/dev/null
    _fci_own=$(stat -c '%u:%g' "$_fcd" 2>/dev/null)
    [ -n "$_fci_own" ] && chown "$_fci_own" "$_fcd"/* 2>/dev/null
    chmod 644 "$_fcd"/* 2>/dev/null
    _fci_cx=$(stat -c %C "$_fcd" 2>/dev/null)
    if [ -n "$_fci_cx" ]; then
      chcon "$_fci_cx" "$_fcd"/* 2>/dev/null
    else
      restorecon -RF "$_fcd" 2>/dev/null
    fi
  done
  ff_pref
  return 0
}

# ff_trust → 巡检入口（开机与哨兵周期共用同一个入口）。
# 幂等：audit 全过就只记一行、不重复登记；有缺项才补装，补装后再 audit 一次并如实记结果。
# 为什么必须能重复调用：证书不是一装永逸——用户库目录会被系统在重启/切换用户/
# 清凭据时重建；只靠开机一次，之后整段时间都是假绿。
ff_trust() {
  [ "${GHRP_ENABLE:-0}" = "1" ] || return 0
  [ -f "$HELPER" ] && [ -f "$CA_PEM" ] || return 0
  _fct_ok=0
  if _fct_bad=$(ff_ca_audit); then
    _fct_ok=1
    log "证书巡检 ok：alias 在、per-user 用户库一致、火狐两处开关 true"
  else
    log "证书巡检缺项：$(echo $_fct_bad)，开始补装"
    if ff_ca_install; then
      _fct_bad=$(ff_ca_audit)
      if [ -n "$_fct_bad" ]; then
        log "ERROR 补装后仍有缺项：$(echo $_fct_bad)"
      else
        _fct_ok=1
        log "证书补装完成：alias + per-user 用户库 + 火狐开关全部就位"
      fi
    fi
  fi
  # 进程快照对账：火狐进程启动时间早于登记文件落盘时间 → 它枚举的是旧集合，只能靠重新起进程根治。
  # 结束进程不是抢用户操作：它立刻退出，用户下次点开就是新信任集，比亮一张 unknown CA 红页干净。
  # 但前提是信任集真的就位（_fct_ok=1）：证书没装成还去结束进程，等于白关一次浏览器，纯损伤。
  _fct_fp=$(pidof "$FF_PKG" 2>/dev/null | awk '{print $1}')
  if [ "$_fct_ok" = "1" ] && [ -n "$_fct_fp" ] && [ -d "/proc/$_fct_fp" ] && [ -f "$CA_STAMP" ]; then
    _fct_ps=$(stat -c %Y "/proc/$_fct_fp" 2>/dev/null)
    _fct_ts=$(stat -c %Y "$CA_STAMP" 2>/dev/null)
    case "$_fct_ps$_fct_ts" in
      ''|*[!0-9]*) : ;;
      *) if [ "$_fct_ps" -lt "$_fct_ts" ]; then
           /system/bin/am force-stop "$FF_PKG" >/dev/null 2>&1
           log "火狐进程(pid=$_fct_fp)启动早于证书登记，已结束进程，下次启动即生效"
         fi ;;
    esac
  fi
}
