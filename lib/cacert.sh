#!/system/bin/sh
# 系统证书库装配（唯一实现）。
#
# 谁在用：
#   post-fs-data.sh —— 开机最早，赶在 zygote 之前把 CA 挂进两个系统库；
#   service.sh     —— 运行期/热重启补挂，装完包不重启设备也能生效。
#
# 为什么只写一处：装配判据（张数、PEM 格式、md5 一致、SELinux 上下文、mountinfo 归属）
# 一共七八条，两个入口各写一份必然漂移。本版之前这段只存在于 post-fs-data.sh，
# 结果是「只改代码不重启设备就永远挂不上」，热检查必然 000——修复那天正是这么翻的车。
#
# 调用约定：调用方先 `[ -f "$MODDIR/lib/cacert.sh" ] && . "$MODDIR/lib/cacert.sh"`，
# 设好 MODDIR / STATE（默认 /data/adb/github-sni-bypass），再调 ca_install_all。
# 时限：post-fs-data 阶段约 10 秒上限，这里不做任何网络探测。
# 依赖：config.conf 的 GHRP_ENABLE；日志落 $STATE/ghrp-ca.log。

: "${STATE:=/data/adb/github-sni-bypass}"
CA_DIR="$STATE/ca"
CA_PEM="$CA_DIR/ca.crt"
STORE="$CA_DIR/store"
STORE_NEW="$STORE.new"
MIN_CERTS=10

ca_log() { echo "$(date '+%F %T') $*" >> "$STATE/ghrp-ca.log"; }

# 系统证书库只认 PEM（-----BEGIN CERTIFICATE-----）。
# 早先这里抄的是 ca.der（裸 DER 字节），文件在、权限对、标签也对，
# 但系统信任链会静默忽略这种文件：浏览器照样报不受信任，日志全绿。
# 所以进库前先验格式，格式不对立刻中止，绝不把无效证书铺到系统库。
pem_ok() {
  [ "$(head -c 27 "$1" 2>/dev/null)" = "-----BEGIN CERTIFICATE-----" ]
}

# 就地同步：$STORE 正被 bind 挂在两个系统库上，**不许换 inode**。
# 历史缺陷（v5.9.0 及之前）：这里走 `rm -rf $STORE` + `mv $STORE_NEW $STORE`，
# 每次装配都把别的挂载命名空间（已起的 Chrome / 火狐进程）正挂着的源目录删掉。
# Linux 语义（mount_namespaces(7) 脚注 6）：在一层里删掉「在另一层是挂载点」的目录，
# 那一层的挂载随之失去后端，mountinfo 里变成 `.../ca/store//deleted`，读出来 0 张——
# 全机信任库瞬间清空，浏览器对任何站点都报证书错误，而本进程自己新起的挂载是好的，
# 日志一路绿。所以内容只许就地增删改，$STORE 这个目录本身一次建成、永不替换。
sync_store() {
  _sn_src="$STORE_NEW"
  for _f in "$_sn_src"/*; do
    [ -f "$_f" ] || continue
    _b=${_f##*/}
    cmp -s "$_f" "$STORE/$_b" 2>/dev/null && continue
    cp -f "$_f" "$STORE/$_b" 2>/dev/null || return 1
  done
  for _f in "$STORE"/*; do
    [ -f "$_f" ] || continue
    _b=${_f##*/}
    [ -f "$_sn_src/$_b" ] || rm -f "$_f" 2>/dev/null
  done
  chmod 755 "$STORE" 2>/dev/null
  set_context "$SRC" "$STORE"
  return 0
}

# 目标路径当前是谁挂的：输出 "<根路径>|<挂载点>"，没挂载则空。
mount_root() {
  awk -v p="$1" '$5==p {print $4"|"$9; exit}' /proc/self/mountinfo 2>/dev/null
}

# SELinux 上下文必须跟目标库一致：模块目录里新生成的文件默认带 /data 的标签，
# Enforcing 下这种证书会被信任链静默忽略，浏览器照样报不受信任，日志却全绿。
set_context() {
  [ "$(getenforce 2>/dev/null)" = "Enforcing" ] || return 0
  _ctx=$(ls -Zd "$1" 2>/dev/null | cut -d' ' -f1)
  case "$_ctx" in
    ""|"?") _ctx=u:object_r:system_file:s0 ;;
  esac
  if chcon -R "$_ctx" "$2" 2>/dev/null; then
    ca_log "SELinux 上下文已对齐：$_ctx"
  else
    ca_log "WARN chcon 失败（$_ctx @ $2）"
  fi
}

# 装配：复制系统库 → 放入我们的证书 → 校数量 → 对齐上下文。
# 数量少于源库说明复制没完成，此时宁可放弃，也不能拿残缺的一份去覆盖系统库。
#
# 历史事故（v4.3.8 调试期）：这里曾直接 rm -rf "$STORE" 再复制。
# 但 $STORE 正当被 bind 挂在两个系统路径上，删掉源目录后两个挂载点
# 全部指向 "//deleted"（mountinfo 里 root=/adb/ghsni/ca/store//deleted），
# 系统证书库实测瞬间变 0 张，等于把全机信任链掏空。
# 因此装配目标必须是旁路目录 $STORE.new，校验全过才替换现役 $STORE。
build_store() {
  rm -rf "$STORE_NEW" 2>/dev/null
  mkdir -p "$STORE_NEW" 2>/dev/null || return 1
  cp -a "$SRC"/. "$STORE_NEW"/ 2>/dev/null
  cp -f "$CA_PEM" "$STORE_NEW/$HASH" 2>/dev/null
  chmod 755 "$STORE_NEW" 2>/dev/null
  chmod 644 "$STORE_NEW/$HASH" 2>/dev/null
  chown -R 1000:1000 "$STORE_NEW" 2>/dev/null

  # 回读校验：既要张数够，也要真正落成 PEM 且与 ca.crt 一致。
  # 只数文件个数是不够的——格式错的证书同样占一个名字。
  if ! pem_ok "$STORE_NEW/$HASH"; then
    ca_log "ERROR 装配后的 $HASH 不是 PEM，放弃覆盖系统库"
    rm -rf "$STORE_NEW" 2>/dev/null
    return 1
  fi
  if [ "$(md5sum "$STORE_NEW/$HASH" 2>/dev/null | cut -d' ' -f1)" != "$(md5sum "$CA_PEM" 2>/dev/null | cut -d' ' -f1)" ]; then
    ca_log "ERROR 装配后的 $HASH 与 ca.crt 不一致，放弃覆盖系统库"
    rm -rf "$STORE_NEW" 2>/dev/null
    return 1
  fi

  _num=$(ls -1 "$STORE_NEW" 2>/dev/null | wc -l | tr -d ' ')
  if [ -z "$_num" ] || [ "$_num" -lt "$MIN_CERTS" ] || [ "$_num" -lt "$SRC_NUM" ]; then
    ca_log "ERROR 装配不完整（$_num 张 / 源 $SRC_NUM 张），放弃覆盖系统库"
    rm -rf "$STORE_NEW" 2>/dev/null
    return 1
  fi
  set_context "$SRC" "$STORE_NEW"
  ca_log "证书库已装配：$_num 张，含 $HASH（PEM）"
  return 0
}

# 用户若在安全设置里「停用」过这张证书，它会被写进 cacerts-removed，
# 那样即使进了系统库也不生效，这里按文件名精确清掉。
clear_removed() {
  for f in /data/misc/keychain/cacerts-removed/"$HASH"* /data/misc/user/*/cacerts-removed/"$HASH"*; do
    [ -e "$f" ] || continue
    rm -f "$f" 2>/dev/null && ca_log "已清理停用记录 $f"
  done
}

# 两个路径都要铺：14+ 真正生效的是 APEX 那份，老系统看 /system 那份。
#
# 历史缺陷（v4.3.8 及之前）：这里用 `mount | grep " $_tgt "` 当「已挂载」判据。
# 但 Android 自己就会把 APEX 的 cacerts 挂到 /system/etc/security/cacerts 上，
# 于是每次都命中、每次都判定「已是挂载点，跳过」，bind 一次都没执行过——
# 日志全绿，浏览器照旧报「颁发者未知」。实测就是这个 bug。
#
# 判据改成「目标里到底有没有我们的证书、张数够不够」，而不是「有没有挂载」：
# 达标即跳过；不达标只卸掉我们自己留下的旧挂载（按 mountinfo 根路径识别），
# 再 bind 现役 $STORE。不用 tmpfs——tmpfs 只在内存，卸载即丢，也盖住真实目录难核对。
install_ca() {
  _tgt=$1
  [ -d "$_tgt" ] || return 0
  _num=$(ls -1 "$_tgt" 2>/dev/null | wc -l | tr -d ' ')
  if [ -f "$_tgt/$HASH" ] && [ -n "$_num" ] && [ "$_num" -ge "$SRC_NUM" ]; then
    ca_log "$_tgt 已生效：$_num 张，含 $HASH"
    return 0
  fi
  case "$(mount_root "$_tgt")" in
    # `*/deleted` 是我们上一版把源目录删掉留下的空挂载：它读出来 0 张，必须卸掉重挂。
    */ca/store*|*tmpfs*|*deleted*) umount "$_tgt" 2>/dev/null ;;
  esac
  if ! mount --bind "$STORE" "$_tgt" 2>/dev/null; then
    ca_log "ERROR $_tgt bind 失败，该系统库保持原样"
    return 0
  fi
  _num=$(ls -1 "$_tgt" 2>/dev/null | wc -l | tr -d ' ')
  if [ -n "$_num" ] && [ "$_num" -ge "$SRC_NUM" ] && [ -f "$_tgt/$HASH" ]; then
    ca_log "$_tgt 已 bind 覆盖：$_num 张，含 $HASH"
  else
    umount "$_tgt" 2>/dev/null
    ca_log "ERROR $_tgt 覆盖后只有 $_num 张（源 $SRC_NUM），已 umount 回退"
  fi
}

# 跨挂载命名空间修复（v5.9.2）：把已经「起好了」的进程命名空间里的空壳/缺库补上。
#
# 为什么需要：Android 11+ 的 trust store 走 APEX，各进程各自持有一份挂载命名空间。
# 模块在自身命名空间里挂好之后，只对**此后新起的**进程生效；已经在跑的进程（Chrome、
# 火狐、system_server、zygote 的各个实例）看到的还是它们起来时的样子。上一版把源目录
# 删了重建，这些进程里就留下 `.../ca/store//deleted` 的空挂载（0 张），于是全机
# HTTPS 从一开始就没有任何根证书——这跟访问哪个站、哪个浏览器无关，是最坏的一种失败：
# 自己的 shell 新起、拿到新挂载，看日志一路绿，用户那边每个浏览器都报证书错误。
#
# 修法：对每个还活着的挂载命名空间（按 mnt:inode 去重），若它眼里的
# /apex/com.android.conscrypt/cacerts 不是现役库（空壳、缺失、或是 ROM 原库没有我们的
# 证书），就用 nsenter 进它那层把目标卸掉、bind 现役 $STORE。只在那一层动，别处不受影响。
#
# 判据用「有没有 $HASH 这张」而不是「张数是否为 0」：实测有 3 个命名空间是 145 张
# （ROM 自带、缺我们这张），按 0 张判会漏；而这类恰恰也会报证书错误。
# 成本：先用 mountinfo 过滤，正常的命名空间只读一次文件，不起 nsenter。
ca_heal_ns() {
  [ "${GHRP_ENABLE:-0}" = "1" ] || return 0
  # 巡检入口（sentinel.sh）与装配入口（service.sh）共用本函数，HASH 可能还没算出来，
  # 从落盘指纹兜底：这一步只是给 nsenter 内的判据用文件名，算不出来就不动。
  if [ -z "${HASH:-}" ]; then
    HASH=$(head -1 "$CA_DIR/hash" 2>/dev/null | tr -d ' \r\n')
  fi
  [ -n "${HASH:-}" ] || return 0
  if ! command -v nsenter >/dev/null 2>&1; then
    ca_log "WARN 系统没有 nsenter，跳过跨命名空间修复（下次重启后自然生效）"
    return 0
  fi
  _hn_tgt=/apex/com.android.conscrypt/cacerts
  _hn_self=$(readlink /proc/$$/ns/mnt 2>/dev/null)
  _hn_seen=""; _hn_fix=0; _hn_ok=0; _hn_bad=0; _hn_badlog=""
  for _hn_p in /proc/[0-9]*; do
    _hn_pid=${_hn_p#/proc/}
    _hn_ns=$(readlink "$_hn_p/ns/mnt" 2>/dev/null) || continue
    [ -n "$_hn_ns" ] || continue
    # 自身命名空间刚由 install_ca 处理过，跳过（也避免把自己的正当挂载卸掉）
    [ "$_hn_ns" = "$_hn_self" ] && continue
    case " $_hn_seen " in *" $_hn_ns "*) continue ;; esac
    _hn_seen="$_hn_seen $_hn_ns"
    # 快判：该命名空间里这个目标挂在现役库上，就是正常的，不起 nsenter
    _hn_root=$(awk -v p="$_hn_tgt" '$5==p {print $4; exit}' "$_hn_p/mountinfo" 2>/dev/null)
    case "$_hn_root" in
      */ca/store) _hn_ok=$((_hn_ok + 1)); continue ;;
    esac
    # 进它那层修：先卸（空壳/ROM 原库都卸得掉），再 bind 现役库，最后回读有没有 $HASH
    _hn_r=$(nsenter -t "$_hn_pid" -m -- /system/bin/sh -c \
      "umount $_hn_tgt 2>/dev/null; mount --bind $STORE $_hn_tgt 2>/dev/null; \
       if [ -f $_hn_tgt/$HASH ]; then ls -1 $_hn_tgt | wc -l | tr -d ' '; else echo 0; fi" \
      2>/dev/null)
    if [ -n "$_hn_r" ] && [ "$_hn_r" != "0" ]; then
      _hn_fix=$((_hn_fix + 1))
    else
      _hn_bad=$((_hn_bad + 1))
      [ "$_hn_bad" -le 6 ] && _hn_badlog="$_hn_badlog $_hn_pid"
    fi
  done
  ca_log "跨命名空间修复：补挂 $_hn_fix 个，已正常 $_hn_ok 个，失败 $_hn_bad 个${_hn_badlog:+（失败 pid:$_hn_badlog）}"
  [ "$_hn_bad" -eq 0 ]
}

# 一次完整装配。返回 0=已生效或按配置跳过，1=失败（原因已写日志）。
# 幂等：系统库里已有我们的证书且张数够，两个 install_ca 都直接返回，
# 所以运行期反复调用（service.sh 每次热启动、哨兵每轮巡检）只有几次 ls 的开销。
ca_install_all() {
  if [ "${GHRP_ENABLE:-0}" != "1" ]; then
    ca_log "GHRP_ENABLE=0，跳过证书库装配"
    return 0
  fi

  BIN="$MODDIR/bin/ghrp"
  if [ ! -x "$BIN" ]; then
    ca_log "ERROR 缺少可执行文件 $BIN，跳过 CA 安装"
    return 1
  fi

  # 幂等：证书已存在时 -init 只读取并打印指纹，不会重新签。
  # CA_HASH_NAME 是二进制与脚本之间的唯一契约（main.go 的 certHashName 生成，
  # 口径 = OpenSSL subject_hash_old），缺了这行说明装的是旧二进制。
  INIT_OUT=$("$BIN" -init -ca "$CA_DIR" 2>&1)
  HASH=$(printf '%s\n' "$INIT_OUT" | sed -n 's/^CA_HASH_NAME=//p')
  if [ -z "$HASH" ]; then
    ca_log "ERROR 取不到证书库文件名；$INIT_OUT"
    return 1
  fi
  if [ ! -f "$CA_PEM" ]; then
    ca_log "ERROR 没有 ca.crt，证书库无法装配；$INIT_OUT"
    return 1
  fi
  if ! pem_ok "$CA_PEM"; then
    ca_log "ERROR ca.crt 不是 PEM 格式，证书库装配中止"
    return 1
  fi

  # 系统库源目录：14+ 在 APEX，老系统在 /system；取第一个非空的当复制源。
  SRC=""
  for d in /apex/com.android.conscrypt/cacerts /system/etc/security/cacerts; do
    if [ -d "$d" ] && [ -n "$(ls "$d" 2>/dev/null)" ]; then
      SRC="$d"
      break
    fi
  done
  if [ -z "$SRC" ]; then
    ca_log "ERROR 找不到系统证书库，跳过"
    return 1
  fi
  SRC_NUM=$(ls -1 "$SRC" 2>/dev/null | wc -l | tr -d ' ')

  # 装配失败不能什么都不挂：上一轮落盘的 $STORE 是完好的，
  # 直接沿用它，至少保住已建立的信任；只有连旧库都没有才放弃。
  if build_store; then
    clear_removed
    # 这里**不卸载、不替换目录**：源目录被别的命名空间挂着，换掉就成了空挂载（见 sync_store 注释）。
    if [ -d "$STORE" ]; then
      if ! sync_store; then
        ca_log "ERROR 就地同步失败，系统库保持上一份内容"
        rm -rf "$STORE_NEW" 2>/dev/null
        return 1
      fi
      rm -rf "$STORE_NEW" 2>/dev/null
    else
      # 首次装配：此刻还没有任何挂载指向它（旧挂载若存在必是 //deleted，由 install_ca 卸掉重挂）
      if ! mv "$STORE_NEW" "$STORE" 2>/dev/null; then
        ca_log "ERROR 新证书库迁移失败，系统库未改动"
        return 1
      fi
    fi
    ca_log "证书库已就位：$(ls -1 "$STORE" 2>/dev/null | wc -l | tr -d ' ') 张"
  else
    clear_removed
    if [ -d "$STORE" ] && [ -f "$STORE/$HASH" ]; then
      ca_log "WARN 本次装配失败，沿用上次落盘的证书库（$(ls -1 "$STORE" 2>/dev/null | wc -l | tr -d ' ') 张）"
    else
      ca_log "ERROR 证书库装配失败，且没有可沿用的旧库，未做任何挂载"
      return 1
    fi
  fi

  install_ca /apex/com.android.conscrypt/cacerts
  install_ca /system/etc/security/cacerts

  # 落一个指纹，供 verify.sh / uninstall.sh / run.cgi 核「装的到底是哪张」
  printf '%s\n' "$HASH" > "$CA_DIR/hash" 2>/dev/null
  return 0
}
