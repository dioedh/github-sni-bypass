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
  chmod 755 "$STORE_NEW/$HASH" 2>/dev/null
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
  # 挂进 init 的挂载命名空间（pid 1），而不是脚本自己这一层。
  # 理由（本轮用户要求：不许影响任何应用）：init 是所有进程（zygote → 每个 App）的命名空间源头，
  # 在它那一层挂好，此后新起的进程全都自然继承「原库 + 本模块一张」，不需要任何运行期补挂；
  # 脚本自己这一层挂的东西只有它自己和它的子进程看得见，等于白挂，还会诱导上一版去
  # nsenter 逐个改别人正在跑的进程（微信那种掉登录就是这么被波及的）。
  _ca_ns_ok=0
  if command -v nsenter >/dev/null 2>&1; then
    if nsenter -t 1 -m -- /system/bin/sh -c "mount --bind $STORE $_tgt" 2>/dev/null; then
      _ca_ns_ok=1
    fi
  fi
  if [ "$_ca_ns_ok" = "0" ]; then
    # 兜底：post-fs-data 阶段脚本本身就在全局命名空间里，这一步与上面等价；
    # 运行期热启动走到这里时只影响新起进程，绝不回头改已在跑的进程。
    if ! mount --bind "$STORE" "$_tgt" 2>/dev/null; then
      ca_log "ERROR $_tgt bind 失败，该系统库保持原样"
      return 0
    fi
  fi
  _num=$(ls -1 "$_tgt" 2>/dev/null | wc -l | tr -d ' ')
  if [ -n "$_num" ] && [ "$_num" -ge "$SRC_NUM" ] && [ -f "$_tgt/$HASH" ]; then
    ca_log "$_tgt 已 bind 覆盖：$_num 张，含 $HASH（init 命名空间=$_ca_ns_ok）"
  else
    umount "$_tgt" 2>/dev/null
    ca_log "ERROR $_tgt 覆盖后只有 $_num 张（源 $SRC_NUM），已 umount 回退"
  fi
}

# 一次完整装配。返回 0=已生效或按配置跳过，1=失败（原因已写日志）。
# 幂等：系统库里已有我们的证书且张数够，两个 install_ca 都直接返回，
# 所以运行期反复调用（service.sh 每次热启动、哨兵每轮巡检）只有几次 ls 的开销。
ca_install_all() {
  if [ "${GHRP_ENABLE:-0}" != "1" ]; then
    ca_log "GHRP_ENABLE=0，跳过证书库装配"
    return 0
  fi

  # 反代引擎同时也是 CA 的签发者（-init 入口），装配脚本与它之间的契约只有
  # CA_HASH_NAME 一行。二进制名跟着模块走：本模块引擎叫 ghfast，
  # 旧名的 ghrp 已随重建删掉，这里必须同步，否则装配直接报「缺少可执行文件」。
  BIN="$MODDIR/bin/ghfast"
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

  # 落一个指纹，供 verify.sh / uninstall.sh / action.sh 核「装的到底是哪张」
  printf '%s\n' "$HASH" > "$CA_DIR/hash" 2>/dev/null
  return 0
}
