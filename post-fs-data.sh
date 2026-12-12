#!/system/bin/sh
# post-fs-data：开机最早期，赶在 zygote 之前把本地 CA 挂进系统信任区。
# 只做这一件事；反代进程由 service.sh 拉起。
# 上限约 10 秒，超时会被强杀，所以这里不探测、不联网。

: "${MODDIR:=${0%/*}}"
[ -f "$MODDIR/module.prop" ] || MODDIR=/data/adb/modules/github-sni-bypass
STATE=/data/adb/ghsni
# 打点必须落在 /data/adb/<id>/run（骨架 tools\verify.ps1 只认这个路径），
# 状态目录仍是 /data/adb/ghsni，两者分开。
RUN=/data/adb/github-sni-bypass/run
mkdir -p "$RUN" 2>/dev/null
date +%s > "$RUN/pfd.start" 2>/dev/null

CA_LOG="$STATE/ghrp-ca.log"
log() { echo "$(date '+%F %T') $*" >> "$CA_LOG"; }
finish() { date +%s > "$RUN/pfd.end" 2>/dev/null; }
abort() { log "ERROR $*"; finish; exit 0; }

GHRP_ENABLE=0
[ -f "$MODDIR/config.conf" ] && . "$MODDIR/config.conf"

if [ "${GHRP_ENABLE:-0}" != "1" ]; then
  finish
  exit 0
fi

BIN="$MODDIR/bin/ghrp"
CA_DIR="$STATE/ca"
CA_PEM="$CA_DIR/ca.crt"
STORE="$CA_DIR/store"
MIN_CERTS=10

if [ ! -x "$BIN" ]; then
  abort "缺少可执行文件 $BIN，跳过 CA 安装"
fi

# 幂等：证书已存在时 -init 只读取并打印指纹，不会重新签
INIT_OUT=$("$BIN" -init -ca "$CA_DIR" 2>&1)
HASH=$(printf '%s\n' "$INIT_OUT" | sed -n 's/^CA_HASH_NAME=//p')
if [ -z "$HASH" ]; then
  abort "取不到证书库文件名；$INIT_OUT"
fi
if [ ! -f "$CA_PEM" ]; then
  abort "没有 ca.crt，证书库无法装配；$INIT_OUT"
fi

# 系统证书库只认 PEM（-----BEGIN CERTIFICATE-----）。
# 早先这里抄的是 ca.der（裸 DER 字节），文件在、权限对、标签也对，
# 但系统信任链会静默忽略这种文件：浏览器照样报不受信任，日志全绿。
# 所以进库前先验格式，格式不对立刻中止，绝不把无效证书铺到系统库。
pem_ok() {
  [ "$(head -c 27 "$1" 2>/dev/null)" = "-----BEGIN CERTIFICATE-----" ]
}
if ! pem_ok "$CA_PEM"; then
  abort "ca.crt 不是 PEM 格式，证书库装配中止"
fi

# 系统证书库是「一个目录、每张一张 PEM」。原目录只读，不能直接加，
# 所以复制一份到数据目录，加进我们的证书，再整目录 bind 覆盖。
# 卸载/关闭开关时 umount 即恢复原状，系统分区一个字节都不改。
SRC=""
for d in /apex/com.android.conscrypt/cacerts /system/etc/security/cacerts; do
  if [ -d "$d" ] && [ -n "$(ls "$d" 2>/dev/null)" ]; then
    SRC="$d"
    break
  fi
done
if [ -z "$SRC" ]; then
  abort "找不到系统证书库，跳过"
fi
SRC_NUM=$(ls -1 "$SRC" 2>/dev/null | wc -l | tr -d ' ')

# SELinux 上下文必须跟目标库一致：模块目录里新生成的文件默认带 /data 的标签，
# Enforcing 下这种证书会被信任链静默忽略，浏览器照样报不受信任，日志却全绿。
set_context() {
  [ "$(getenforce 2>/dev/null)" = "Enforcing" ] || return 0
  _ctx=$(ls -Zd "$1" 2>/dev/null | cut -d' ' -f1)
  case "$_ctx" in
    ""|"?") _ctx=u:object_r:system_file:s0 ;;
  esac
  if chcon -R "$_ctx" "$2" 2>/dev/null; then
    log "SELinux 上下文已对齐：$_ctx"
  else
    log "WARN chcon 失败（$_ctx @ $2）"
  fi
}

# 装配：复制系统库 → 放入我们的证书 → 校数量 → 对齐上下文。
# 数量少于源库说明复制没完成，此时宁可放弃，也不能拿残缺的一份去覆盖系统库。
build_store() {
  rm -rf "$STORE" 2>/dev/null
  mkdir -p "$STORE" 2>/dev/null || return 1
  cp -a "$SRC"/. "$STORE"/ 2>/dev/null
  cp -f "$CA_PEM" "$STORE/$HASH" 2>/dev/null
  chmod 755 "$STORE" 2>/dev/null
  chmod 644 "$STORE/$HASH" 2>/dev/null
  chown -R 0:0 "$STORE" 2>/dev/null

  # 回读校验：既要张数够，也要真正落成 PEM 且与 ca.crt 一致。
  # 只数文件个数是不够的——格式错的证书同样占一个名字。
  if ! pem_ok "$STORE/$HASH"; then
    log "ERROR 装配后的 $HASH 不是 PEM，放弃覆盖系统库"
    rm -rf "$STORE" 2>/dev/null
    return 1
  fi
  if [ "$(md5sum "$STORE/$HASH" 2>/dev/null | cut -d' ' -f1)" != "$(md5sum "$CA_PEM" 2>/dev/null | cut -d' ' -f1)" ]; then
    log "ERROR 装配后的 $HASH 与 ca.crt 不一致，放弃覆盖系统库"
    rm -rf "$STORE" 2>/dev/null
    return 1
  fi

  _num=$(ls -1 "$STORE" 2>/dev/null | wc -l | tr -d ' ')
  if [ -z "$_num" ] || [ "$_num" -lt "$MIN_CERTS" ] || [ "$_num" -lt "$SRC_NUM" ]; then
    log "ERROR 装配不完整（$_num 张 / 源 $SRC_NUM 张），放弃覆盖系统库"
    rm -rf "$STORE" 2>/dev/null
    return 1
  fi
  set_context "$SRC" "$STORE"
  log "证书库已装配：$_num 张，含 $HASH（PEM）"
  return 0
}

# 用户若在安全设置里「停用」过这张证书，它会被写进 cacerts-removed，
# 那样即使进了系统库也不生效，这里按文件名精确清掉。
clear_removed() {
  for f in /data/misc/user/*/cacerts-removed/"$HASH"*; do
    [ -e "$f" ] || continue
    rm -f "$f" 2>/dev/null && log "已清理停用记录 $f"
  done
}

# 两个路径都要挂：14+ 生效的是 APEX 那份，老系统看 /system 那份。
# 挂完回读一次，看不到证书就算这次挂载没成，日志如实记。
install_ca() {
  _tgt=$1
  [ -d "$_tgt" ] || return 0
  if mount | grep -q " $_tgt "; then
    log "$_tgt 已是挂载点，跳过"
    return 0
  fi
  if mount -o bind "$STORE" "$_tgt" 2>/dev/null && [ -f "$_tgt/$HASH" ]; then
    log "$_tgt 已挂载（$HASH）"
  else
    log "ERROR $_tgt 挂载失败或挂载后看不到 $HASH，该系统库保持原样"
  fi
}

build_store || abort "证书库装配失败，未做任何挂载"
clear_removed
install_ca /apex/com.android.conscrypt/cacerts
install_ca /system/etc/security/cacerts

# 落一个指纹，供 verify.sh 核「装的到底是哪张」
printf '%s\n' "$HASH" > "$CA_DIR/hash" 2>/dev/null

finish
exit 0