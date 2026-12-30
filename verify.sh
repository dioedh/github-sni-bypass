#!/system/bin/sh
# ---------------------------------------------------------------------------
# verify.sh —— 模块效果验收（由 PC 发起，深度验收；判据与 selfcheck.sh 同一套）
#
# 每行输出：名称|OK|说明   或   名称|FAIL|说明
# 退出码：  0 = 全部 OK；非 0 = 有 FAIL
#
# 只验三项功能判据（2026-12-31 加第三项；旧的存在性七项已于 2026-12-30 删）：
#   接管在位 —— 流量进得来：GHFAST 挂在 nat OUTPUT、链内地址覆盖清单域达标、无重复地址
#   取回可用 —— 进来了出得去：首页 2xx/正文达标/首字节在限内，且页面真实引用的
#               githubassets 资源抽 3 条全 2xx、首字节在限内
#   换网恢复 —— 换了网络还能自己回到可用：打一次换网等价标记（refresh.now → markStale），
#               等引擎消费后限时重新取回。真断网由 PC 侧验收轮发起，本脚本不切网。
# 失败时把 diag 诊断打进说明列，用来定位是哪一环断的，不再单列前提项。
# ---------------------------------------------------------------------------
: "${MODDIR:=${0%/*}}"
: "${MODID:=github-sni-bypass}"
: "${STATE:=/data/adb/$MODID}"

_PROBE="$MODDIR/lib/probe.sh"
_rc=0

# 重定向规则的地址来自逐域实测：系统开机完成（53 能给真答案）之后引擎才测得出地址、
# 才建得起规则，在那之前 CHAIN 里只有 owner RETURN、一条 REDIRECT 都没有——这是启动顺序，
# 不是接管失效。所以先给一段就绪窗口再判，窗口内始终测不出来才算 FAIL。
_rdr=0
while [ "$_rdr" -lt 90 ]; do
  sh "$_PROBE" redirect >/dev/null 2>&1 && break
  sleep 3
  _rdr=$((_rdr + 3))
done

if sh "$_PROBE" redirect >/dev/null 2>&1; then
  echo '接管在位|OK|GHFAST 挂在 nat OUTPUT，链内地址覆盖清单域达标且无重复'
else
  echo "接管在位|FAIL|$(sh "$_PROBE" diag 2>/dev/null | tr '\n' ' ' | tr '|' '/')"
  _rc=1
fi

if sh "$_PROBE" fetch >/dev/null 2>&1; then
  echo '取回可用|OK|首页 2xx 且正文达标，抽样资源全 2xx'
else
  echo "取回可用|FAIL|$(sh "$_PROBE" diag 2>/dev/null | tr '\n' ' ' | tr '|' '/')"
  _rc=1
fi

if sh "$_PROBE" switch >/dev/null 2>&1; then
  echo '换网恢复|OK|换网等价标记（refresh.now）被消费后，在恢复窗口内重新取回成功'
else
  echo "换网恢复|FAIL|$(sh "$_PROBE" diag 2>/dev/null | tr '\n' ' ' | tr '|' '/')"
  _rc=1
fi

exit $_rc
