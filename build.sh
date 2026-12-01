#!/bin/sh
# 打包脚本：一条命令产出可安装 zip 并打印 sha256
#
# 依赖：zip、sha256sum（Termux: pkg install zip coreutils；Debian: apt install zip）
# 用法：./build.sh
# 产物：./github-sni-bypass-<version>.zip
#
# 注意：bin/ciadpi 的权限位会被 zip 原样保存，不要用 Windows 资源管理器压缩，
# 它不保留 unix 权限，装到手机上会变成不可执行。

set -e
cd "$(dirname "$0")"

VER=$(sed -n 's/^version=//p' module.prop | head -n1)
[ -n "$VER" ] || { echo "module.prop 里读不到 version"; exit 1; }

OUT="../github-sni-bypass-${VER}.zip"
rm -f "$OUT"

# 条目顺序固定，方便对比两份包的内容差异
# v1.6.9：补上 probe.sh / pick.sh / desync.sh（v1.6.8 包漏了这三个，装完 rotate/sentinel 会直接报找不到）
# v1.7.2：webroot 回归，改为只读状态面板（KSU WebUI 里看进程/规则/四域延迟）
zip -X -r "$OUT" \
  module.prop config.conf service.sh dns-sync.sh hosts-conf.sh rotate.sh \
  action.sh uninstall.sh sentinel.sh clean.sh gist.sh gh520.sh \
  probe.sh pick.sh desync.sh README.md webroot/index.html bin/ciadpi

echo
echo "产物：$OUT"
echo "大小：$(wc -c <"$OUT") 字节"
echo "sha256："
sha256sum "$OUT"
echo
echo "确认 ciadpi 权限：unzip -Z1 $OUT | head -n 20 之后检查 bin/ciadpi 是否 -rwxr-xr-x"
