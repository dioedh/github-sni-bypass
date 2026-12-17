# 进程归属判定唯一实现（service.sh / fallback.sh 共用）
#
# 为什么不能只看命令行绝对路径：deploy 热启动用 `sh $MODDIR/service.sh`（绝对路径），
# 而哨兵重拉、手工热加载常用 `cd $MODDIR && sh ./service.sh`（相对路径），
# 命令行里只有 "./service.sh"。按 "$MODDIR/service.sh" 精确匹配会漏掉相对路径的实例——
# 2026-12-16 实测 30392 / 30946 两份就是这么并存的，选主判据完全没看见它们。
#
# 归属规则（三者同时满足才算本模块）：
#   1) 命令行里有 service.sh；
#   2) 命令行里 service.sh 的路径是绝对路径且等于本模块的 service.sh，
#      或者是相对/裸名，且该进程 cwd 就是本模块目录；
#   3) 不是自己（$$）。
#
# 为什么要这样严：本机还有 dns-filter / bootdiag / coloros-cloud-block 的 service.sh
# 在跑，只按 "service.sh" 模糊匹配会误杀别人的进程。
# -------------------------------------------------------------------------
# /proc/<pid>/cmdline 唯一读取入口（v5.5.8 根因修复）
#
# 旧写法 `_pcl=$(tr '\0' ' ' < "$_pcf")` 配上一行 `[ -r "$_pcf" ] || continue`
# 是典型 TOCTOU：检查通过时进程还在，真正 read() 时进程已退出，read() 返回
# ESRCH，而 toybox/busybox 的 tr 把 read 错误当成可重试，于是无限循环。
# 2026-12-17 现场：一次 service.sh --stop 里一个 tr 以 100% CPU 空转 12 分钟
# 不退出，/proc/<pid>/fd/0 指向早已不存在的 /proc/17249/cmdline，stat 显示
# utime=17327 / stime=43012（几乎全在内核态，就是 read() 反复重试）。
#
# 两条硬保证：
#   1) 只打开一次（exec 3<）：打不开立刻判否，不再"检查一次、读一次"；
#   2) 读一定有界：有 timeout 就用 timeout 包裹（tr 是子进程，必被 SIGTERM 收走）；
#      没有 timeout 就 head -c 限长有界读，tr 从管道取数，EOF/EPIPE 必然到达。
# -------------------------------------------------------------------------
PROC_ARGS_MAX=${PROC_ARGS_MAX:-16384}
PROC_ARGS_TO=${PROC_ARGS_TO:-1}
# 载入时解析一次 timeout 路径。扫描本机 1000+ 进程时若每次调用都 `command -v`，
# 就是上千次多余 fork：实测全量扫 16s，预筛后 2s（2026-12-17 现场）。
PROC_ARGS_TO_BIN=$(command -v timeout 2>/dev/null)

proc_args() { # $1=pid 或 /proc/<pid>/cmdline → 打印 cmdline（NUL 换空格）
  # 返回 0=读到内容；1=进程已消失/不是数字/读不到（调用方按"不存在"处理）
  case "${1:-}" in
    /proc/*/cmdline) _pa_f=$1 ;;
    ''|*[!0-9]*) return 1 ;;
    *) _pa_f=/proc/$1/cmdline ;;
  esac
  # 2>/dev/null 必须挂在整段子 shell 上：exec 3< 的红失败信息由 shell 自己在重定向
  # 之前就打到 stderr，挂在 exec 行内屏蔽不住（实测会刷 "can't open .../cmdline"）。
  _pa_s=$(
    exec 3<"$_pa_f" || exit 1
    if [ -n "$PROC_ARGS_TO_BIN" ]; then
      timeout "$PROC_ARGS_TO" tr '\0' ' ' <&3
    else
      head -c "$PROC_ARGS_MAX" <&3 | tr '\0' ' '
    fi
  ) 2>/dev/null || return 1
  [ -n "$_pa_s" ] || return 1
  printf '%s\n' "$_pa_s"
}

proc_alive() { # $1=pid → 0=活着且非僵尸；1=没了/僵尸/参数非法
  # 判存活不要读 cmdline（那正是上面那段空转的来源），只碰 stat 这种定长短读。
  case "${1:-}" in ''|*[!0-9]*) return 1 ;; esac
  [ -d "/proc/$1" ] || return 1
  kill -0 "$1" 2>/dev/null || return 1
  read -r _al_st 2>/dev/null < "/proc/$1/stat"
  [ -n "${_al_st:-}" ] || return 1
  _al_st=${_al_st##*) }      # 跳过 "pid (comm) "，comm 里含空格/括号时这一步仍然正确
  _al_st=${_al_st%% *}       # 取状态字母
  case "$_al_st" in Z|X) return 1 ;; esac
  return 0
}

# proc_comm <pid> → 打印 /proc/<pid>/comm（≤15 字符，定长单行）
# 用内建 read：零 fork。2>/dev/null 必须写在重定向之前，否则进程刚退出时
# shell 会先打 "can't open .../comm" 再作废（实测刷屏）。
proc_comm() {
  case "${1:-}" in ''|*[!0-9]*) return 1 ;; esac
  read -r _pc 2>/dev/null < "/proc/$1/comm" || return 1
  [ -n "${_pc:-}" ] || return 1
  printf '%s\n' "$_pc"
}

# proc_sh_like <pid> → 0=comm 像 shell 或本模块二进制，值得再读 cmdline 精确判归属
# 为什么要有这一层：全量扫 1000+ 进程逐个 proc_args 实测 16s，comm 预筛后 2s。
# 只做"缩小范围"，归属结论仍由 cmdline（svc_pids/proc_args）给。
proc_sh_like() {
  # 注意：这里**不能**用 `_pl=$(proc_comm "$1")`——命令替换本身就是一次 fork，
  # 1069 个进程逐个 fork 实测 9s（v5.6.0 现场），整段预筛等于白做。
  case "${1:-}" in ''|*[!0-9]*) return 1 ;; esac
  read -r _pl 2>/dev/null < "/proc/$1/comm" || return 1
  [ -n "${_pl:-}" ] || return 1
  case "$_pl" in
    sh|mksh|ash|busybox|dash|sentinel.sh|ghrp|ciadpi) return 0 ;;
  esac
  return 1
}

svc_pids() { # $1=模块目录
  _smd=$1
  [ -n "$_smd" ] || return 0
  # 先 comm 预筛（零 fork 的内建 read），只对 shell 类进程读 cmdline：
  # 本机 1069 个进程全量 proc_args 实测 16s，预筛后 2s；归属结论不变。
  for _pd in /proc/[0-9]*; do
    _pp=${_pd#/proc/}
    [ "$_pp" = "$$" ] && continue
    proc_sh_like "$_pp" || continue
    _pcl=$(proc_args "$_pp") || continue
    case "$_pcl" in *service.sh*) ;; *) continue ;; esac
    case "$_pcl" in
      *"$_smd/service.sh"*) echo "$_pp"; continue ;;
    esac
    # 相对路径分支：只认 cwd 落在本模块目录的
    case "$_pcl" in
      *"./service.sh"*|*" service.sh"*)
        [ "$(readlink "/proc/$_pp/cwd" 2>/dev/null)" = "$_smd" ] && echo "$_pp"
        ;;
    esac
  done
}

# svc_tops <模块目录> → 只输出**顶层**本模块 service.sh 实例
# 为什么必须区分层级（v5.7.5 根因）：脚本里的 `$( )`、`| while read` 子壳是 fork 出来的，
# argv 与主体逐字相同（都是 `sh …/service.sh`），svc_pids 会把它们一并算成"另一个实例"。
# 实测一次冷启动里 hint 上游构建的候选循环每秒 fork 一对子壳，现场数到 9~14 个
# "service.sh"，年龄永远 <60s → SVC_BUSY_MAX 启动窗口永不关闭，
# 任何新启动（deploy 热激活、哨兵重拉、手工热加载）都只能 "让位退出（pid=…）"，
# 而规则重建只发生在主体里，于是模块长时间停在"进程在、规则不完整"。
# 判据：父进程也是本模块 service.sh 的，就是子壳，不是"另一个实例"。
svc_tops() {
  _st_all=$(svc_pids "$1" 2>/dev/null)
  [ -n "${_st_all:-}" ] || return 0
  for _st_p in $_st_all; do
    _st_pp=$(awk '{print $4}' "/proc/$_st_p/stat" 2>/dev/null)
    _st_skip=0
    for _st_q in $_st_all; do
      [ "$_st_q" = "${_st_pp:-}" ] && { _st_skip=1; break; }
    done
    [ "$_st_skip" = "1" ] || echo "$_st_p"
  done
}

svc_peer_age() { # $1=pid → 输出存活秒数；进程不存在/取不到输出空
  [ -r "/proc/$1/stat" ] || return 0
  # stat 第 22 字段是 starttime（jiffies），/proc/uptime 第 1 字段是秒
  _st=$(awk '{print $22}' "/proc/$1/stat" 2>/dev/null)
  _up=$(cut -d. -f1 /proc/uptime 2>/dev/null)
  case "${_st:-}" in ''|*[!0-9]*) return 0 ;; esac
  [ -n "${_up:-}" ] || return 0
  _hz=$(getconf CLK_TCK 2>/dev/null || echo 100)
  case "${_hz:-}" in ''|*[!0-9]*) _hz=100 ;; esac
  awk -v st="$_st" -v up="$_up" -v hz="$_hz" 'BEGIN { printf "%d", int(up - st/hz) }'
}
