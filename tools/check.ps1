# 模块基线 · 打包前静态检查
# suite: 44
# 用法: .\tools\check.ps1 [-Root <模块目录>]
param([string]$Root = '')

if ([string]::IsNullOrWhiteSpace($Root)) {
    $Root = Split-Path -Parent $PSScriptRoot
}
# 传进来的目录可能不存在（拼错路径、模块已被移走）。先判存在再 Resolve-Path，
# 否则抛出的是 Resolve-Path 的原始异常，看不出"其实是目录不存在"。
if (-not (Test-Path -LiteralPath $Root -PathType Container)) {
    Write-Output "[FAIL] 模块目录不存在: $Root"
    Write-Output '--- 检查结束: 1 项失败, 0 项警告 ---'
    exit 1
}
# 统一成绝对路径：下面 id 唯一性检查要拿 FullName 与 $Root 比较，
# 传相对路径时永远不相等，会把自己的 module.prop 当成"别的模块"重复计数。
$Root = (Resolve-Path -LiteralPath $Root).Path

$script:fail = 0
$script:warn = 0
$out = New-Object System.Collections.Generic.List[string]

function Add-Result([string]$level, [string]$msg) {
    switch ($level) {
        'FAIL' { $script:fail++; $out.Add("[FAIL] $msg") }
        'WARN' { $script:warn++; $out.Add("[WARN] $msg") }
        default { $out.Add("[ OK ] $msg") }
    }
}

# 骨架根求解：只在这一处实现，第 20 段（规范铁律取真源）与第 21 段（套件比对）共用。
# 顺序：同仓向上（$Start 起 5 层内同时有 大纲.md 与 模块基线\tools\check.ps1）→ $env:MODULE_SKELETON → 固定 clone 候选。
# 找不到返回 $null，由调用方各自报"做不了"，不许静默跳过。
function Resolve-SkelRoot([string]$Start) {
    $d = Get-Item -LiteralPath $Start
    for ($i = 0; $i -lt 5 -and $null -ne $d; $i++) {
        if ((Test-Path -LiteralPath (Join-Path $d.FullName '大纲.md')) -and
            (Test-Path -LiteralPath (Join-Path $d.FullName '模块基线\tools\check.ps1'))) { return $d.FullName }
        $d = $d.Parent
    }
    $cands = @()
    if ($env:MODULE_SKELETON) { $cands += $env:MODULE_SKELETON }
    $cands += 'D:\工作流目录\模块开发基线'
    $cands += (Join-Path $HOME 'root-module-baseline')
    foreach ($sc in $cands) {
        if ($sc -and (Test-Path -LiteralPath (Join-Path $sc '模块基线\tools\check.ps1'))) { return (Resolve-Path -LiteralPath $sc).Path }
    }
    return $null
}

# 页面基线体检：给一份 HTML 跑一遍手机基线判据。
# 第 12 段（webroot/ 里的页面）和模块私有判据（check.local.ps1 里由面板直服的页面）
# 共用这一份——同一条规则抄两遍，改一处漏一处，迟早两边判得不一样。
function Test-PageFile([string]$Path, [string]$Label) {
    $rawHtml = [IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8)
    $f0 = $script:fail
    $w0 = $script:warn
    # 注释里的示例文字不算数：模板会写「别用 transition: all」这类说明，
    # 直接扫原文会把说明本身判成违规。先去掉 HTML 与 CSS 注释再匹配。
    $h = [regex]::Replace($rawHtml, '<!--.*?-->', ' ', 'Singleline')
    $h = [regex]::Replace($h, '/\*.*?\*/', ' ', 'Singleline')

    # 禁缩放是无障碍缺陷。正解不是放开缩放，而是把输入框字号调到 16px。
    if ($h -match 'user-scalable\s*=\s*["'']?\s*(no|0)|maximum-scale\s*=\s*["'']?\s*1(?:\.0+)?') {
        Add-Result 'FAIL' "$Label 禁用了缩放（user-scalable=no / maximum-scale=1）：无障碍缺陷，正解是把输入框字号调到 16px"
    }
    # transition: all 会把宽高、位移一并动起来，低端机必掉帧。
    if ($h -match 'transition(?:-property)?\s*:\s*[^;]*\ball\b') {
        Add-Result 'FAIL' "$Label 用了 transition: all：宽高和位移会一起动，逐条写清属性"
    }
    # ease-in 起步慢，正好卡在用户盯着看的那一刻（ease-in-out 不在禁止范围）。
    if ($h -match '\bease-in\b(?!\s*-\s*out)') {
        Add-Result 'FAIL' "$Label 用了 ease-in：起步慢，进出场统一换 ease-out"
    }
    # 从无到有在现实里不存在，起手给 0.95-0.97 配淡入。
    if ($h -match 'scale\(\s*0(?:\.0+)?\s*\)') {
        Add-Result 'FAIL' "$Label 用了 scale(0)：改成 scale(0.95-0.97) 配透明度并入"
    }
    # 页面必须离线自包含，引外部资源等于断网白屏。
    $ext = @()
    $ext += [regex]::Matches($h, '<(?:script|img|link|iframe|source|video|audio)\b[^>]*?(?:src|href)\s*=\s*["''](https?://[^"'']+)')
    $ext += [regex]::Matches($h, 'url\(\s*["'']?(https?://[^)\s"'']+)')
    $ext += [regex]::Matches($h, '@import\s+(?:url\()?\s*["'']?(https?://[^);\s"'']+)')
    $bad = @($ext | ForEach-Object { $_.Groups[1].Value } | Where-Object { $_ -notmatch '^https?://(127\.0\.0\.1|localhost)(:\d+)?(/|$)' } | Select-Object -Unique)
    if ($bad.Count -gt 0) {
        Add-Result 'FAIL' ("$Label 引了外部资源：{0}；模块可能没网，断网就是白屏" -f (($bad | Select-Object -First 2) -join ' / '))
    }

    # 下面是「多半出问题」的一档。
    if ($h -notmatch 'viewport-fit\s*=\s*cover') {
        Add-Result 'WARN' "$Label 的 viewport 没写 viewport-fit=cover：env(safe-area-inset-*) 全是 0，内容会被刘海和手势条切掉"
    }
    if ($h -match '\b100vh\b') {
        Add-Result 'WARN' "$Label 用了 100vh：那是最大视口，底部按钮会被地址栏顶到屏幕外，改 100dvh"
    }
    if (($h -match ':hover') -and ($h -notmatch '@media[^{]*hover\s*:\s*hover')) {
        Add-Result 'WARN' "$Label 有 :hover 但没有 @media (hover: hover) and (pointer: fine) 包裹：触摸屏点完状态会粘住"
    }
    if ($h -match 'backdrop-filter') {
        Add-Result 'WARN' "$Label 用了 backdrop-filter：手机 WebView 上掉帧，与稳快准冲突"
    }
    if ($h -notmatch '-webkit-tap-highlight-color') {
        Add-Result 'WARN' "$Label 没设 -webkit-tap-highlight-color：点一下会闪灰块"
    }
    if ($script:fail -eq $f0 -and $script:warn -eq $w0) {
        Add-Result 'OK' "$Label 页面体检通过：手机基线齐全，未发现反模式"
    }
}

# 1) module.prop
$propPath = Join-Path $Root 'module.prop'
$prop = @{}
if (-not (Test-Path -LiteralPath $propPath)) {
    Add-Result 'FAIL' 'module.prop 不存在'
} else {
    foreach ($l in (Get-Content -LiteralPath $propPath -Encoding UTF8)) {
        if ($l -match '^\s*([A-Za-z0-9_.-]+)\s*=(.*)$') { $prop[$Matches[1]] = $Matches[2].Trim() }
    }
    foreach ($k in @('id','name','version','versionCode','author','description')) {
        if (-not $prop.ContainsKey($k) -or [string]::IsNullOrWhiteSpace($prop[$k])) {
            Add-Result 'FAIL' "module.prop 缺少或为空: $k"
        }
    }
    if ($prop.ContainsKey('id')) {
        # 必须用 -cmatch：PowerShell 的 -match 默认忽略大小写，
        # 否则 "BadID" 这类大写 id 会被判成合法，装到手机上目录名就对不上
        if ($prop['id'] -cmatch '^[a-z][a-z0-9._-]*$') { Add-Result 'OK' "id 合法: $($prop['id'])" }
        else { Add-Result 'FAIL' "id 必须小写、无空格、仅 a-z0-9._- : $($prop['id'])" }
    }
    if ($prop.ContainsKey('version')) {
        # 允许可选的 v 前缀：v2.6.3 与 2.6.3 都算合规。Magisk 生态普遍带 v，
        # 强行要求裸数字会让所有历史模块在检查里常红，反而盖住真正的问题。
        # 除最高位外每段只允许一位数字（超 9 向高位进），这是硬规则。
        # 最高位例外：9.9.9 进位后是 10.0.0，硬卡一位会把正常递增判成违规。
        $verText = $prop['version'] -replace '^v', ''
        # 封版名：允许「<数字> 系最终版」与「<数字> 系最终预览版」这种不带点分的语义化写法。
        # 预览版与正式版共用同一套封版名规则，只多「预览」两字；剥离展示文字后仍按数字分段校验，
        # 不允许借「预览」绕过数字规则。
        if ($verText -match '^\d+\s*系最终(?:预览)?版$') { $verText = ($verText -split '\s+')[0] }
        $segs = $verText -split '\.'
        $bad = @()
        if ($segs.Count -gt 0 -and $segs[0] -notmatch '^\d+$') { $bad += $segs[0] }
        for ($si = 1; $si -lt $segs.Count; $si++) { if ($segs[$si] -notmatch '^\d$') { $bad += $segs[$si] } }
        if ($bad.Count -eq 0) { Add-Result 'OK' "version 分段合规: $($prop['version'])" }
        else { Add-Result 'FAIL' "version 除最高位外每段只能一位数字(0-9)，超 9 需进位（9.9.9 进位为 10.0.0）: $($prop['version'])" }
    }
    if ($prop.ContainsKey('versionCode')) {
        if ($prop['versionCode'] -match '^\d+$') { Add-Result 'OK' "versionCode: $($prop['versionCode'])" }
        else { Add-Result 'FAIL' "versionCode 必须为整数: $($prop['versionCode'])" }
    }
    if ($prop.ContainsKey('updateJson') -and $prop['updateJson'] -notmatch '^$') {
        Add-Result 'WARN' "存在 updateJson，确认它指向你自己的更新源: $($prop['updateJson'])"
    }
    if ($prop.ContainsKey('name') -and $prop['name'] -match 'Template|MMT|示例') {
        Add-Result 'WARN' "name 仍是模板名: $($prop['name'])"
    }
}

# 2) 安装器：三种合法模式，不能一律按 MMT 判
#    - MMT 模式：自带 META-INF/update-binary + updater-script + common/functions.sh，customize.sh 挂 functions.sh
#    - 极简模式：自带 META-INF/update-binary（自己调 install_module）+ updater-script + customize.sh，无 common/
#    - Magisk 原生模式：只有 customize.sh，安装器由 Magisk 自身注入（官方支持）
#    旧实现只认 MMT，导致原生模块与极简自写安装器的模块常红，真正的缺陷反而被淹掉。
$ub = Test-Path -LiteralPath (Join-Path $Root 'META-INF\com\google\android\update-binary')
$us = Test-Path -LiteralPath (Join-Path $Root 'META-INF\com\google\android\updater-script')
$custom = Join-Path $Root 'customize.sh'
$hasCustom = Test-Path -LiteralPath $custom
$hasFunctions = Test-Path -LiteralPath (Join-Path $Root 'common\functions.sh')
$mmtMode = $ub -and $us -and $hasCustom -and $hasFunctions
$minimalMode = $ub -and $us -and $hasCustom -and (-not $hasFunctions)

if ($mmtMode) {
    Add-Result 'OK' 'MMT 模式：安装器、customize.sh 与 common/functions.sh 齐备'
} elseif ($minimalMode) {
    Add-Result 'OK' '极简安装器模式：自带 update-binary 直接调 install_module，无需 common/'
} elseif ($hasCustom) {
    Add-Result 'OK' 'Magisk 原生模式：靠 customize.sh 安装，无需 META-INF（由 Magisk 注入）'
} else {
    Add-Result 'FAIL' '既无 META-INF 安装器，也无 customize.sh，无法安装'
}

# 3) customize.sh 与 functions.sh 挂载：只有 MMT 模式强制要求
if (-not $hasCustom) {
    Add-Result 'FAIL' 'customize.sh 不存在'
} else {
    $txt = Get-Content -LiteralPath $custom -Raw
    if ($mmtMode) {
        if ($txt -match 'functions\.sh') {
            Add-Result 'OK' 'customize.sh 已挂载 common/functions.sh'
        } else {
            Add-Result 'FAIL' 'MMT 模式下 customize.sh 末尾缺少 functions.sh 挂载，安装会失败'
        }
    } else {
        Add-Result 'OK' '非 MMT 模式：customize.sh 自带逻辑，无需 functions.sh'
    }
}

# 4) id 与目录名一致、且整个仓库内唯一
#    两个模块同 id 会装进同一个 /data/adb/modules/<id>，后装的直接覆盖前一个，
#    这是会丢东西的事故，所以判 FAIL 而不是 WARN。
$dirName = Split-Path -Path $Root -Leaf
$parentName = Split-Path -Path (Split-Path -Path $Root -Parent) -Leaf
# 唯一性检查不能只在"父目录叫 modules"时才做：拿 -Root 指向仓库外（模块还没搬进来、
# 或本地另起目录开发）时，旧实现会一声不响地跳过，而重复 id 恰恰在这时最容易发生。
# 改成向上找 modules\ 目录，找到就查；一个都找不到才明确提示跳过。
$modsDir = $null
$probe = Split-Path -Path $Root -Parent
while ($probe) {
    $cand = Join-Path $probe 'modules'
    if ((Test-Path -LiteralPath $cand -PathType Container) -and ((Resolve-Path -LiteralPath $cand).Path -ne $Root)) {
        $modsDir = (Resolve-Path -LiteralPath $cand).Path
        break
    }
    $up = Split-Path -Path $probe -Parent
    if ([string]::IsNullOrEmpty($up) -or $up -eq $probe) { break }
    $probe = $up
}
if ($prop.ContainsKey('id')) {
    if ($parentName -eq 'modules' -and $prop['id'] -ne $dirName) {
        Add-Result 'WARN' "id 与目录名不一致（目录 $dirName / id $($prop['id'])），不影响运行但容易混淆"
    }
    $dup = @()
    if ($modsDir) {
        foreach ($d in (Get-ChildItem -LiteralPath $modsDir -Directory)) {
            if ($d.FullName -eq $Root) { continue }
            $p2 = Join-Path $d.FullName 'module.prop'
            if (-not (Test-Path -LiteralPath $p2)) { continue }
            foreach ($l in (Get-Content -LiteralPath $p2 -Encoding UTF8)) {
                if ($l -match '^\s*id\s*=\s*(.+?)\s*$') {
                    if ($Matches[1] -eq $prop['id']) { $dup += $d.Name }
                }
            }
        }
        if ($dup.Count -gt 0) {
            Add-Result 'FAIL' "id 与其他模块重复，会互相覆盖：$($prop['id']) 也存在于 $($dup -join ', ')"
        } else {
            Add-Result 'OK' "id 在仓库内唯一：$($prop['id'])"
        }
    } else {
        # 独立目录/独立仓库：库里就这一个模块，不存在同 id 覆盖的风险，
        # 报 OK 但把"没查"这件事说明白，不假装查过。
        Add-Result 'OK' '不在骨架仓库 modules\ 下，跳过同仓 id 唯一性检查（独立仓库只有一个模块，无覆盖风险）'
    }
}

# 5) 生命周期脚本
#    MMT 只认这三个名字。写错名字（比如 boot-complete.sh 少了 d）脚本永远不执行，
#    而且不会有任何报错，是最隐蔽的一类失败。
if (Test-Path -LiteralPath (Join-Path $Root 'boot-complete.sh')) {
    Add-Result 'FAIL' '文件名写错：应为 boot-completed.sh（少一个 d），当前文件不会被执行'
}
foreach ($n in @('post-fs-data.sh', 'service.sh', 'boot-completed.sh')) {
    $p = Join-Path $Root $n
    if (-not (Test-Path -LiteralPath $p)) { continue }
    $first = Get-Content -LiteralPath $p -TotalCount 1
    if ($first -notmatch '^#!') {
        Add-Result 'WARN' "$n 首行不是 shebang（MMT 会自动补，原生 Magisk 模式下会失效）"
    } else {
        Add-Result 'OK' "$n 存在，带 shebang"
    }
}

# 6) 危险命令扫描（只在明显会毁设备时报警）
$dangerRules = @(
    @{ Pattern = '(?m)rm\s+-[a-zA-Z]*[rf][a-zA-Z]*\s+/\s*(\*|$)'; Desc = '删除根目录' },
    @{ Pattern = '(?m)>\s*/system/'; Desc = '直接重定向写入 /system（只读分区，必然失败）' },
    @{ Pattern = '(?m)chmod\s+-R\s+777\s+/\s*$'; Desc = '把根目录权限改成 777' }
)
$shellFiles = Get-ChildItem -LiteralPath $Root -Recurse -File |
    Where-Object { $_.Extension -eq '.sh' -and $_.FullName -notlike '*\dist\*' }
foreach ($f in $shellFiles) {
    $txt = Get-Content -LiteralPath $f.FullName -Raw
    foreach ($rule in $dangerRules) {
        if ($txt -match $rule.Pattern) {
            Add-Result 'WARN' ("可疑命令（{0}）：{1}" -f $rule.Desc, $f.Name)
        }
    }
}

# 7) 换行符 / BOM（Windows 上最容易踩的坑）
# .conf 必须一起扫：config.conf 由 sh source 执行，行尾多一个 \r 会让每个空行
# 变成执行 "\r"、参数整体错位，服务直接起不来（2026-12-18 现场：ciadpi 报 invalid value）。
$scan = Get-ChildItem -LiteralPath $Root -Recurse -File |
    Where-Object { $_.Extension -in @('.sh', '.prop', '.conf') -or $_.Name -in @('update-binary','updater-script') } |
    Where-Object { $_.FullName -notlike '*\dist\*' -and $_.FullName -notlike '*\tools\*' }

$encIssues = 0
foreach ($f in $scan) {
    $b = [IO.File]::ReadAllBytes($f.FullName)
    $crlf = 0
    for ($i = 1; $i -lt $b.Length; $i++) { if ($b[$i] -eq 10 -and $b[$i-1] -eq 13) { $crlf++ } }
    $bom = ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF)
    $rel = $f.FullName.Substring($Root.Length + 1)
    if ($crlf -gt 0) { $encIssues++; Add-Result 'FAIL' "CRLF 换行会导致 shell 执行失败: $rel ($crlf 处)" }
    if ($bom) { $encIssues++; Add-Result 'FAIL' "文件带 UTF-8 BOM，shell 会报错: $rel" }
}
if ($encIssues -eq 0) { Add-Result 'OK' '换行符与 BOM 检查通过（全部 LF、无 BOM）' }

# 8) 测试/调试/热更脚本不该进包
#    模块包会被 Magisk 整体落到设备上，包内每个 .sh 都是"会在手机上执行"的代码。
#    ccb-test.sh / hotload.sh / pack165.ps1 这类文件留在模块根目录，打包就会一起带上去。
#    只看根目录：子目录里放 lib/、common/ 属于正常结构，递归会大面积误报。
#    .sh 判 FAIL（会真的上设备执行），.ps1/.py 判 WARN（Windows 侧脚本，进包是浪费不算事故）。
$rootFiles = @(Get-ChildItem -LiteralPath $Root -File -ErrorAction SilentlyContinue)
$allowedRootScripts = @(
    'post-fs-data.sh', 'service.sh', 'boot-completed.sh', 'customize.sh',
    'uninstall.sh', 'action.sh', 'build.ps1', 'check.ps1'
)
$badScriptName = '(?i)(^|[-_.])(test|tests|debug|hotload|pack)([-_.]|$)|^(build|pack)[-_.]?(v?\d+)?\.(ps1|py)$'
$sec8 = 0
foreach ($f in $rootFiles) {
    if ($f.Extension -notin @('.sh', '.ps1', '.py')) { continue }
    if ($allowedRootScripts -contains $f.Name) { continue }
    if ($f.Name -match $badScriptName) {
        $sec8++
        if ($f.Extension -eq '.sh') {
            Add-Result 'FAIL' "测试/调试脚本不该进包（会随模块落到设备执行）: $($f.Name)"
        } else {
            Add-Result 'WARN' "构建/测试脚本留在模块根目录: $($f.Name)，确认它不会被发布"
        }
    }
}
# 子目录同样要扫：tools\ 不进包，但仓库里留着诊断/调试脚本一样是垃圾。
# 根目录按白名单放过生命周期脚本，子目录里没有生命周期脚本一说，命中即报。
$subBad = @(Get-ChildItem -LiteralPath $Root -Recurse -File -Filter *.sh -ErrorAction SilentlyContinue |
    Where-Object { $_.DirectoryName -ne $Root -and $_.FullName -notmatch '\\dist\\' -and $_.Name -match $badScriptName })
foreach ($f in $subBad) {
    $sec8++
    Add-Result 'FAIL' ("子目录里有测试/调试脚本: " + $f.FullName.Substring($Root.Length + 1) + "；仓库只放仓库内容，删掉或移出仓库")
}
if ($sec8 -eq 0) { Add-Result 'OK' '模块根目录无测试/调试/热更脚本残留' }

# 9) description 只写功能，不写版本号
#    版本信息已经在 version / versionCode 里，写进 description 会在模块卡片上重复，
#    而且每次升版都要改两处，极易漂移。
#    判据只看"模块自己的 version 值有没有出现在 description 里"，
#    不用"任意数字点号"去猜：否则"基于 MMT-Extended v3.7"、"支持 IPv4"、
#    "监听 8080"、"蓝牙 5.0" 这类合理技术描述会被全判死，误报比漏报更糟。
if ($prop.ContainsKey('description') -and $prop.ContainsKey('version')) {
    $desc = $prop['description']
    $verVal = $prop['version'] -replace '^v', ''
    # 只有多段版本号（1.0.0）才做比对。单段版本（v3）在描述里和普通数字
    # 分不开，"支持 3 个功能"会被判成写了版本号，误报比漏报更伤人。
    if ($verVal -match '\.') {
        $verPattern = '(?<![\d.])' + [regex]::Escape($verVal) + '(?![\d.])'
        if ($desc -match $verPattern) {
            Add-Result 'FAIL' "description 里重复了模块自己的版本号 $verVal，只写功能: $desc"
        } else {
            Add-Result 'OK' 'description 未含模块版本号'
        }
    }
    if ($desc.Length -gt 120) {
        Add-Result 'FAIL' "description $($desc.Length) 字符，超过 120 上限，模块管理器里读不全"
    } else {
        Add-Result 'OK' "description $($desc.Length) 字符，在 120 以内"
    }
}

# 10) 安装包只放 dist
#     .zip 落在模块根目录会被当成模块内容一起打包，体积翻倍且可能被解包进设备。
$looseZips = @($rootFiles | Where-Object { $_.Extension -eq '.zip' })
if ($looseZips.Count -gt 0) {
    Add-Result 'WARN' ("安装包不该放在模块根目录，统一放 dist\: " + (($looseZips | ForEach-Object { $_.Name }) -join ', '))
}

# 11) 页面入口双向体检
#     正向：Magisk/KSU 的「操作」按钮只认 action.sh。有 webroot/ 却没有 action.sh，
#           等于做了界面没有入口，是实际会踩的坑。
#     反向（对应规范 13.0）：模块自己已经有常驻面板，就不该再叠 webroot/，
#           也不该用浏览器打开页面——一份内容两个入口，用户分不清进哪个，
#           而且会被从管理器拽到外部应用。唯一例外是 am start -n 拉起随模块
#           携带的 WebView 壳，这类判 OK。
#     注意判据只认「自己直服页面的 UI 程序」。mihomo、mosdns 这类只处理数据面的
#     常驻服务监听本机端口，但不是面板，不能拿它当重复入口的证据。
$hasWebroot = Test-Path -LiteralPath (Join-Path $Root 'webroot')
$hasAction = Test-Path -LiteralPath (Join-Path $Root 'action.sh')
if ($hasWebroot -and -not $hasAction) {
    Add-Result 'FAIL' '有 webroot/ 页面但没有 action.sh，「操作」按钮没有入口'
} elseif ($hasAction) {
    $firstLine = Get-Content -LiteralPath (Join-Path $Root 'action.sh') -TotalCount 1
    if ($firstLine -notmatch '^#!') {
        Add-Result 'FAIL' 'action.sh 首行不是 shebang，部分管理器下点「操作」会没反应'
    } else {
        Add-Result 'OK' 'action.sh 存在且带 shebang'
    }
}

# 11.1) 常驻面板识别：树里有可直接执行的 UI 程序（无扩展名二进制/脚本），
#       或生命周期脚本里确实把它起来了。
$panelSignals = @()
$uiNameRx = '^(?:aeui|panelui|ui|panel)$|^(?:aeui|panelui)[-_].*$|[-_](?:ui|panelui)$'
$uiFiles = @(Get-ChildItem -LiteralPath $Root -Recurse -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Extension -eq '' -and $_.Name -match $uiNameRx })
if ($uiFiles.Count -gt 0) {
    $names = @($uiFiles | ForEach-Object { $_.Name } | Select-Object -Unique | Select-Object -First 2)
    $panelSignals += ('树内有 UI 程序 ' + ($names -join '/'))
}
foreach ($sn in @('post-fs-data.sh', 'service.sh', 'boot-completed.sh')) {
    $sp = Join-Path $Root $sn
    if (-not (Test-Path -LiteralPath $sp)) { continue }
    $st = [IO.File]::ReadAllText($sp, [Text.Encoding]::UTF8)
    if ($st -match '(?m)^(?!\s*#).*\b(?:aeui|panelui)\b') {
        $panelSignals += "$sn 里启动了 UI 服务"
    }
}

if ($panelSignals.Count -gt 0) {
    $sig = (@($panelSignals | Select-Object -Unique) -join '；')
    # 只看非注释行：注释里写「不要 am start」是说明，不是行为。
    $amLines = @()
    if ($hasAction) {
        $actText = [IO.File]::ReadAllText((Join-Path $Root 'action.sh'), [Text.Encoding]::UTF8)
        $amLines = @([regex]::Matches($actText, '(?m)^(?!\s*#).*\bam\s+start[^\r\n]*') | ForEach-Object { $_.Value })
    }
    # 13.0 的唯一例外是「am start -n <包名>/<活动>」拉起随模块携带的 WebView 壳；
    # 用 -a VIEW -d http(s):// 或拉起浏览器包，都是浏览器路径，犯规。
    # 把浏览器包名列出来，防止有人用 -n 显式点名浏览器绕过判据。
    $browserPkgs = '(?i)com\.android\.chrome|com\.chrome$|com\.android\.browser|com\.tencent\.mtt|com\.UCMobile|com\.quark\.browser|org\.mozilla\.firefox|com\.heytap\.browser|com\.coloros\.browser|com\.mi\.globalbrowser|com\.android\.htmlviewer|com\.microsoft\.emmx'
    $toShell = @(); $toBrowser = @()
    foreach ($ln in $amLines) {
        $pm = [regex]::Match($ln, '-n\s+([^/\s]+)/')
        if ($pm.Success -and $pm.Groups[1].Value -notmatch $browserPkgs) { $toShell += $ln } else { $toBrowser += $ln }
    }
    if ($hasWebroot) {
        Add-Result 'FAIL' "已有常驻面板（$sig），又带 webroot/ 页面：同一份内容存了两份，点开可能看到跟面板对不上的旧页面；页面只能由常驻面板直服"
    } elseif ($toBrowser.Count -gt 0) {
        Add-Result 'FAIL' "已有常驻面板（$sig），action.sh 却用浏览器打开页面：会把用户从管理器拽到外部应用；按规范 13.0 改纯函数（只回显状态与面板地址），或用 am start -n 拉起随模块携带的壳"
    } elseif ($toShell.Count -gt 0) {
        Add-Result 'OK' "已有常驻面板（$sig），action.sh 用 am start -n 拉起自带壳：符合规范 13.0 的唯一例外"
    }
}

# 12) 页面体检：webroot/ 里那张页面是给手机浏览器看的，不是桌面网页
#     触摸、视口、安全区、字体膨胀这几件事在桌面浏览器上都看不出来，所以逐条扫源码。
#     判 FAIL 的是「上机必然出问题」的写法；判 WARN 的是「多半出问题、但有正当例外」的写法。
if ($hasWebroot) {
    $pages = @(Get-ChildItem -LiteralPath (Join-Path $Root 'webroot') -Recurse -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Extension -eq '.html' -or $_.Extension -eq '.htm' })
    if ($pages.Count -eq 0) {
        Add-Result 'FAIL' 'webroot/ 里没有 .html 页面，action.sh 点开是空白'
    }
    foreach ($pg in $pages) {
        Test-PageFile -Path $pg.FullName -Label $pg.Name
    }

    # file:// 在 Android 7+ 跨应用被拦，浏览器也基本不认，点下去多数机器没反应。
    $actPath = Join-Path $Root 'action.sh'
    if (Test-Path -LiteralPath $actPath) {
        $act = [IO.File]::ReadAllText($actPath, [Text.Encoding]::UTF8)
        if (($act -match 'am\s+start[^\r\n]*file://') -and ($act -notmatch '127\.0\.0\.1|localhost')) {
            Add-Result 'WARN' 'action.sh 用 file:// 打开页面：Android 7 起跨应用被拦、浏览器也基本不认，改用 busybox httpd 走 127.0.0.1'
        }
        # 端口必须递推探测：出现 httpd 却只写得出一个端口字面量，就是把端口写死了。
        # 多模块同机时谁先点谁占端口，写死单端口后起的那个服务起不来，浏览器打开的却是别人页面。
        if ($act -match 'httpd') {
            $colonPorts = [regex]::Matches($act, ':(\d{4,5})') | ForEach-Object { $_.Groups[1].Value }
            $rangePorts = [regex]::Matches($act, '\b(1808\d)\b') | ForEach-Object { $_.Groups[1].Value }
            $actPorts = @($colonPorts + $rangePorts | Select-Object -Unique)
            if ($actPorts.Count -lt 2) {
                Add-Result 'FAIL' 'action.sh 用 httpd 却只写了一个端口号：端口必须从 18080-18089 递推探测空闲端口，写死单端口多模块同机会打架'
            } else {
                Add-Result 'OK' "action.sh 端口为递推探测（$($actPorts.Count) 个候选端口）"
            }
        }
    }
}

# 13) 生命周期脚本里的 MODPATH / MODDIR / MODID
#    分三种写法，三种待遇不一样：
#      - 硬编码绝对路径（/data/adb/modules/xxx）：模块改名或换位置后必然指错目录，
#        删文件、写配置全落空且不报错，直接判 FAIL。
#      - 裸赋值 ${0%/*}：能用，但原生 Magisk 模式（没有 common/functions.sh）启动时
#        并不会注入这三个变量（实测 /proc/<pid>/environ 里只有 PWD=/），
#        裸赋值等于把注入值覆盖掉，换到 MMT 环境反而丢掉了安装期注入的路径。判 WARN，
#        建议改成兜底写法。
#      - 兜底写法 : "${MODDIR:=${0%/*}}"：有注入用注入值，没有才自己算，是骨架模板
#        自己的写法，判 OK。旧版把这种也当"自己声明"判 WARN，与模板冲突。
$lifecycle = @('post-fs-data.sh', 'service.sh', 'boot-completed.sh', 'uninstall.sh', 'action.sh')
$sec12 = 0
$sec12fallback = 0
foreach ($n in $lifecycle) {
    $p = Join-Path $Root $n
    if (-not (Test-Path -LiteralPath $p)) { continue }
    $idx = 0
    foreach ($line in (Get-Content -LiteralPath $p -Encoding UTF8)) {
        $idx++
        if ($line -match '\$\{(MODPATH|MODDIR|MODID):=') { $sec12fallback++; continue }
        if ($line -match '^\s*(?:export\s+)?(MODPATH|MODDIR|MODID)\s*=\s*(.+?)\s*$') {
            $sec12++
            $varName = $Matches[1]
            $varVal = $Matches[2]
            if ($varVal -match '\$\{?0') {
                $hint = ': "${' + $varName + ':=' + '${0%/*}}"'
                Add-Result 'WARN' ("{0} 第 {1} 行裸赋值 {2}：原生 Magisk 模式启动时不注入该变量，建议改成 {3}" -f $n, $idx, $varName, $hint)
            } else {
                Add-Result 'FAIL' ("{0} 第 {1} 行把 {2} 写死成 {3}，模块改名或换装载位置后必然指错目录" -f $n, $idx, $varName, $varVal)
            }
        }
    }
}
if ($sec12 -eq 0) {
    if ($sec12fallback -gt 0) {
        Add-Result 'OK' ("生命周期脚本用兜底写法取模块路径（$sec12fallback 处），有注入用注入、没有自己算")
    } else {
        Add-Result 'OK' '生命周期脚本未自行声明 MODPATH/MODDIR/MODID'
    }
}

# 14) post-fs-data 阶段不许阻塞
#    这个阶段 Magisk 要等脚本返回才继续后面的挂载，超过约 10 秒会明显拖慢开机，
#    严重时被判为启动超时。sleep 是最常见的写法，先拦这一种。
$pfd = Join-Path $Root 'post-fs-data.sh'
if (Test-Path -LiteralPath $pfd) {
    $sleepHits = @()
    $idx = 0
    foreach ($line in (Get-Content -LiteralPath $pfd -Encoding UTF8)) {
        $idx++
        if ($line -match '^\s*[^#]*\bsleep\b') { $sleepHits += $idx }
    }
    if ($sleepHits.Count -gt 0) {
        Add-Result 'WARN' ("post-fs-data.sh 有 sleep（第 " + ($sleepHits -join ', ') + " 行），此阶段阻塞上限约 10 秒，耗时逻辑应放 service.sh")
    } else {
        Add-Result 'OK' 'post-fs-data.sh 无 sleep 阻塞'
    }
}

# 15) 动态检测打点是否完整
#    tools/verify.ps1 靠 run/<stage>.start / .end 判断"这一段跑没跑、卡在哪一步"。
#    生命周期脚本里没有打点，装上去只能报"未见执行记录"，测不出模块的运行效果。
#    判 WARN 不判 FAIL：删掉打点模块照样能跑，只是失去动态检测能力。
$stageMap = @(
    @('post-fs-data.sh', 'pfd'),
    @('service.sh', 'svc'),
    @('boot-completed.sh', 'boot')
)
$noMark = @()
foreach ($sm in $stageMap) {
    $p = Join-Path $Root $sm[0]
    if (-not (Test-Path -LiteralPath $p)) { continue }
    $txt = Get-Content -LiteralPath $p -Raw -Encoding UTF8
    if ($txt -notmatch ('\b' + [regex]::Escape($sm[1]) + '\.start\b')) { $noMark += $sm[0] }
}
if ($noMark.Count -gt 0) {
    Add-Result 'WARN' ("缺少动态检测打点，装上去测不出运行效果: " + ($noMark -join ', '))
} else {
    Add-Result 'OK' '生命周期打点完整，可用 tools/verify.ps1 做运行时检测'
}

# 16) 效果验收脚本 verify.sh
#    骨架只校验协议，不校验内容：文件必须在，且至少有一条「名称|OK|说明」格式的输出。
#    没有它，装上去只能证明"模块跑起来了"，证明不了"功能可用"。
#    注释行不算，避免交个只带说明的空壳也能过。
$probePath = Join-Path $Root 'verify.sh'
if (-not (Test-Path -LiteralPath $probePath)) {
    Add-Result 'FAIL' '缺少 verify.sh：装上去无法验收功能效果（从 模块基线 取模板，按格式写自己的检查）'
} else {
    $ptxt = Get-Content -LiteralPath $probePath -Raw -Encoding UTF8
    $pLines = @($ptxt -split "`n" | Where-Object { $_ -match '^\s*[^#\s][^|]*\|(OK|FAIL)\|' })
    if ($pLines.Count -eq 0) {
        Add-Result 'FAIL' 'verify.sh 里没有任何「名称|OK|说明」格式的输出，等于空壳，功能仍未验收'
    } else {
        Add-Result 'OK' ("verify.sh 已提供 {0} 条验收项" -f $pLines.Count)
        if ($ptxt -match '骨架自带的保底自检') {
            Add-Result 'WARN' 'verify.sh 仍是骨架模板，没写自己的检查：能打包，但功能验收形同虚设'
        }
    }
}

# 17) 功能清单与验收项的对应
#     features.md 里标记为 verify 的功能，必须在 verify.sh 里有同名检查项。
#     这一项防的是"沉默通过"：模块加了新功能但没人加检查，套件不会报错，
#     结果一路全绿，而那条功能从来没被验证过。
$featPath = Join-Path $Root 'features.md'
if (-not (Test-Path -LiteralPath $featPath)) {
    Add-Result 'WARN' '缺少 features.md 功能清单：无从核对新功能有没有对应检查项'
} else {
    $ftxt = Get-Content -LiteralPath $featPath -Raw -Encoding UTF8
    $need = @()
    foreach ($ln in ($ftxt -split "`n")) {
        if ($ln -match '^\|\s*([^|]+?)\s*\|\s*verify\s*\|') { $need += $Matches[1].Trim() }
    }
    if ($need.Count -eq 0) {
        Add-Result 'WARN' 'features.md 里没有标记为 verify 的功能行'
    } else {
        $vtxt = if (Test-Path -LiteralPath $probePath) { Get-Content -LiteralPath $probePath -Raw -Encoding UTF8 } else { '' }
        $missing = @()
        # 认两种写法：直接 echo "名称|OK|说明"，或者 ok "名称" "说明" 这类封装函数。
        # 旧实现只认前一种字面串，逼着模块把每个检查拆成多行重复 echo，等于为了让检查
        # 通过而牺牲脚本结构——检查该迁就正常写法，不是反过来。
        foreach ($n in $need) {
            $esc = [regex]::Escape($n)
            $literal = ($vtxt -match ($esc + '\|(OK|FAIL)\|'))
            $helper = ($vtxt -match ("(?m)(?:^|[\s;{])(?:ok|ng|fail|pass)\s+[""']" + $esc + "[""']"))
            if (-not $literal -and -not $helper) { $missing += $n }
        }
        if ($missing.Count -gt 0) {
            Add-Result 'FAIL' ('features.md 里这些功能在 verify.sh 里没有对应检查项：' + ($missing -join '、'))
        } else {
            Add-Result 'OK' ('功能清单 ' + $need.Count + ' 项，都有对应验收项')
        }
    }
}

# 18) 落位规范：运行期产物只进 /data/adb/<id>/，不许散落
#     一个模块只有两个目录跟它有关：模块目录 /data/adb/modules/<id> 放代码，
#     数据目录 /data/adb/<id> 放打点、日志、缓存。模块目录升级时整体替换，
#     往里写运行数据等于每次升级都丢一次；写到别处则卸载后没人清理。
#     下面四类位置最容易留下清不掉的残留，直接判失败。
$scanSh = @()
$scanSh += @(Get-ChildItem -LiteralPath $Root -File -Filter *.sh -ErrorAction SilentlyContinue)
$scanSh += @(Get-ChildItem -LiteralPath $Root -Recurse -File -Filter *.sh -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -notlike '*\common\*' -and $_.FullName -notlike '*\META-INF\*' })
$scanSh = @($scanSh | Sort-Object FullName -Unique)

$placeFail = @()
$rules = @(
    @{ Pat = '(?m)>>?\s*/sdcard';             Desc = '往 /sdcard 写文件' },
    @{ Pat = '(?m)mkdir\s+(?:-p\s+)?/sdcard';  Desc = '在 /sdcard 建目录' },
    @{ Pat = '(?m)>>?\s*/storage/';            Desc = '往 /storage 写文件' },
    @{ Pat = '(?m)mkdir\s+(?:-p\s+)?/storage/'; Desc = '在 /storage 建目录' },
    @{ Pat = '(?m)>>?\s*/system/';             Desc = '直接写 /system（应走 systemless）' }
)
$oldRunMark = @()
foreach ($f in $scanSh) {
    $ln = 0
    foreach ($line in (Get-Content -LiteralPath $f.FullName -Encoding UTF8)) {
        $ln++
        # 只剔除整行注释、以及"空白 + #"起的行尾注释。不能按 # 一刀切：
        # 字符串里的 # 会被当成注释起点，echo "#x" >> /sdcard/a 这种就漏检了。
        $code = $line -replace '^\s*#.*$', '' -replace '\s+#.*$', ''
        if ([string]::IsNullOrWhiteSpace($code)) { continue }
        foreach ($r in $rules) {
            if ($code -match $r.Pat) { $placeFail += ("{0}:{1} {2}" -f $f.Name, $ln, $r.Desc) }
        }
        if ($code -match '\$\{?MODDIR\}?/run') { $oldRunMark += $f.Name }
    }
}
if ($placeFail.Count -gt 0) {
    Add-Result 'FAIL' ('运行期写到了禁止位置（卸载后最容易留下清不掉的残留）: ' + ($placeFail -join '；'))
} else {
    Add-Result 'OK' '未发现向 /sdcard、/storage、/system 直接写入'
}

if ($oldRunMark.Count -gt 0) {
    Add-Result 'WARN' ('打点仍写在模块目录：' + (($oldRunMark | Sort-Object -Unique) -join '、') + '（应改成 /data/adb/<id>/run，模块目录升级会整体替换）')
} else {
    Add-Result 'OK' '打点写在模块数据目录，不在模块目录里'
}

# /data/local/tmp 只适合一次性的临时文件：整个脚本出现过、却没有任何对应删除，提示一下
$tmpFiles = @()
foreach ($f in $scanSh) {
    if (-not (Test-Path -LiteralPath $f.FullName)) { continue }
    $code = @((Get-Content -LiteralPath $f.FullName -Encoding UTF8) | Where-Object { $_ -notmatch '^\s*#' })
    $lit = @($code | Where-Object { $_ -match '/data/local/tmp' -and $_ -notmatch '\$\{[^}]*:-/data/local/tmp' })
    $clr = @($code | Where-Object { $_ -match '\brm\b|trap ' })
    if ($lit.Count -gt 0 -and $clr.Count -eq 0) { $tmpFiles += $f.Name }
}
if ($tmpFiles.Count -gt 0) {
    Add-Result 'WARN' ('这些脚本用了 /data/local/tmp 但没有对应删除：' + (($tmpFiles | Sort-Object -Unique) -join '、') + '（临时文件用完必须清）')
} else {
    Add-Result 'OK' '/data/local/tmp 未被长期占用'
}

# 19) 模块私有判据（扩展点）
#     一个模块只能有一份 check.ps1，而模块自己的判据没法写在这份文件里——骨架一升级，
#     整份文件被覆盖，私有判据就跟着没了（历史真事：autoegress 的私有段一旦被覆盖，
#     「薄壳必须真的在包里」这类判据就静默消失，检查照绿）。所以留这个扩展点：
#     模块把私有判据放在 tools\check.local.ps1，本脚本跑到这里 dot-source 它。
#     dot-source 在同一作用域执行，里面可以直接用 $Root、$out、Add-Result。
#     约定：骨架升级只覆盖 check.ps1，check.local.ps1 永不覆盖——
#     公共判据归骨架、私有判据归模块，两边分开放，升级与私有互不影响。
# 找的是被检查目录的 tools\check.local.ps1，不是脚本自己所在目录。selftest 会把
# -Root 指向一份夹具，此时脚本仍在模块 tools 下：跟着 $PSScriptRoot 找，就把本模块
# 私有判据加载进了夹具——夹具没有 lib/*.sh，判据全红，于是「满 5 版本未上传」提醒
# 被 FAIL 闸门压掉，文案不含「未上传仓库」，探针判成漏检。判据范围跟 $Root 才一致。
$localCheck = Join-Path (Join-Path $Root 'tools') 'check.local.ps1'
if (Test-Path -LiteralPath $localCheck) {
    # 先解析、再执行：私有判据脚本一旦语法崩（写成无 BOM 的 UTF-8、引号/括号写坏），
    # dot-source 只会抛一条解析错误，而 $script:fail 不增加——于是这里照旧打「全部通过」，
    # 整份私有判据静默失效，几十条判据等于没跑。历史真事：v5.9.1 把 check.local.ps1
    # 覆写成无 BOM UTF-8，中文全崩成乱码，检查仍报 0 项失败 0 项警告。
    # 所以先过 Parser：语法不通过就 FAIL 并说明「未执行」，绝不静默放行。
    $parseErrs = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($localCheck, [ref]$null, [ref]$parseErrs)
    if ($parseErrs -and $parseErrs.Count -gt 0) {
        Add-Result 'FAIL' ("私有判据脚本语法不通过（{0} 处，首处第 {1} 行：{2}）——整份私有判据未执行，结论不可信" -f $parseErrs.Count, $parseErrs[0].Extent.StartLineNumber, $parseErrs[0].Message)
    } else {
        $localFail0 = $script:fail
        . $localCheck
        if ($script:fail -eq $localFail0) {
            Add-Result 'OK' '模块私有判据（tools\check.local.ps1）全部通过'
        }
    }
}

# 20) 规范铁律对账（改规范必须带判据）
#     发布规范.md 的「铁律」节是一张表：编号 | 铁律 | 谁保证 | 判据。
#     光写条款不写判据，条款等于没写——这一段就是防这个：
#     ① 表必须存在，条数与标题声明一致、编号从 R01 连续、行内不许有制表符；
#     ② 标「机器」的行，判据列必须真的指向 check.ps1 / release-check.ps1 / verify.ps1 之一；
#     ③ 「谁保证」只许三种写法，别自创第四种。
#     规范文件不在仓库里（模块被单独拷出去）时跳过，不算失败。
$specPath = $null
$specFromSkel = $false
# 真源优先：规范是骨架的东西，模块仓库里那份是没有更新机制的副本（§7 副本必然腐坏）。
# 副本落后时对账面会静默缩小：实测模块停 R31、骨架已 R34，R32~R34 等于"写着却拦不住"。
$skelRoot20 = Resolve-SkelRoot -Start $Root
if ($skelRoot20) {
    $candSkel = Join-Path $skelRoot20 '发布规范.md'
    if (Test-Path -LiteralPath $candSkel) { $specPath = $candSkel; $specFromSkel = $true }
}
if ($null -eq $specPath) {
    $d = Get-Item -LiteralPath $Root
    for ($i = 0; $i -lt 4 -and $null -ne $d; $i++) {
        $cand = Join-Path $d.FullName '发布规范.md'
        if (Test-Path -LiteralPath $cand) { $specPath = $cand; break }
        $d = $d.Parent
    }
}
if ($null -eq $specPath) {
    Add-Result 'OK' '未找到发布规范.md（模块单独拷出去时正常），跳过铁律对账'
} else {
    $spText = [IO.File]::ReadAllText($specPath, [Text.Encoding]::UTF8)
    $blk = [regex]::Match($spText, '<!--\s*铁律:start\s*-->(.*?)<!--\s*铁律:end\s*-->', 'Singleline')
    if (-not $blk.Success) {
        Add-Result 'FAIL' '发布规范.md 缺少「铁律」表（<!-- 铁律:start --> … <!-- 铁律:end -->）'
    } else {
        $total = 0
        $cntMachine = 0
        $cntBoth = 0
        $cntHuman = 0
        $bad = New-Object System.Collections.Generic.List[string]
        $noGate = New-Object System.Collections.Generic.List[string]
        $ids = New-Object System.Collections.Generic.List[string]
        $dirtyRow = New-Object System.Collections.Generic.List[string]
        foreach ($line in ($blk.Groups[1].Value -split "`n")) {
            if ($line -notmatch '^\s*\|\s*(R\d{2})\s*\|') { continue }
            $total++
            $cells = @($line.Trim().Trim('|') -split '\|' | ForEach-Object { $_.Trim() })
            if ($cells.Count -lt 4) { $bad.Add($cells[0]); continue }
            $ids.Add($cells[0])
            if ($line.IndexOf([char]9) -ge 0) { $dirtyRow.Add($cells[0] + '(含制表符)') }
            if (([regex]::Matches($line, [regex]::Escape('`')).Count % 2) -ne 0) { $dirtyRow.Add($cells[0] + '(反引号不成对)') }
            $who = $cells[2]
            switch ($who) {
                '机器'     { $cntMachine++ }
                '机器+人'  { $cntBoth++ }
                '只能人守' { $cntHuman++ }
                default    { $bad.Add($cells[0] + '(' + $who + ')'); continue }
            }
            if ($who -eq '机器' -and $cells[3] -notmatch '(check|release-check|verify)\.ps1') { $noGate.Add($cells[0]) }
        }
        $declared = 0
        $hm = [regex]::Match($spText, '##\s*铁律（(\d+)\s*条')
        if ($hm.Success) { $declared = [int]$hm.Groups[1].Value }
        if ($declared -eq 0) {
            Add-Result 'FAIL' '发布规范.md 铁律标题没有声明条数（应为「## 铁律（N 条…）」）'
        } elseif ($total -ne $declared) {
            Add-Result 'FAIL' ("铁律标题声明 {0} 条，表里实际 {1} 条" -f $declared, $total)
        }
        $expectIds = @(1..$total | ForEach-Object { 'R{0:D2}' -f $_ })
        if (($ids -join ',') -ne ($expectIds -join ',')) {
            Add-Result 'FAIL' ('铁律编号不连续或有多余行：表里 ' + $total + ' 行，编号 ' + (($ids | Select-Object -First 3) -join '/') + ' … ' + (($ids | Select-Object -Last 2) -join '/'))
        }
        if ($dirtyRow.Count -gt 0) {
            Add-Result 'FAIL' ('铁律行有制表符或反引号不成对（表格会把命令吃成 <TAB>ools 这种）：' + (($dirtyRow | Sort-Object -Unique) -join '、'))
        }
        if ($bad.Count -gt 0) { Add-Result 'FAIL' ('铁律「谁保证」写错，只许 机器 / 机器+人 / 只能人守: ' + (($bad | Sort-Object -Unique) -join '、')) }
        if ($noGate.Count -gt 0) { Add-Result 'FAIL' ('标「机器」的铁律没指向具体判据脚本: ' + (($noGate | Sort-Object -Unique) -join '、')) }
        if ($declared -gt 0 -and $total -eq $declared -and $bad.Count -eq 0 -and $noGate.Count -eq 0 -and $dirtyRow.Count -eq 0 -and (($ids -join ',') -eq ($expectIds -join ','))) {
            Add-Result 'OK' ("规范铁律 {0} 条对账通过（机器 {1} / 机器+人 {2} / 只能人守 {3}）{4}" -f $total, $cntMachine, $cntBoth, $cntHuman, $(if ($specFromSkel) { '｜取骨架真源' } else { '｜取模块自带副本（可能落后）' }))
        }
    }
}
# 21) 单一真源与仓库卫生（索引不复述、目录不套娃、记录不逆序、不存非仓库内容、不空等）
#     同一份事实存两处，手抄的那份必然过期，而且不会报错。已出过的四件事：
#     大纲.md 写「# suite 4」而脚本早到 13；大纲漏收 AGENTS.md 与 templates\；
#     CHANGELOG 的 2026-12-12 被切成两段、中间夹着 12-11 与「更早」；
#     modules\autoegress 里出现 common\common\、META-INF\META-INF\、zygisk\zygisk\。
#     这一段只查"复制品"：复制品没有更新机制，所以它必然会腐坏。
#     ① 索引里不许出现套件号数字，只许指向脚本首行；
#     ② 仓库根的 .md 必须在索引里出现过（漏收就提醒，不阻断）；
#     ③ 不许同名目录套同名目录（X\X），那是 Copy-Item 拷进已存在目录的典型后果；
#     ④ 变更记录按日期倒序、同一天不许两段、单行不许超 300 字符；
#     ⑤ 仓库里只放仓库内容：散落物与临时产物命名一律不许留在仓库目录；
#     ⑥ 检测段不许空等周期：2 秒以上的 Start-Sleep 一律判失败，改为触发一次代码路径再验；
#     ⑦ 模块的检测套件不许落后于骨架：落后就是新判据没进这个模块；
#     ⑧ 升满 5 个版本没上传仓库就提醒（基线在模块目录 .upload-baseline）。
#     索引不在（模块被单独拷出去）时整段跳过，不算失败。
$idxPath = $null
$repoRoot = $null
$d3 = Get-Item -LiteralPath $Root
for ($i = 0; $i -lt 5 -and $null -ne $d3; $i++) {
    $cand = Join-Path $d3.FullName '大纲.md'
    if ((Test-Path -LiteralPath $cand) -and (Test-Path -LiteralPath (Join-Path $d3.FullName '模块基线\tools\check.ps1'))) {
        $idxPath = $cand
        $repoRoot = $d3.FullName
        break
    }
    $d3 = $d3.Parent
}
# 骨架根与索引解耦：索引可以没有（模块单独拷出去就没有），骨架 clone 用来做套件比对与骨架自身判定。
# 求解只在 Resolve-SkelRoot 一处（第 20 段与本段共用）：同仓向上 → $env:MODULE_SKELETON → 固定 clone 候选。
if ($null -eq $repoRoot) { $repoRoot = Resolve-SkelRoot -Start $Root }
# 注意：回退到的骨架 clone 只用于套件比对与骨架自身判定，不许顶替本模块的索引——索引只认从 $Root 向上搜到的那个。
if ($null -eq $idxPath) {
    Add-Result 'OK' '未找到 大纲.md（模块单独拷出去时正常），跳过单一真源对账'
} else {
    $idxText = [IO.File]::ReadAllText($idxPath, [Text.Encoding]::UTF8)

    # ① 索引复述了套件号：数字是副本，必然与脚本首行脱节
    $dupSuite = [regex]::Matches($idxText, '#\s*suite\s*:?\s*\d+')
    if ($dupSuite.Count -gt 0) {
        Add-Result 'FAIL' ('大纲.md 复述了套件号（' + (($dupSuite | ForEach-Object { $_.Value }) -join '、') + '）：数字只许存在脚本首行，索引只能写"见脚本首行"')
    } else {
        Add-Result 'OK' '索引未复述套件号（套件号只有脚本首行一处）'
    }

    # ② 仓库根的 .md 没进索引：新加文档最容易漏的就是这一处
    $missMd = New-Object System.Collections.Generic.List[string]
    foreach ($mf in (Get-ChildItem -LiteralPath $repoRoot -File -Filter *.md -ErrorAction SilentlyContinue)) {
        if ($mf.Name -eq '大纲.md') { continue }
        if ($idxText -notmatch [regex]::Escape($mf.Name)) { $missMd.Add($mf.Name) }
    }
    if ($missMd.Count -gt 0) {
        Add-Result 'WARN' ('仓库根这些 .md 没在大纲.md 里出现：' + (($missMd | Sort-Object) -join '、') + '（新文件要进索引）')
    } else {
        Add-Result 'OK' '仓库根的 .md 都已进索引'
    }

    # ③ 同名目录套同名目录：把 X 拷进已存在的 X 里就会多一层，打包会原样带上手机
    #    扫两处：被检模块根 + 仓库根。只扫模块根会漏——真事出在仓库根 modules\autoegress 下
    $nestHit = New-Object System.Collections.Generic.List[string]
    $scanRoots = @($Root)
    if ($repoRoot -and ($repoRoot.TrimEnd('\') -ne $Root.TrimEnd('\'))) { $scanRoots += $repoRoot }
    foreach ($sr in $scanRoots) {
        foreach ($dir in (Get-ChildItem -LiteralPath $sr -Recurse -Directory -Force -ErrorAction SilentlyContinue)) {
            if ($dir.FullName -match '\\\.git\\|\\dist\\|\\deps\\|\\node_modules\\|\\\.tmp_') { continue }
            if (Test-Path -LiteralPath (Join-Path $dir.FullName $dir.Name) -PathType Container) {
                $nestHit.Add($dir.FullName.Substring($sr.Length + 1).Replace('\', '/') + '/' + $dir.Name)
            }
        }
    }
    if ($nestHit.Count -gt 0) {
        Add-Result 'FAIL' ('出现同名目录套同名目录（Copy-Item 拷进已存在目录的后果，打包会带上）: ' + (($nestHit | Sort-Object -Unique) -join '、'))
    } else {
        Add-Result 'OK' '目录没有同名套层'
    }

    # ④ 变更记录：日期必须严格递减（同一天只留一段），单行不许太长
    $clPath = Join-Path $repoRoot 'CHANGELOG.md'
    if (-not (Test-Path -LiteralPath $clPath)) {
        Add-Result 'OK' '未找到 CHANGELOG.md，跳过变更记录对账'
    } else {
        $cl = @(Get-Content -LiteralPath $clPath -Encoding UTF8)
        $dates = @()
        foreach ($l in $cl) { if ($l -match '^##\s+(\d{4}-\d{2}-\d{2})') { $dates += $Matches[1] } }
        $badOrder = New-Object System.Collections.Generic.List[string]
        for ($k = 1; $k -lt $dates.Count; $k++) {
            if ([string]::CompareOrdinal($dates[$k], $dates[$k - 1]) -ge 0) {
                $badOrder.Add(('{0} → {1}' -f $dates[$k - 1], $dates[$k]))
            }
        }
        if ($badOrder.Count -gt 0) {
            Add-Result 'FAIL' ('变更记录日期没有严格倒序（同一天也不许两段）: ' + (($badOrder | Sort-Object -Unique) -join '、'))
        } else {
            Add-Result 'OK' ('变更记录日期倒序、无重复段（共 ' + $dates.Count + ' 天）')
        }
        $longLines = New-Object System.Collections.Generic.List[string]
        $ln = 0
        foreach ($l in $cl) { $ln++; if ($l.Length -gt 300) { $longLines.Add("第 $ln 行 $($l.Length) 字符") } }
        if ($longLines.Count -gt 0) {
            Add-Result 'WARN' ('变更记录有超长单行（一条记录应分条写）: ' + (($longLines | Select-Object -First 5) -join '、'))
        } else {
            Add-Result 'OK' '变更记录没有超长单行'
        }
    }

    # ⑤ 仓库里只放仓库内容：不进版本控制的东西，一律不许留在仓库目录
    #    两类：未被跟踪且未被忽略的散落物；临时产物命名（.tmp_* / *.bak / *.orig / *~，即使被忽略也算）
    if (-not (Test-Path -LiteralPath (Join-Path $repoRoot '.git')) -or -not (Get-Command git -ErrorAction SilentlyContinue)) {
        Add-Result 'OK' '不在 git 仓库内或缺 git，跳过"只放仓库内容"检查'
    } else {
        $stray = New-Object System.Collections.Generic.List[string]
        foreach ($t in (Get-ChildItem -LiteralPath $repoRoot -Force -ErrorAction SilentlyContinue)) {
            if ($t.Name -eq '.git') { continue }
            if ($t.Name -match '^\.tmp_|\.bak$|\.orig$|~$') { $stray.Add($t.Name + '（临时产物命名）') }
        }
        foreach ($l in (& git -C $repoRoot status --porcelain --untracked-files=all 2>$null)) {
            if ($l -match '^\?\?\s+(.+)$') {
                $nm = $Matches[1].Trim('"')
                if ($stray -notcontains $nm) { $stray.Add($nm + '（未跟踪也未忽略）') }
            }
        }
        if ($stray.Count -gt 0) {
            Add-Result 'FAIL' ('仓库目录里有不属于仓库的内容，直接删或挪到仓库外: ' + (($stray | Select-Object -First 5) -join '、'))
        } else {
            Add-Result 'OK' '仓库里只有仓库内容（无散落物、无临时产物）'
        }
    }

    # ⑥ 检测段不许空等周期：等一个周期说明"没抓到"，应直接触发一次代码路径再验
    #    Start-Sleep 只允许小值（<2 秒，用于落盘/刷缓冲）；2 秒以上一律视为空等
    $sleepHit = New-Object System.Collections.Generic.List[string]
    foreach ($sf in (Get-ChildItem -LiteralPath $Root -Recurse -File -Filter *.ps1 -ErrorAction SilentlyContinue)) {
        $ln2 = 0
        foreach ($l in (Get-Content -LiteralPath $sf.FullName -Encoding UTF8)) {
            $ln2++
            if ($l -match 'Start-Sleep(?:\s+-Seconds|\s+-s)?\s+(\d+)' -and [int]$Matches[1] -ge 2) {
                $sleepHit.Add(($sf.Name + ':' + $ln2))
            } elseif ($l -match 'Start-Sleep\s+-MilliSeconds\s+(\d+)' -and [int]$Matches[1] -ge 2000) {
                $sleepHit.Add(($sf.Name + ':' + $ln2))
            } elseif ($l -match 'Start-Sleep\s+-(Seconds|MilliSeconds)\s+\$') {
                Add-Result 'WARN' ($sf.Name + ':' + $ln2 + ' 的 Start-Sleep 时长是变量，静态判不了，改用固定小值或直接触发一次')
            }
        }
    }
    if ($sleepHit.Count -gt 0) {
        Add-Result 'FAIL' ('检测段在空等周期（应改为直接触发一次代码路径再验）: ' + (($sleepHit | Select-Object -First 5) -join '、'))
    } else {
        Add-Result 'OK' '检测段没有 2 秒以上的空等'
    }

}

# ⑦ 模块的检测套件落后于骨架：落后就意味着新判据没进这个模块，等于那段规范对它不存在
$myCheck = Join-Path $Root 'tools\check.ps1'
$skCheck = $null
if ($repoRoot) { $skCheck = Join-Path $repoRoot '模块基线\tools\check.ps1' }
if (-not ($skCheck -and (Test-Path -LiteralPath $skCheck))) {
    if (Test-Path -LiteralPath $myCheck) {
        Add-Result 'WARN' '找不到骨架 clone，套件比对做不了（设 $env:MODULE_SKELETON 指向骨架目录）：本模块有可能漏了新判据'
    }
} elseif ((Test-Path -LiteralPath $myCheck) -and
    ((Resolve-Path -LiteralPath $myCheck).Path -ne (Resolve-Path -LiteralPath $skCheck).Path)) {
    $skN = 0
    $myN = 0
    $m1 = Select-String -LiteralPath $skCheck -Pattern '^# suite:\s*(\d+)' | Select-Object -First 1
    if ($m1) { $skN = [int]$m1.Matches[0].Groups[1].Value }
    $m2 = Select-String -LiteralPath $myCheck -Pattern '^# suite:\s*(\d+)' | Select-Object -First 1
    if ($m2) { $myN = [int]$m2.Matches[0].Groups[1].Value }
    if ($myN -lt $skN) {
        # 落后判失败而不是警告：套件落后等于新判据没进这个模块，那段规范对它就等于不存在。
        # 警告可以一直挂着不动，"及时更新"就落不了地；这里有一键修复路径（sync-to-module.ps1），
        # 红是可解的，不是无解的红。
        Add-Result 'FAIL' ("检测套件落后于骨架（模块 $myN / 骨架 $skN）：新判据没进这个模块，本次改动内就要同步，不许攒着；用 tools\sync-to-module.ps1 同步")
    } elseif ($myN -gt $skN) {
        Add-Result 'WARN' ("检测套件比骨架还新（模块 $myN / 骨架 $skN）：该把改动回抬骨架了")
    } else {
        # 按规范化文本比对，不按字节：sync-to-module 把目标写成 CRLF+BOM（.ps1 约定），
        # 骨架源是 LF 无 BOM，比字节会永远报「内容不同」，把真缺陷淹在噪声里。
        $normTx = {
            param($p)
            $s = [IO.File]::ReadAllText($p)
            $s = $s.TrimStart([char]0xFEFF)
            ($s -replace "`r`n", "`n").TrimEnd()
        }
        $sameHash = (& $normTx $skCheck) -eq (& $normTx $myCheck)
        if ($sameHash) {
            Add-Result 'OK' "检测套件与骨架同步（$myN，内容一致）"
        } else {
            Add-Result 'WARN' "套件号相同（$myN），但 check.ps1 内容与骨架不同：模块那份被改过，新判据没进来；用 tools\sync-to-module.ps1 覆盖，私有判据放 check.local.ps1"
        }
    }
}

# ⑧ 升了 5 个版本还没上传仓库：提醒不能靠人记，得有个数
#    基线写在模块目录的 .upload-baseline（上次上传时的 versionCode），由 tools\mark-uploaded.ps1 写入。
$mp = Join-Path $Root 'module.prop'
$isSkel = $false
if ($repoRoot) { $isSkel = ($Root.TrimEnd('\') -eq (Join-Path $repoRoot '模块基线').TrimEnd('\')) }
if ($isSkel) {
    Add-Result 'OK' '骨架自身不做上传提醒（它随仓库一起传，版本不递增）'
} elseif (Test-Path -LiteralPath $mp) {
    $curCode = 0
    $mc = Select-String -LiteralPath $mp -Pattern '^\s*versionCode\s*=\s*(\d+)' | Select-Object -First 1
    if ($mc) { $curCode = [int]$mc.Matches[0].Groups[1].Value }
    $blf = Join-Path $Root '.upload-baseline'
    if ($curCode -le 0) {
        Add-Result 'OK' '没有 versionCode，跳过上传提醒'
    } elseif (-not (Test-Path -LiteralPath $blf)) {
        Add-Result 'WARN' ("没有上传基线（当前 versionCode $curCode）：跑一次 tools\mark-uploaded.ps1 记下起点，之后每升 5 个版本会提醒上传")
    } else {
        $base = 0
        $bt = (Get-Content -LiteralPath $blf -Raw).Trim()
        if ($bt -match '^\d+$') { $base = [int]$bt }
        $gap = $curCode - $base
        if ($base -le 0) {
            Add-Result 'WARN' '上传基线文件内容不是数字，重跑 tools\mark-uploaded.ps1'
        } elseif ($gap -ge 5) {
            # 闸门：本次检查还有未清 FAIL，就不催上传。到点不是把有缺陷的版本推上去的理由，
            # 先清完缺陷，满 5 版本的提醒才生效（见 执行者约束.md §11、发布规范红线）。
            if ($script:fail -gt 0) {
                Add-Result 'OK' ("已升 $gap 个版本未上传，但本次检查有 $script:fail 项 FAIL，上传提醒压下：先清完缺陷再谈推仓库")
            } else {
                Add-Result 'WARN' ("已升 $gap 个版本未上传仓库（基线 $base → 当前 $curCode）：该把模块推上去了；推完跑 tools\mark-uploaded.ps1 记新基线")
            }
        } elseif ($gap -lt 0) {
            Add-Result 'WARN' ("当前 versionCode $curCode 低于上传基线 $base：版本回退了，确认基线是否该重记")
        } else {
            Add-Result 'OK' ("距上次上传升了 $gap 个版本（基线 $base → 当前 $curCode，满 5 个提醒）")
        }
    }
}

# 22) 零引用与死代码（R26）
#     死在仓库里的东西比死代码更贵：它不进包，永远不会报错，只会一直骗人。
#     已出过的事：tools\diag_net.sh ~ diag_net5.sh 五个诊断脚本零引用；
#     guard.sh 的 core_port_ok 被 core_alive 取代后仍留在代码里；
#     common\functions.sh 的 prop_process 是 Magisk 模板遗留；dns-filter 的 stop_mosdns 无人调用。
#     ① 文件级：生命周期入口与套件入口之外，.sh/.ps1 在全模块（.sh/.ps1/.md/.json/.prop/.txt）
#        出现 0 次即 FAIL。tools\ 不因"不进包"而豁免——仓库只放仓库内容。
#     ② 函数级：`name() {` 有定义、全模块只有定义处一次命中即 WARN
#        （shell 可以 eval / source / 变量拼名，静态判死会误伤，所以不判 FAIL）。
$lifecycleNames = @('service.sh', 'post-fs-data.sh', 'boot-completed.sh', 'customize.sh', 'uninstall.sh', 'action.sh', 'verify.sh', 'build.ps1', 'check.ps1', 'check.local.ps1')
# 手动入口：靠人敲的脚本没有调用点，按名字登记，否则会被误判成死代码。
# 只许登记人直接执行的工具，业务逻辑脚本不许往这里加。
$manualEntry = @('install.ps1', 'deploy.ps1', 'restart.ps1', 'mark-uploaded.ps1', 'release-check.ps1', 'run-3x.ps1', 'selftest-check.ps1', 'sync-to-module.ps1', 'verify-upload.ps1')
$lifecycleNames = @($lifecycleNames + $manualEntry)
# -LiteralPath 下 -Include 不生效（通配过滤只作用于 -Path），扩展名必须在 Where-Object 里判，
# 否则非代码文件（.md/.txt/.json/...）会被一起纳进死代码扫描，把人读文档误判成零引用。
$codeExt = @('.sh', '.ps1')
$textExt = @('.sh', '.ps1', '.md', '.json', '.prop', '.txt')
$codeFiles = @(Get-ChildItem -LiteralPath $Root -Recurse -File -ErrorAction SilentlyContinue |
    Where-Object { $codeExt -contains $_.Extension.ToLower() -and $_.FullName -notmatch '\\dist\\|\\\.git\\' })
$textFiles = @(Get-ChildItem -LiteralPath $Root -Recurse -File -ErrorAction SilentlyContinue |
    Where-Object { $textExt -contains $_.Extension.ToLower() -and $_.FullName -notmatch '\\dist\\|\\\.git\\' })
$corpus = @{}
foreach ($f in $textFiles) { $corpus[$f.FullName] = [IO.File]::ReadAllText($f.FullName) }
$deadFiles = 0
foreach ($f in $codeFiles) {
    if ($lifecycleNames -contains $f.Name) { continue }
    $hit = 0
    foreach ($k in $corpus.Keys) {
        if ($k -eq $f.FullName) { continue }
        if ($corpus[$k] -match [regex]::Escape($f.Name)) { $hit++ }
    }
    if ($hit -eq 0) {
        $deadFiles++
        Add-Result 'FAIL' ("零引用文件（死代码）: " + $f.FullName.Substring($Root.Length + 1) + "；要么删掉，要么让入口真的用起来")
    }
}
if ($deadFiles -eq 0) { Add-Result 'OK' '无零引用文件：每个 .sh/.ps1 都被别处引用' }

$shFiles = @($codeFiles | Where-Object { $_.Extension -eq '.sh' })
$shCorpus = ($shFiles | ForEach-Object { $corpus[$_.FullName] }) -join "`n"
$defs = @{}
foreach ($f in $shFiles) {
    $body = $corpus[$f.FullName]
    if ([string]::IsNullOrWhiteSpace($body)) { continue }
    foreach ($m in [regex]::Matches($body, '(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(\)\s*\{')) {
        $n = $m.Groups[1].Value
        if (-not $defs.ContainsKey($n)) { $defs[$n] = $f.Name }
    }
}
$deadFns = 0
foreach ($n in $defs.Keys) {
    $c = ([regex]::Matches($shCorpus, '(?<![A-Za-z0-9_])' + [regex]::Escape($n) + '(?![A-Za-z0-9_])')).Count
    if ($c -le 1) {
        $deadFns++
        Add-Result 'WARN' ("疑似死函数: $n（定义于 " + $defs[$n] + "），全模块只有定义处一处命中；确认没被 eval/source 动态调用就删掉")
    }
}
if ($deadFns -eq 0) { Add-Result 'OK' ("函数对账通过：" + $defs.Count + " 个定义都有调用点") }

# 23) shell 语法（R27）
#     sh -n 只解析不执行。语法错误的现场是"模块装上了但不启动"，排查代价最高。
#     解释器优先级：本机 Git 的 sh → PATH 里的 sh → 都没有就 WARN 跳过（不许静默通过）。
# Git for Windows 不一定装在 C:\Program Files\Git：先问 git 自己装在哪，再顺着它找 sh。
# 写死路径的第一版在真机上就是"没装 Git"，把整项静默跳过了。
$shExe = $null
$gitCmd = Get-Command git -ErrorAction SilentlyContinue
if ($gitCmd) {
    $gd = Split-Path -Parent $gitCmd.Source
    $gu = Split-Path -Parent $gd
    foreach ($cand in @((Join-Path $gd 'sh.exe'), (Join-Path $gu 'bin\sh.exe'), (Join-Path $gu 'usr\bin\sh.exe'))) {
        if (Test-Path -LiteralPath $cand) { $shExe = $cand; break }
    }
}
if (-not $shExe) {
    foreach ($cand in @('C:\Program Files\Git\bin\sh.exe', 'C:\Program Files\Git\usr\bin\sh.exe', 'C:\Program Files (x86)\Git\bin\sh.exe')) {
        if (Test-Path -LiteralPath $cand) { $shExe = $cand; break }
    }
}
# Git for Windows 装在非默认盘时 PATH 与 Program Files 都不命中（本机就是 D:\实用软件\Git），
# 安装器把真实路径写在注册表 InstallPath 里，这一路比猜路径可靠。
if (-not $shExe) {
    foreach ($regKey in @('HKLM:\SOFTWARE\GitForWindows', 'HKLM:\SOFTWARE\WOW6432Node\GitForWindows', 'HKCU:\SOFTWARE\GitForWindows')) {
        $instPath = $null
        try { $instPath = (Get-ItemProperty -LiteralPath $regKey -ErrorAction Stop).InstallPath } catch { $instPath = $null }
        if ([string]::IsNullOrWhiteSpace($instPath)) { continue }
        foreach ($cand in @((Join-Path $instPath 'bin\sh.exe'), (Join-Path $instPath 'usr\bin\sh.exe'))) {
            if (Test-Path -LiteralPath $cand) { $shExe = $cand; break }
        }
        if ($shExe) { break }
    }
}
if (-not $shExe) { $g2 = Get-Command sh -ErrorAction SilentlyContinue; if ($g2) { $shExe = $g2.Source } }
if (-not $shExe) {
    Add-Result 'WARN' '本机没有 sh（未装 Git for Windows），跳过 shell 语法检查：这一项必须补上，语法错误装到手机上才暴露'
} else {
    $badSyn = 0
    foreach ($f in $shFiles) {
        $r = & $shExe -n $f.FullName 2>&1
        if ($LASTEXITCODE -ne 0) {
            $badSyn++
            $first = (@($r | Where-Object { "$_" -match '\S' }) | Select-Object -First 1)
            Add-Result 'FAIL' ("shell 语法错误: " + $f.FullName.Substring($Root.Length + 1) + " → " + "$first")
        }
    }
    if ($badSyn -eq 0) { Add-Result 'OK' ("shell 语法通过：" + $shFiles.Count + " 个 .sh 全部 sh -n 无错") }
}
# 23b) bashism 黑名单（R27 补充）：sh -n 走 Git bash，拦不住 bash 专属语法；
#      mksh / busybox ash 不支持的写法列黑名单，命中点名文件与行号。
#      只收"换了解释器就跑不动"的项；数组下标、local、$(( )) 这类 mksh 支持的不拦。
$bashismRules = @(
    @{ Re = '(?<![=!<>])==(?![=])'; Desc = 'bash 相等比较 ==（POSIX sh 用 =）' },
    @{ Re = '^\s*function\s+[a-zA-Z_]'; Desc = 'function 关键字声明（sh 用 名字() { }）' },
    @{ Re = '<<<'; Desc = 'here-string <<<（mksh 不支持）' },
    @{ Re = '\b(mapfile|readarray)\b'; Desc = 'mapfile/readarray（bash 数组读入）' },
    @{ Re = '\bdeclare\s+-A'; Desc = 'declare -A 关联数组（mksh 不支持）' },
    @{ Re = '(^|\s)source\s+\S'; Desc = 'source 关键字（sh 用 . 点命令）' },
    @{ Re = '\becho\s+-e\b'; Desc = 'echo -e（mksh/ash 行为不一致）' },
    @{ Re = '\s&>'; Desc = '&> 合并重定向（sh 用 >file 2>&1）' }
)
# 屏蔽引号程序体与字符串：awk 程序多在单引号内且常跨行（awk 的 == / function 是合法
# 语法，不是 shell bashism），标记串里的 <<< 在双引号内也不是 here-string。按引号状态机
# 逐字符扫描、状态跨行延续，引号内替换成等长空格后再跑黑名单；引号外的 shell 比较符/
# 关键字原样保留，真 bashism 仍能命中。
function Mask-Quoted([string[]]$lines) {
    $inS = $false; $inD = $false
    $masked = New-Object System.Collections.Generic.List[string]
    foreach ($line in $lines) {
        if ($line -match '^\s*#') { $masked.Add($line); continue }
        $sb = New-Object System.Text.StringBuilder $line.Length
        for ($c = 0; $c -lt $line.Length; $c++) {
            $ch = $line[$c]
            if ($inS) {
                if ($ch -eq "'") { $inS = $false }
                [void]$sb.Append(' ')
            } elseif ($inD) {
                if ($ch -eq '\') { [void]$sb.Append(' '); if ($c + 1 -lt $line.Length) { $c++; [void]$sb.Append(' ') } }
                elseif ($ch -eq '"') { $inD = $false; [void]$sb.Append(' ') }
                else { [void]$sb.Append(' ') }
            } else {
                if ($ch -eq "'") { $inS = $true; [void]$sb.Append(' ') }
                elseif ($ch -eq '"') { $inD = $true; [void]$sb.Append(' ') }
                else { [void]$sb.Append($ch) }
            }
        }
        $masked.Add($sb.ToString())
    }
    return $masked
}
$bashBad = 0
foreach ($f in $shFiles) {
    $blines = [IO.File]::ReadAllLines($f.FullName)
    $maskLines = Mask-Quoted $blines
    for ($bi = 0; $bi -lt $blines.Count; $bi++) {
        if ($blines[$bi] -match '^\s*#') { continue }
        $mask = $maskLines[$bi]
        foreach ($rule in $bashismRules) {
            if ($mask -match $rule.Re) {
                $bashBad++
                Add-Result 'FAIL' ("shell 方言不兼容: " + $f.FullName.Substring($Root.Length + 1) + ':' + ($bi + 1) + " → " + $rule.Desc)
            }
        }
    }
}
if ($bashBad -eq 0) { Add-Result 'OK' 'shell 方言扫描通过：未发现 mksh/ash 不支持的 bashism' }

# 24) 单实例与资源看护（R28）
#     双实例是隐形的：两个进程都活着，抢同一个端口/锁文件，现象是随机不可用。
#     已出过：加速器 dnsfilter 两个实例相隔 5 秒启动，白名单从此不生效。
#     ① 派生常驻进程（nohup / setsid / 后台 &）的模块必须有二选一：
#        目录锁（mkdir 抢锁 / flock）或 argv 身份校验（读 /proc/<pid>/cmdline 比对）；二者皆无判 FAIL。
#     ② 派生了常驻进程但没有内存看护（VmRSS / RSS）判 WARN：不会立刻坏，但会慢慢拖死设备。
$spawnPat = '(?m)nohup\s|setsid\s|start-stop-daemon|&\s*$'
$lockPat = 'mkdir\s+[^\n]*lock|flock|exec\s+9>|set\s+-C|lockd'
$identPat = '/proc/[^\n]*cmdline|is_guard|\bargv\b'
$rssPat = 'VmRSS|RSS|rss'
$shAll = ''
foreach ($f in $shFiles) { $shAll += $corpus[$f.FullName] + "`n" }
$spawns = [bool]($shAll -match $spawnPat)
if (-not $spawns) {
    Add-Result 'OK' '未派生常驻进程（纯安装期模块），单实例与资源看护不适用'
} else {
    $hasLock = [bool]($shAll -match $lockPat)
    $hasIdent = [bool]($shAll -match $identPat)
    if ($hasLock -or $hasIdent) {
        $how = @()
        if ($hasLock) { $how += '目录锁' }
        if ($hasIdent) { $how += 'argv 身份校验' }
        Add-Result 'OK' ('常驻进程有单实例保护：' + ($how -join ' + '))
    } else {
        Add-Result 'FAIL' '派生了常驻进程，却既没有目录锁也没有 argv 身份校验：重复启动会产生双实例，抢端口/抢锁后表现为随机不可用'
    }
    if ($shAll -match $rssPat) {
        Add-Result 'OK' '有内存看护代码（VmRSS / RSS）'
    } else {
        Add-Result 'WARN' '派生了常驻进程，但没有内存看护（VmRSS / RSS）：内核跑飞时没人拉回来（mosdns 曾涨到 7.45 GB 拖死设备）'
    }
}

# 25) IPv4 / IPv6 双栈对账 + 卸载残留（R29）
#     ① 流量类模块必须两栈一起处理——v4 与 v6 是两条独立的路，只接管一条，另一条的流量就
#        绕过分流直连出去，现象是"加速了但没完全加速""部分站点能开、部分打不开"，最难判断。
#        判据看两栈是否成对，不看有没有提过 v6；只处理一边即 FAIL（见下方四分支）。
#        不看网络的清理类模块（例如缓存清理），两栈流量根本不经过它，要求它写 v4/v6 是凑数。
#     ② 运行数据在 /data/adb/<id>/ 或 /data/adb/<固定名>/，卸载模块目录不会带走它，uninstall.sh 必须清掉。
$propPath = Join-Path $Root 'module.prop'
$mid = ''
if (Test-Path -LiteralPath $propPath) {
    foreach ($ln in Get-Content -LiteralPath $propPath) { if ($ln -match '^id=(.+)$') { $mid = $Matches[1].Trim() } }
}
$netPat = '(?i)iptables|ip6tables|ip\s+rule|ip\s+route|dnsmasq|mosdns|resolv\.conf|/proc/sys/net|sing-box|mihomo|clash'
# 族别证据只在代码里找，注释不算：整行 # 注释、行内空白后的 # 都先剥掉。
# 出过：脚本里留一句「不再按内核有无 ip6tables nat 表排除 v6」的说明，就让实际靠 hosts 写 ::1
# 接管的模块被判成「两栈成对」——判据读的是文字，不是接管动作。
$shCode = (($shAll -split "`r?`n") | ForEach-Object {
    $t = $_ -replace '^\s*#.*$', ''
    $k = $t.IndexOf(' #')
    if ($k -ge 0) { $t = $t.Substring(0, $k) }
    $t
}) -join "`n"
$carriesNet = [bool]($shCode -match $netPat)
# 双栈对账：不认"提过 v6 就算"，认两栈是否成对。
# (?<![0-9a-z])iptables 是为了把 ip6tables 排除出 v4 证据——ip6tables 里含 "iptables" 子串，
# 不排除的话一条 v6 规则就能同时冒充 v4 已处理。
$v4Fw = [bool]($shCode -match '(?i)(?<![0-9a-z])iptables|inet4|\bip\s+-4\s')
# v6 证据只认真实接管形态：ip6tables / inet6 / 关 v6 / ip -6 / 把流量导到 ::1 回环。
# hosts 写 ::1 + 反代监听 ::1 是反射代模块的 v6 接管方式，必须认；宽泛的 "ipv6" 不能认——
# 注释、变量名、文档里到处都有，认它等于没判。
$v6Fw = [bool]($shCode -match '(?i)ip6tables|inet6|disable_ipv6|ENABLE_V6|\bip\s+-6\s|(?<![0-9a-fA-F:])::1(?![0-9a-fA-F:])')
# 不带族参数的 `ip rule` / `ip route` 本身就同时作用于两栈，算两栈都覆盖，不判缺口。
$agnostic = [bool]($shCode -match '(?i)\bip\s+(rule|route)\b')
# sing-box / mihomo / clash 走 TUN 接管时默认吃两栈；只在同时出现 tun 时才认，避免空口放行。
$tunAll = [bool]($shCode -match '(?is)(sing-box|mihomo|clash).{0,400}?tun')
# "如果可以"的出口：上游工具或设备确实不支持 v6 时，显式声明即可，不当缺陷。
# 沉默不处理才算缺陷——沉默的后果是 v6 流量悄悄绕过去，谁也不知道。
# 豁免是范围声明、不是接管证据，允许写在注释里，所以匹配原始文本 $shAll；
# 族别证据（$v4Fw / $v6Fw / $agnostic / $tunAll）仍只认剥离注释后的代码。
$exemptV6 = [bool]($shAll -match '(?i)仅\s*ipv4|只(?:支持|处理)\s*ipv4|ipv4[\s-]*only|不支持\s*ipv6|无\s*ipv6|v6[_\s-]?unsupported')
if (-not $carriesNet) {
    if ($spawns) {
        Add-Result 'OK' '有常驻进程但不改防火墙/路由/DNS，不承载网络流量，IPv4/IPv6 双栈不适用'
    } else {
        Add-Result 'OK' '纯安装期模块，不承载流量，IPv4/IPv6 双栈不适用'
    }
} elseif ($v4Fw -and ($v6Fw -or $agnostic -or $tunAll)) {
    Add-Result 'OK' 'IPv4 与 IPv6 成对接管（v4/v6 规则都在，双栈不缺口）'
} elseif ($v4Fw -and $exemptV6) {
    Add-Result 'OK' '只接管 IPv4，但已显式声明上游不支持 IPv6：符合"可以才做"，不算缺口'
} elseif ($v4Fw) {
    Add-Result 'FAIL' '这是处理流量的模块，却对 IPv6 没有任何处置：没有 ip6tables / ip -6 / inet6 接管，也没显式关闭 v6、没声明上游不支持——v6 流量会静悄悄绕过分流'
} elseif ($v6Fw) {
    Add-Result 'FAIL' '只处理了 IPv6：没有任何 IPv4 动作（iptables / ip -4 / inet4），v4 主流量反而没被接管'
} else {
    Add-Result 'FAIL' '承载网络流量但两栈都没接管：既无 IPv4 规则也无 IPv6 规则，流量根本没经过模块'
}
$uni = Join-Path $Root 'uninstall.sh'
if (-not (Test-Path -LiteralPath $uni)) {
    Add-Result 'FAIL' '缺少 uninstall.sh：/data/adb/<id>/ 下的运行数据卸载后不会被清理，会一直留在设备上'
} else {
    $ut = [IO.File]::ReadAllText($uni)
    if ($ut -match '(?m)^\s*(?!#)[^\n]*\brm\s+-rf?\s+[^\n]*(?:/data/adb/(?!modules\b)|\$(?:DATA|DATA_DIR|MOD_DATA)\b)') {
        Add-Result 'OK' 'uninstall.sh 会清理运行数据（/data/adb/ 下的模块数据目录）'
    } else {
        Add-Result 'FAIL' 'uninstall.sh 没清 /data/adb/ 下模块数据目录：卸载后运行数据残留，零残留口径下不接受'
    }
    # 带 boot-completed.sh 时 MMT 会把它复制进 /data/adb/service.d/；卸载脚本必须按 id
    # 回收，否则旧脚本脱离模块目录，升级和卸载都带不走，每次开机仍被拉起。
    $hasBoot = Test-Path -LiteralPath (Join-Path $Root 'boot-completed.sh')
    if ($hasBoot -and -not [bool]($ut -match 'service\.d')) {
        Add-Result 'FAIL' '带 boot-completed.sh（会被复制进 service.d）但 uninstall.sh 没回收 service.d 脚本：卸载后旧脚本每次开机仍被拉起'
    }
    # 安装侧释放到 /data/local/tmp 的临时文件，卸载必须清；否则残留。
    $tmpRel = @()
    foreach ($f in $scanSh) {
        foreach ($line in (Get-Content -LiteralPath $f.FullName -Encoding UTF8)) {
            $code = $line -replace '^\s*#.*$', '' -replace '\s+#.*$', ''
            if ($code -match '/data/local/tmp') { $tmpRel += $f.Name }
        }
    }
    $tmpRel = @($tmpRel | Sort-Object -Unique)
    if ($tmpRel.Count -gt 0 -and -not [bool]($ut -match '/data/local/tmp')) {
        Add-Result 'FAIL' ('安装侧往 /data/local/tmp 释放文件（' + ($tmpRel -join '、') + '），uninstall.sh 没清：卸载后临时文件残留')
    }
}

# 26) 检测套件自检（R30）
#     判据本身也会坏：改一行正则，原来能抓的东西就抓不到，而且不会有任何报错。
#     R21~R29 每条都用手工探针验过（假套层、假 Start-Sleep、假 .tmp_、假零引用文件），
#     这些探针必须固化成脚本，否则下次改判据等于没有回归。
$selfTest = $null
$d4 = Get-Item -LiteralPath $Root
for ($i = 0; $i -lt 4 -and $null -ne $d4; $i++) {
    $cand2 = Join-Path $d4.FullName 'tools\selftest-check.ps1'
    if (Test-Path -LiteralPath $cand2) { $selfTest = $cand2; break }
    $d4 = $d4.Parent
}
if ($null -eq $selfTest) {
    Add-Result 'WARN' '没找到 tools\selftest-check.ps1（模块单独拷出去时正常）：判据没有反向回归，改判据前必须补回来'
} else {
    $stTxt = [IO.File]::ReadAllText($selfTest)
    # 模块侧允许两种形态：①自带探针；②薄包装转发骨架那份（把 -Check 指向本模块 check.ps1）。
    # 转发形态下探针只存在于骨架里，模块文本本来就不含这些词——按模块文本判覆盖面必然误报，
    # 所以转发形态改判骨架那份（骨架根已在第 7 段解出 $repoRoot，与 ⑦ 段同一套求解）。
    $isForwarder = ($stTxt -match 'selftest-check\.ps1' -and $stTxt -match '\-Check\b')
    $probeTxt = $stTxt
    $probeWho = '模块'
    if ($isForwarder) {
        $probeTxt = $null
        if ($repoRoot) {
            $skelSelfPath = Join-Path $repoRoot 'tools\selftest-check.ps1'
            if (Test-Path -LiteralPath $skelSelfPath) {
                $probeTxt = [IO.File]::ReadAllText($skelSelfPath)
                $probeWho = '骨架'
            }
        }
        if ($null -eq $probeTxt) {
            Add-Result 'WARN' 'selftest-check.ps1 是转发器，但找不到骨架那份，覆盖面做不了（设 $env:MODULE_SKELETON 指向骨架目录）：本模块的反向回归无法自证'
        }
    }
    if ($null -ne $probeTxt) {
        $miss = @()
        foreach ($k in @('零引用', 'shell 语法', '单实例', 'IPv6', '卸载', '套层', '逆序', '.tmp_', 'Start-Sleep', '学习表', '两套并存', '跨模块', '编译入口', '方言', '世界可写', 'SELinux 上下文', '工具清单', '缺工具补齐能力', '仓库里躺着工具本体')) {
            if ($probeTxt -notmatch [regex]::Escape($k)) { $miss += $k }
        }
        if ($miss.Count -gt 0) {
            Add-Result 'WARN' ($probeWho + ' selftest-check.ps1 覆盖面不全，缺：' + ($miss -join '、') + '；判据改了但探针没跟上')
        } else {
            Add-Result 'OK' ($probeWho + ' selftest-check.ps1 覆盖面关键词齐全')
        }
    }
}
# 27) dist 包命名检查（R31）
#     认得出 -v<主>.<次>.<修>[-<versionCode>].zip 或封版名 -<主> 系最终[预览]版[-<versionCode>].zip
#     的包名；认不出就 FAIL，逼人改名或删掉，不设兼容分支。
#     封版名：version 字段已允许「<主> 系最终版」（见上文封版名规则），dist 命名必须同一口径，
#     否则封版包一出就被判 FAIL，两条规则自相矛盾。
#     尾部 -<versionCode> 是 build.ps1 的必带项（§18 历史留存）：封版名不含数字，只按 version
#     命名会让每次构建同名互相覆盖。这里两种形态都认，老包不必改名。
$distDir2 = Join-Path $Root 'dist'
if (Test-Path -LiteralPath $distDir2) {
    $odd2 = @(Get-ChildItem -LiteralPath $distDir2 -Filter *.zip -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notmatch '(-v\d+\.\d+\.\d+|-\d+\s*系最终(?:预览)?版)(-\d+)?\.zip$' })
    if ($odd2.Count -gt 0) {
        Add-Result 'FAIL' ("dist 里有认不出命名的 zip：" + (($odd2 | Select-Object -First 6 | ForEach-Object { $_.Name }) -join '、') + "；改成 <id>-v<主>.<次>.<修>-<versionCode>.zip 或 <id>-<主> 系最终[预览]版-<versionCode>.zip，或删掉")
    }
}

# 31) 权限与 SELinux（R33）
#     口径对照 topjohnwu/Magisk scripts/util_functions.sh 的 set_perm()：
#     属主属组 → chmod 权限位 → chcon 上下文（缺省 u:object_r:system_file:s0）。
#     本静态段只拦两类本地能判的：世界可写权限位、SELinux 上下文格式写错。
#     bin/ 下二进制有没有在 customize.sh 里 set_perm 0755，静态关联不准，留人工复核。
$permBad = 0
$ctxBad = 0
foreach ($f in $shFiles) {
    $plines = [IO.File]::ReadAllLines($f.FullName)
    for ($pi = 0; $pi -lt $plines.Count; $pi++) {
        if ($plines[$pi] -match '^\s*#') { continue }
        $p = $plines[$pi]
        # 世界可写：chmod 权限串末位（other）含写位（八进制 2）。变量权限放行，静态拿不到值。
        if ($p -match 'chmod\s+(?:-R\s+)?([0-7]{3,4})\b') {
            $perm = $Matches[1]
            $otherVal = [Convert]::ToInt32($perm.Substring($perm.Length - 1), 8)
            if (($otherVal -band 2) -ne 0) {
                $permBad++
                Add-Result 'FAIL' ("权限过宽（世界可写）: " + $f.FullName.Substring($Root.Length + 1) + ':' + ($pi + 1) + " → chmod $perm；other 位不许写，日志/配置按 0644/0600/0660 给")
            }
        }
        # SELinux 上下文字面量必须是 u:object_r:<label>:s0。变量传参（chcon "$_ctx"）放行。
        if ($p -match 'chcon\s' -and $p -match 'u:') {
            $ctx = [regex]::Match($p, 'u:object_r:[a-z0-9_]+:s0')
            if (-not $ctx.Success) {
                $ctxBad++
                Add-Result 'FAIL' ("SELinux 上下文格式错: " + $f.FullName.Substring($Root.Length + 1) + ':' + ($pi + 1) + " → 应为 u:object_r:<label>:s0（对照 Magisk util_functions.sh set_perm）")
            }
        }
    }
}
if ($permBad -eq 0) { Add-Result 'OK' '权限位扫描通过：未发现世界可写（other 写位）' }
if ($ctxBad -eq 0) { Add-Result 'OK' 'SELinux 上下文格式通过：字面量上下文均为 u:object_r:<label>:s0' }

# 29) 设备命令传递（R33）
#     adb shell 到设备要过四层：PowerShell → adb.exe 参数 → 设备 adb → sh → su。
#     命令里只要有引号、$、反引号、重定向、heredoc，必有一层把它吃掉，
#     表现是"打印了成功但脚本根本没跑"，不报错、不留痕，最难查。
#     唯一允许的形态：整段 sh 转 base64，再 echo <b64> | base64 -d | su -c sh；
#     超长命令（base64 > 24 KB）改成 push /data/local/tmp/<name>.sh 再执行。
$devPs = @(Get-ChildItem -LiteralPath $Root -Recurse -File -Filter *.ps1 -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -notmatch '\\dist\\|\\\.git\\' })
$devBad = 0
foreach ($f in $devPs) {
    # 判据自身与自检脚本里必然出现 shell 字样与变量，跳过，否则自己判自己
    if ($f.Name -in @('check.ps1','selftest-check.ps1')) { continue }
    $lns = [IO.File]::ReadAllText($f.FullName) -split "`n"
    for ($i = 0; $i -lt $lns.Count; $i++) {
        $ln = $lns[$i]
        if ($ln -match '^\s*#') { continue }
        if ($ln -notmatch '(?i)(?:adb(?:\.exe)?|\$adb|\$Adb|\$S)\s*(?:-s\s+\S+\s+)?(?:@[A-Za-z0-9_]+\s+)?shell') { continue }
        if ($ln -match 'which\s+base64') { continue }
        if ($ln -match 'base64\s+-d') { continue }
        if ($ln -match '/data/local/tmp/') { continue }
        $where = $f.FullName.Substring($Root.Length + 1) + ':' + ($i + 1)
        if ($ln -match "su\s+-c\s+['`"]") {
            $devBad++
            Add-Result 'FAIL' ('设备命令传递：' + $where + ' 用 adb shell 直接拼 su -c 字符串，引号会被某一层吃掉；改成 base64 通道（执行者约束 §19）')
        } elseif ($ln -match '[\$`]|\|\||&&|>>?|<<') {
            $devBad++
            Add-Result 'FAIL' ('设备命令传递：' + $where + ' adb shell 里带变量/重定向/管道，会被本地或设备层解析；改成 base64 通道（执行者约束 §19）')
        }
    }
}
if ($devBad -eq 0) { Add-Result 'OK' '设备命令统一走 base64 通道，没有引号/变量/重定向直传' }
# 30) 编译入口唯一（R32）
#     每个模块各有一套 build.ps1 是正常的（各线各管各的工具链），
#     但不许在第三处再长出手写打包：那样 AI 出包就绕开了 preflight、退出码和 SHA256，
#     失败时只能靠猜。这里只查三件：统一入口在不在、契约参数在不在、非 build 脚本有没有造包。
#     造包 ≠ 读包：deploy.ps1 用 OpenRead 校验已知 zip 属于读取，不算打包。
$entryPat = 'Compress-Archive|CreateEntryFromFile|ZipArchiveMode\]::(Create|Update)|::Open\([^)]*Update'
$repoRoot2 = $null
$d5 = Get-Item -LiteralPath $Root
for ($k = 0; $k -lt 4 -and $null -ne $d5; $k++) {
    if (Test-Path -LiteralPath (Join-Path $d5.FullName '发布规范.md')) { $repoRoot2 = $d5.FullName; break }
    $d5 = $d5.Parent
}
if ($null -eq $repoRoot2 -or -not (Test-Path -LiteralPath (Join-Path $repoRoot2 'tools'))) {
    Add-Result 'OK' '没找到仓库根 tools\（模块单独拷出去时正常），跳过编译入口对账'
} else {
    $entry = Join-Path $repoRoot2 'tools\build.ps1'
    if (-not (Test-Path -LiteralPath $entry)) {
        Add-Result 'FAIL' '仓库根缺 tools\build.ps1：编译没有统一入口，AI 只能自己拼工具链、自己猜成败（执行者约束 §20 / R32）'
    } else {
        $et = [IO.File]::ReadAllText($entry)
        $lack = @()
        if ($et -notmatch '\[switch\]\$Json') { $lack += '-Json' }
        if ($et -notmatch 'PreflightOnly') { $lack += '-PreflightOnly' }
        if ($et -notmatch 'exit \$overallExit') { $lack += '退出码' }
        if ($lack.Count -gt 0) {
            Add-Result 'FAIL' ('tools\build.ps1 契约不全，缺：' + ($lack -join ' / ') + '；AI 调不动它（执行者约束 §20）')
        } else {
            Add-Result 'OK' 'tools\build.ps1 在位，-PreflightOnly / -Json / 退出码契约齐全'
        }
        $hitPack = @()
        $cands = @(Get-ChildItem -LiteralPath $repoRoot2 -Recurse -File -Filter *.ps1 -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -notmatch '\\\.git\\|\\dist\\|\\build\\|\\out\\' -and $_.Name -notin @('build.ps1', 'build-apk.ps1', 'check.ps1', 'selftest-check.ps1') })
        foreach ($pf in $cands) {
            $plns = [IO.File]::ReadAllText($pf.FullName) -split "`n"
            for ($j = 0; $j -lt $plns.Count; $j++) {
                if ($plns[$j] -match '^\s*#') { continue }
                if ($plns[$j] -match 'OpenRead') { continue }
                if ($plns[$j] -match $entryPat) {
                    $hitPack += ($pf.FullName.Substring($repoRoot2.Length + 1) + ':' + ($j + 1))
                }
            }
        }
        if ($hitPack.Count -gt 0) {
            Add-Result 'FAIL' ('绕过统一入口手工打包：' + (($hitPack | Select-Object -First 5) -join '、') + '；出包只许走 build.ps1 或 tools\build.ps1（执行者约束 §20 / R32）')
        } else {
            Add-Result 'OK' '造包只在 build.ps1 里：其它脚本没有压缩写入，只有 build 脚本能出包'
        }
    }
}
# 32) 工具获取口径（R34）
#     工具先落本地再调用，本地缺才回源；回源的账本只有 tools\toolchain.manifest.json 一处。
#     这里查六件：清单在不在、字段全不全、url 是不是官方域名、sha256 是不是 64 位、
#     统一入口有没有 -FetchMissing、有没有第二套"下载 + 解压"的手；外加仓库里不许躺工具本体。
if ($null -eq $repoRoot2 -or -not (Test-Path -LiteralPath (Join-Path $repoRoot2 'tools'))) {
    Add-Result 'OK' '没找到仓库根 tools\（模块单独拷出去时正常），跳过工具获取对账'
} else {
    $mf2 = Join-Path $repoRoot2 'tools\toolchain.manifest.json'
    if (-not (Test-Path -LiteralPath $mf2)) {
        Add-Result 'FAIL' '仓库根缺 tools\toolchain.manifest.json：工具缺了没有回源账本，只能手工往目录里塞文件（执行者约束 §22 / R34）'
    } else {
        $bad2 = @()
        $man = $null
        try { $man = Get-Content -LiteralPath $mf2 -Raw -Encoding UTF8 | ConvertFrom-Json }
        catch { $bad2 += '清单不是合法 JSON' }
        if ($null -ne $man) {
            $items2 = @($man.items)
            if ($items2.Count -eq 0) { $bad2 += 'items 为空' }
            $hosts2 = @($man.officialHosts)
            if ($hosts2.Count -eq 0) { $bad2 += 'officialHosts 为空' }
            foreach ($it in $items2) {
                $tag = '[' + $it.id + ']'
                if (-not $it.id) { $bad2 += '有项目缺 id' }
                if (-not $it.url) {
                    $bad2 += ($tag + ' 缺 url')
                } else {
                    $u = $null
                    try { $u = [uri]$it.url } catch { }
                    if ($null -eq $u -or $u.Scheme -ne 'https') {
                        $bad2 += ($tag + ' url 不是 https')
                    } elseif ($hosts2 -notcontains $u.Host) {
                        $bad2 += ($tag + ' 域名不在 officialHosts：' + $u.Host)
                    }
                }
                if ($it.sha256 -notmatch '^[0-9a-f]{64}$') { $bad2 += ($tag + ' sha256 不是 64 位小写十六进制') }
                if (-not $it.size -or [int64]$it.size -le 0) { $bad2 += ($tag + ' 缺 size') }
                if (-not $it.target) { $bad2 += ($tag + ' 缺 target') }
                if (@($it.probes).Count -eq 0) { $bad2 += ($tag + ' 缺 probes') }
            }
        }
        if ($bad2.Count -gt 0) {
            Add-Result 'FAIL' ('工具清单不合规：' + (($bad2 | Select-Object -First 5) -join '；') + '（执行者约束 §22 / R34）')
        } else {
            Add-Result 'OK' ('工具清单合规：' + @($man.items).Count + ' 项，地址只收官方域名，每项带 size / sha256 / target / probes')
        }

        $entry2 = Join-Path $repoRoot2 'tools\build.ps1'
        if (Test-Path -LiteralPath $entry2) {
            $bt2 = [IO.File]::ReadAllText($entry2)
            $lack2 = @()
            if ($bt2 -notmatch '\[switch\]\$FetchMissing') { $lack2 += '-FetchMissing' }
            if ($bt2 -notmatch 'toolchain\.manifest\.json') { $lack2 += '读清单' }
            if ($lack2.Count -gt 0) {
                Add-Result 'FAIL' ('tools\build.ps1 缺工具补齐能力：' + ($lack2 -join ' / ') + '；本地缺工具时就只能手工装（执行者约束 §22 / R34）')
            } else {
                Add-Result 'OK' 'tools\build.ps1 能按清单补齐（-FetchMissing），工具缺了不用手工装'
            }
        }

        $hitDl = @()
        $psCands2 = @(Get-ChildItem -LiteralPath $repoRoot2 -Recurse -File -Filter *.ps1 -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -notmatch '\\\.git\\|\\dist\\|\\build\\|\\out\\' -and $_.Name -notin @('build.ps1', 'build-apk.ps1', 'check.ps1', 'selftest-check.ps1') })
        foreach ($pf in $psCands2) {
            $pt = [IO.File]::ReadAllText($pf.FullName)
            $hasDl = ($pt -match 'Invoke-WebRequest|DownloadFile|Start-BitsTransfer')
            $hasZip = ($pt -match 'Expand-Archive|ExtractToDirectory|ZipFile\]::Extract')
            if ($hasDl -and $hasZip) { $hitDl += $pf.FullName.Substring($repoRoot2.Length + 1) }
        }
        if ($hitDl.Count -gt 0) {
            Add-Result 'FAIL' ('另起一套取工具的手：' + (($hitDl | Select-Object -First 5) -join '、') + '；下载与解压只许在 tools\build.ps1（执行者约束 §22 / R34）')
        } else {
            Add-Result 'OK' '取工具只有一处：其它脚本没有「下载 + 解压」组合'
        }

        $inRepo = @()
        foreach ($n in @('android-14', 'android-34', 'android-ndk-r27c', 'jdk-17.0.21.1+2')) {
            if (Test-Path -LiteralPath (Join-Path $repoRoot2 $n)) { $inRepo += $n }
        }
        $infl2 = @(Get-ChildItem -LiteralPath $repoRoot2 -Recurse -Directory -Filter '.inflate_*' -ErrorAction SilentlyContinue)
        if ($infl2.Count -gt 0) { $inRepo += '.inflate_*' }
        if ($inRepo.Count -gt 0) {
            Add-Result 'FAIL' ('仓库里躺着工具本体：' + ($inRepo -join '、') + '；工具与缓存必须在仓库外，仓库只放清单（执行者约束 §22 / R34）')
        } else {
            Add-Result 'OK' '仓库里没有工具本体与解压残渣，只放清单'
        }
    }
}
# 33) 权限根因：权限由进程 umask 决定，不能靠调用方的默认值（R33）
#     实测：adb/su 侧 umask 常见 000，`mkdir -p` 直接建成 777、`>>` 建成 666；
#     §21.1 写了 other 位不许写，但只在脚本里查字面量 chmod 拦不住——
#     真正决定权限的是 umask，脚本一个字没写照样违例（v1.4.5 就是这样漏的）。
#     判据：任何 .sh 里出现 mkdir，本文件必须显式设 umask。
$umaskBad = @()
foreach ($f in $shFiles) {
    $tx = [IO.File]::ReadAllText($f.FullName)
    if ($tx -notmatch '(?m)(?:^|[;&|(]\s*)mkdir\s') { continue }
    if ($tx -match '(?m)^\s*umask\s+[0-7]{3,4}') { continue }
    $umaskBad += $f.FullName.Substring($Root.Length + 1)
}
if ($umaskBad.Count -gt 0) {
    Add-Result 'FAIL' ('权限根因：' + (($umaskBad | Select-Object -First 5) -join '、') + ' 用 mkdir 建目录却没显式 umask；adb/su 侧 umask 000 时会直接建成 777、日志 666（§21.1 / R33）。在脚本开头加 umask 022，并在启动时修既有权限')
} else {
    Add-Result 'OK' '权限根因通过：建目录的脚本都显式设了 umask，不靠调用方的默认值'
}

# 34) 面板鉴权：绑回环不等于有身份（R33）
#     127.0.0.1 只证明请求来自本机；同机任意 App 都能连，原生请求不带 Referer
#     就绕过了来源校验。有本地面板就必须有只属于本次会话的令牌。
$panelCgi = Join-Path $Root 'panel\cgi-bin'
$actFile = Join-Path $Root 'action.sh'
$panelPort = $null
$actTxt = ''
if (Test-Path -LiteralPath $actFile) {
    $actTxt = [IO.File]::ReadAllText($actFile)
    # 端口可能写成变量（`httpd -p 127.0.0.1:$PORT`），只认数字会把整段判据跳过，
    # 那样「有面板就必须有令牌」等于不存在——这里按「起没起 httpd」判，端口原样带进文案。
    if ($actTxt -match 'httpd\s+-p\s+(127\.0\.0\.1:)(\S+)') { $panelPort = $Matches[2] }
    elseif ($actTxt -match 'httpd\s+-p\s+(\S+)') { $panelPort = $Matches[1] }
    elseif ($actTxt -match 'httpd\b') { $panelPort = '未声明' }
}
if ((Test-Path -LiteralPath $panelCgi) -and $panelPort) {
    $genToken = ($actTxt -match 'httpd\.token')
    $cgiToken = $false
    foreach ($cf in @(Get-ChildItem -LiteralPath $panelCgi -File -ErrorAction SilentlyContinue)) {
        if ([IO.File]::ReadAllText($cf.FullName) -match 'httpd\.token') { $cgiToken = $true }
    }
    if (-not $genToken) {
        Add-Result 'FAIL' ("面板鉴权：action.sh 起 httpd(端口 $panelPort) 但不生成面板令牌（httpd.token）；同机任意 App 都能读订阅链接、规则与日志（§21.1 / R33）")
    } elseif (-not $cgiToken) {
        Add-Result 'FAIL' ("面板鉴权：CGI 没有校验面板令牌（httpd.token）；绑 127.0.0.1 不构成身份校验，无 Referer 即绕过（§21.1 / R33）")
    } else {
        Add-Result 'OK' ("面板鉴权通过：开面板生成令牌、CGI 首段校验、缺失即 403（端口 $panelPort 只绑回环）")
    }
    # 令牌光有还不够：地址里必须带 ?t=，否则面板打得开、每个接口都 403，用户看到的是白面板。
    # 实测 v1.4.7：action.sh 打开浏览器用的是 /?v=<时间戳>，令牌被丢掉，面板整页不可用。
    $urlBad=@()
    foreach ($ln in ($actTxt -split "`n")) {
        if ($ln -match 'am\s+start\b' -and $ln -match '127\.0\.0\.1' -and $ln -notmatch 't=') { $urlBad += 'am start 打开的地址' }
        elseif ($ln -match 'echo\s+.*面板.*127\.0\.0\.1' -and $ln -notmatch 't=') { $urlBad += '打印的面板地址' }
    }
    if ($urlBad.Count -gt 0) {
        Add-Result 'FAIL' ('面板地址：' + (($urlBad | Select-Object -Unique) -join '、') + ' 没有带 ?t= 令牌；面板能打开但接口一律 403，用户看到的是白面板（§21.1 / R33）')
    } else {
        Add-Result 'OK' '面板地址带令牌：打开浏览器与打印地址的链接都含 ?t='
    }
} else {
    Add-Result 'OK' '没有本地 HTTP 面板，跳过面板鉴权'
}
# 35) 禁止学习表（§30）：模块不许把运行期观察到的东西攒成持久表，再据此改判定
#     判定只许来自随包发布的显式配置——换台干净设备装同一个包，行为必须一样。
#     静态只认显式标记；改个名字藏着的学习表判不出来，只能人看代码（§30）。
#     只扫 .sh：判据本体的 .ps1 自己带着这些词，扫进去就是自伤。
$learnRules = @(
    @{ Re = '学习表'; Desc = '学习表' },
    @{ Re = '自学习'; Desc = '自学习' },
    @{ Re = 'learn[_-]?table'; Desc = 'learn_table' },
    @{ Re = 'learned[_-]'; Desc = 'learned_*' },
    @{ Re = '\.learn\b'; Desc = '.learn' }
)
$learnHits = @()
$shAll = @(Get-ChildItem -LiteralPath $Root -Recurse -Filter *.sh -File -ErrorAction SilentlyContinue)
foreach ($sf in $shAll) {
    $lnNo = 0
    foreach ($sLine in [IO.File]::ReadAllLines($sf.FullName)) {
        $lnNo++
        foreach ($lr in $learnRules) {
            if ($sLine -match $lr.Re) { $learnHits += ("{0}:{1} {2}" -f $sf.Name, $lnNo, $lr.Desc); break }
        }
    }
}
if ($learnHits.Count -gt 0) {
    Add-Result 'FAIL' ("发现学习表类机制（§30）：" + (($learnHits | Select-Object -First 6) -join '、') + "；判定只许来自随包发布的显式规则，把这张表删掉，别用另一张表盖住它")
} else {
    Add-Result 'OK' ("未发现学习表类机制（扫了 " + $shAll.Count + " 个 .sh）：判定只来自随包发布的显式配置")
}
# 36) 打补丁 / 两套并存（§3.4 压症状、§3.5 兜底）：形式层判据
#     改名留旧实现是"兜底"最常见的落地方式：包内同时躺着 service.sh 与 service_old.sh，
#     主路径坏了就切旧的那套顶上，谁在跑哪一套没人说得清。这一条只拦形式。
#     "改的是不是导致问题的那处判断"机器判不了，仍然只能人看（§3.4 第 5 段）。
$dupImpl = @()
foreach ($f3 in @(Get-ChildItem -LiteralPath $Root -Recurse -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match '\.(sh|ps1|bash)$' })) {
    if ($f3.Name -match '(_old|_bak|_backup|_legacy|_orig)(\.|$)|\.(bak|orig)$|~$') { $dupImpl += $f3.Name }
}
if ($dupImpl.Count -gt 0) {
    Add-Result 'FAIL' ("包内留着两套并存实现（§3.4 / §3.5）：" + (($dupImpl | Select-Object -First 6) -join '、') + "；旧实现直接删掉——靠另一套顶上就是兜底，主路径的问题还在")
} else {
    Add-Result 'OK' '没有并存两套实现：包内看不到 _old / _bak / _backup / _legacy 命名的旧实现'
}
# 37) 一个模块只做自己那一个域（§31）：跨模块写别人数据目录＝多余的负面操作
#     模块该碰的只有两处：自己的模块目录 /data/adb/modules/<id>、自己的数据目录 /data/adb/<id>。
#     脚本里写死别人的 id（/data/adb/<别人>、/data/adb/modules/<别人>），就是替别人动它的数据：
#     对方升级、卸载、改结构都不会通知这段代码，出事也查不到这里。
#     只查硬编码字面量：走变量（$_ID、$MODDIR）的一律放过，静态判不出它指向谁。
#     注释行不查——写着"不许碰别人目录"的注释不该被当成违规。
$selfId = ''
if ($prop.ContainsKey('id')) { $selfId = $prop['id'] }
$crossHits = @()
if ($selfId) {
    $sysDirRe = '^(magisk|modules|modules_update|service\.d|post-fs-data\.d|module)$'
    foreach ($sf5 in $shAll) {
        $ln5 = 0
        foreach ($l5 in [IO.File]::ReadAllLines($sf5.FullName, [Text.Encoding]::UTF8)) {
            $ln5++
            if ($l5.TrimStart().StartsWith('#')) { continue }
            foreach ($m5 in [regex]::Matches($l5, '/data/adb/(?:modules(?:_update)?/)?([A-Za-z][A-Za-z0-9._-]*)')) {
                $id5 = $m5.Groups[1].Value
                if ($id5 -eq $selfId) { continue }
                if ($id5 -match $sysDirRe) { continue }
                $crossHits += ("{0}:{1} /data/adb/{2}" -f $sf5.Name, $ln5, $id5)
                break
            }
        }
    }
}
if ($crossHits.Count -gt 0) {
    Add-Result 'FAIL' ("碰到别的模块的数据目录（§31）：" + (($crossHits | Select-Object -First 6) -join '、') + "；一个模块只处理自己那一个域，别人的目录不读不写")
} else {
    Add-Result 'OK' '没有跨模块写别人的数据目录：只碰自己的 /data/adb/<id>'
}

# 29) 五项终极验收（唯一判据）：判据文件与平台介绍必须同时在位，缺一即 FAIL
$goalFile = Join-Path $Root 'docs/验收.md'
$goalAnchors = @('服务与规则就位', '受管多域连通', '并发与泄漏', '缓存时效', '网络双向切换')
if (-not (Test-Path -LiteralPath $goalFile)) {
    Add-Result 'FAIL' '缺 验收.md：五项终极验收是本模块唯一判据，不能在源码里丢'
} else {
    $goalText = [IO.File]::ReadAllText($goalFile, [Text.Encoding]::UTF8)
    $goalMissing = @($goalAnchors | Where-Object { $goalText -notmatch [regex]::Escape($_) })
    if ($goalMissing.Count -gt 0) {
        Add-Result 'FAIL' ('验收.md 缺项：' + ($goalMissing -join '、') + '；五项一条不许少')
    } else {
        Add-Result 'OK' '验收.md 五项齐全：规则就位 / 多域连通 / 并发泄漏 / 缓存时效 / 双向切换'
    }
}
foreach ($goalIntro in @('docs/README.txt', 'README.md')) {
    $goalIp = Join-Path $Root $goalIntro
    if (-not (Test-Path -LiteralPath $goalIp)) {
        Add-Result 'FAIL' "缺 $goalIntro：介绍里必须写明五项终极验收"
        continue
    }
    $goalIt = [IO.File]::ReadAllText($goalIp, [Text.Encoding]::UTF8)
    if ($goalIt -match '五项终极验收') {
        Add-Result 'OK' "$goalIntro 已写明五项终极验收"
    } else {
        Add-Result 'FAIL' "$goalIntro 没有『五项终极验收』章节：平台介绍上必须能直接看到这五条"
    }
}

# 30) 存储写入口：存储目录只许原子写，禁止截断写把真源清空
#     判据：lib/state.sh 必须提供 store_put；任何脚本不得用 `> 存储文件` 直接覆盖；
#     ciadpi 的 -y 参数表必须落在 STATE_DIR（存储），不许落在 /data/local/tmp（缓存）。
$stateSh = Join-Path $Root 'lib/state.sh'
if (-not (Test-Path -LiteralPath $stateSh)) {
    Add-Result 'FAIL' '缺 lib/state.sh：存储写入口 store_put 必须在这里'
} elseif (([IO.File]::ReadAllText($stateSh, [Text.Encoding]::UTF8)) -notmatch 'store_put\s*\(\)') {
    Add-Result 'FAIL' 'lib/state.sh 没有 store_put：存储写入必须走临时文件 + mv 原子替换'
} else {
    Add-Result 'OK' 'lib/state.sh 提供 store_put（临时文件 → 非空校验 → mv 原子替换）'
}
$truncPat = '>\s*"\$\{?STATE_DIR|>\s*"\$META_(STAMP|SRC_FILE|FAIL)"'
$truncHits = @()
foreach ($shFile in @(Get-ChildItem -LiteralPath $Root -Filter '*.sh' -File -ErrorAction SilentlyContinue) +
                    @(Get-ChildItem -LiteralPath (Join-Path $Root 'lib') -Filter '*.sh' -File -ErrorAction SilentlyContinue)) {
    $n = 0
    foreach ($ln in [IO.File]::ReadAllLines($shFile.FullName, [Text.Encoding]::UTF8)) {
        $n++
        if ($ln -match $truncPat -and $ln -notmatch 'store_put') {
            $truncHits += ("{0}:{1}" -f $shFile.Name, $n)
        }
    }
}
if ($truncHits.Count -gt 0) {
    Add-Result 'FAIL' ('存储被截断写（先清空再写，中间读到空）：' + ($truncHits -join '、') + '；改用 store_put')
} else {
    Add-Result 'OK' '存储目录无截断写：全部经 store_put 原子替换'
}
$svcSh = Join-Path $Root 'service.sh'
if (-not (Test-Path -LiteralPath $svcSh)) {
    Add-Result 'FAIL' '缺 service.sh'
} else {
    $svcText = [IO.File]::ReadAllText($svcSh, [Text.Encoding]::UTF8)
    if ($svcText -match '-y\s+\$\{STATE_DIR') {
        Add-Result 'OK' 'ciadpi -y 参数表落在 STATE_DIR（存储，重启不丢）'
    } else {
        Add-Result 'FAIL' 'ciadpi 的 -y 参数表不在 STATE_DIR：放 tmp 会被清、重启即归零'
    }
}

# 31) 时长常量必须带单位：裸数字交给 context.WithTimeout 会被当成「纳秒」
#     现场（2026-12-21）：fastProbeMs = 800 是 const 块里的无类型整数，被隐式转成
#     time.Duration(800) = 800 纳秒，预试一进去就过期 —— 日志 `0ms 未建好` 1319 条、
#     直取成功 0 条，缓存等于不存在，每条新连接都重新竞速。
$goDir = Join-Path $Root 'src\ghrp'
$goFiles = @(Get-ChildItem -LiteralPath $goDir -Filter '*.go' -File -ErrorAction SilentlyContinue)
$bareConst = @{}
foreach ($gf in $goFiles) {
    foreach ($ln in [IO.File]::ReadAllLines($gf.FullName, [Text.Encoding]::UTF8)) {
        if ($ln -match '^\s+([A-Za-z_]\w*)\s*=\s*\d+\s*$') { $bareConst[$Matches[1]] = $true }
    }
}
$timeApiPat = 'context\.WithTimeout|context\.WithDeadline|time\.Sleep|time\.After|time\.Tick|NewTicker|NewTimer'
$durBad = @()
if ($goFiles.Count -eq 0) {
    Add-Result 'WARN' '找不到 src\ghrp\*.go，跳过时长常量单位核对'
} else {
    foreach ($gf in $goFiles) {
        $ln = 0
        foreach ($line in [IO.File]::ReadAllLines($gf.FullName, [Text.Encoding]::UTF8)) {
            $ln++
            if ($line -match $timeApiPat) {
                foreach ($k in $bareConst.Keys) {
                    if ($line -match ('\b' + [regex]::Escape($k) + '\b')) { $durBad += ("{0}:{1} {2}" -f $gf.Name, $ln, $k) }
                }
            }
        }
    }
    if ($durBad.Count -gt 0) {
        Add-Result 'FAIL' ('时长常量写成裸数字（会被当成纳秒）：' + ($durBad -join '、') + '；写成 N * time.Millisecond')
    } else {
        Add-Result 'OK' ("时长常量带单位：{0} 个裸数字常量都没有喂给时间 API" -f $bareConst.Count)
    }
}

# 32) 选路必须按「域级租约」判活，不许按连接重算；清单外的域不许直接 502
#     现场（2026-12-21 搜索页白屏）：同一 IP 相隔两秒，前一条 114ms 建连成功、
#     后一条被判 `800ms 未建好` —— 判死的不是网络，是「每条新连接都预试一次」这套口径。
#     并发十几条连接就十几倍握手，全挤 dialMax=12 令牌闸，排过预算就 dropPref + kickScan，
#     下一条再从零探，越挤越慢，页面骨架亮着、内容永远不来。
#     这条判据盯三件事：租约在、超预算不判死、清单外域走系统解析。
$mainGo = Join-Path $Root 'src\ghrp\main.go'
if (-not (Test-Path -LiteralPath $mainGo)) {
    Add-Result 'FAIL' '缺 src\ghrp\main.go，无法核对选路口径'
} else {
    $mg = [IO.File]::ReadAllText($mainGo, [Text.Encoding]::UTF8)
    $leaseBad = @()
    if ($mg -notmatch 'edgeLease\s*=\s*\d+\s*\*\s*time\.Second') { $leaseBad += '没有 edgeLease 常量（域级租约有效期）' }
    if ($mg -notmatch 'func \(p \*proxy\) leaseFresh\(') { $leaseBad += '没有 leaseFresh（租约判定）' }
    if ($mg -notmatch 'p\.leaseFresh\(host, good\)') { $leaseBad += '快速通道没先查租约，仍在按连接预试' }
    if ($mg -match '未建好：%v，立即竞速重选') { $leaseBad += '仍在预试超时后判死换路（旧口径）' }
    if ($mg -notmatch '超预算，不判死') { $leaseBad += '预试超时没有「不判死、保留偏好」的分支' }
    if ($mg -notmatch 'func \(p \*proxy\) dnsEdges\(') { $leaseBad += '没有 dnsEdges（清单外域按需解析）' }
    if ($mg -match '扫描表里该域暂无可用边缘') { $leaseBad += '清单外的域仍直接报无边缘（应走系统解析）' }
    # 清单外/弱解析资源域的正路：同族候选只进候选面，验活仍按本域自己的证书判据。
    if ($mg -notmatch 'func \(p \*proxy\) familyCandidates\(') { $leaseBad += '没有 familyCandidates（同族资源域的 v6 活位补不进候选面）' }
    if ($mg -notmatch 'HasSuffix\(host, "\.githubassets\.com"\)') { $leaseBad += 'familyCandidates 没限定通配证书的资源族（github.com 系跨 host 借用已被证伪）' }
    if ($mg -match 'HasSuffix\(host, "\.githubusercontent\.com"\)') { $leaseBad += '同族候选把 githubusercontent 也纳入借用（各子域前端不同，实测借来只回空壳 OK）' }
    $ixFam2 = $mg.IndexOf('for _, ip := range p.familyCandidates(host)')
    $ixHint = $mg.IndexOf('func (p *proxy) poolFor(')
    if ($ixFam2 -lt 0 -or $ixHint -lt 0 -or $ixFam2 -lt $ixHint) { $leaseBad += '同族候选没接在候选池 poolFor 里（或接到了拨号直连路径上）' }
    $cf = Join-Path $Root 'conf/config.conf'
    if (-not (Test-Path -LiteralPath $cf)) {
        $leaseBad += '缺 config.conf'
    } else {
        $cft = [IO.File]::ReadAllText($cf, [Text.Encoding]::UTF8)
        if ($cft -notmatch 'GHRP_DOMAINS="[^"]*opengraph\.githubassets\.com') { $leaseBad += 'GHRP_DOMAINS 缺 opengraph.githubassets.com（每个页面都请求它，缺了必然拖慢首屏）' }
        if ($cft -notmatch 'DOM_STATIC="[^"]*opengraph\.githubassets\.com') { $leaseBad += 'DOM_STATIC 缺 opengraph.githubassets.com（分组与清单不一致）' }
    }
    if ($leaseBad.Count -gt 0) {
        Add-Result 'FAIL' ('选路口径回退了：' + ($leaseBad -join '；'))
    } else {
        Add-Result 'OK' '选路按域级租约判活：edgeLease 内的连接不再逐条预试，超预算不判死，清单外域走系统解析'
    }
}

# 33) 资源字节必须落「存储」，不许落 tmp 缓存盘
#     现场（2026-12-21）：cache.go 让缓存目录跟着 -scanstate 推导，而 scanstate 在
#     /data/local/tmp/ghsni/，于是整层资源 JS/CSS/头像被放进了缓存盘 —— 系统一清、
#     重启一过就全没，页面照样白屏。这条判据盯三件事：启动脚本显式给 -cache 且指向
#     /data/adb/、Go 侧不再用 scanPath 推导、目录可用性开机自证。
$ghrpSh = Join-Path $Root 'lib\ghrp.sh'
$cacheGo = Join-Path $Root 'src\ghrp\cache.go'
$storeBad = @()
if (-not (Test-Path -LiteralPath $ghrpSh)) {
    $storeBad += '缺 lib/ghrp.sh'
} else {
    $sh = [IO.File]::ReadAllText($ghrpSh, [Text.Encoding]::UTF8)
    if ($sh -notmatch '-cache\s+"\$_gp_store"') { $storeBad += '启动参数没传 -cache（资源会退化成 tmp 缓存）' }
    if ($sh -notmatch 'gp_store_real=/data/adb/github-sni-bypass/http') { $storeBad += '资源真身没落在 /data/adb（存储应 root 独占、重建不丢）' }
    if ($sh -notmatch 'mount --bind\s+"\$_gp_store_real"\s+"\$_gp_store"') { $storeBad += '没把存储 bind 给降权进程（/data/adb 是 0700 root，uid 2000 进不去）' }
    if ($sh -notmatch 'chown 2000:2000\s+"\$_gp_store"') { $storeBad += '存储入口没交给降权用户 2000（Setuid 后写不进）' }
}
if (-not (Test-Path -LiteralPath $cacheGo)) {
    $storeBad += '缺 src/ghrp/cache.go'
} else {
    $cg = [IO.File]::ReadAllText($cacheGo, [Text.Encoding]::UTF8)
    if ($cg -match 'filepath\.Dir\(p\.scanPath\)') { $storeBad += 'cacheDir 仍按 scanPath 推导（旧口径）' }
    if ($cg -notmatch 'func \(p \*proxy\) checkStoreDir\(') { $storeBad += '没有 checkStoreDir 开机自证' }
}
if ($storeBad.Count -gt 0) {
    Add-Result 'FAIL' ('资源存储口径回退了：' + ($storeBad -join '；'))
} else {
    Add-Result 'OK' '资源字节落存储：启动参数显式 -cache /data/adb/<id>/http，属主降权用户，开机自证可写'
}

# 34) 资源族探针必须认「空壳应答」，不许把共享前置当活位
#     现场（2026-12-21）：20.205.243.169 这类 GitHub 共享前置对 raw 的真实探针路径
#     回 200 + "OK" 4 字节，头里 x-github-request-id 齐全，只有正文能认出来。旧判据
#     「状态码非 0 且不是 Pages 无站点页就算活」把它写进 raw 的可用位，直连竞速选中后
#     浏览器永远拿 4 字节 OK，raw 内容一条都取不到。条判三件事：2xx 也读正文、
#     有空壳判死、空壳判死接在资源族分支上。
$scanGo = Join-Path $Root 'src\ghrp\scanner.go'
$ackBad = @()
if (-not (Test-Path -LiteralPath $scanGo)) {
    $ackBad += '缺 src/ghrp/scanner.go'
} else {
    $sg = [IO.File]::ReadAllText($scanGo, [Text.Encoding]::UTF8)
    if ($sg -notmatch 'func looksLikeEmptyAck\(') { $ackBad += '没有 looksLikeEmptyAck（空壳应答判据）' }
    if ($sg -notmatch 'code >= 400 \|\| code == http\.StatusOK') { $ackBad += 'readStatusAndServer 只在 4xx/5xx 读正文，200 的空壳认不出来' }
    if ($sg -notmatch 'looksLikeEmptyAck\(body\)') { $ackBad += '空壳判据没接进探活（扫完还会把前置当活位）' }
    if ($sg -notmatch 'isFastlyFamily\(host\)[\s\S]{0,200}looksLikeEmptyAck') { $ackBad += '空壳判死没挂在资源族分支上（判据跑不到该族）' }
}
if ($ackBad.Count -gt 0) {
    Add-Result 'FAIL' ('资源族探针口径回退了：' + ($ackBad -join '；'))
} else {
    Add-Result 'OK' '资源族探针认空壳：2xx 读正文，200+OK 的共享前置判死，不再写进可用位'
}
# 同一条判据在请求期也要有：扫描偶发漏一次，用户这一枪不能拿到 4 字节 OK。
if (Test-Path -LiteralPath $mainGo) {
    $mg2 = [IO.File]::ReadAllText($mainGo, [Text.Encoding]::UTF8)
    if ($mg2 -notmatch 'func isAckOnlyEdge\(') { Add-Result 'FAIL' '请求路径缺 isAckOnlyEdge（空壳应从这一枪就挡住，而不是等下一轮扫描）' }
    elseif ($mg2 -notmatch 'stage=replayack') { Add-Result 'FAIL' '空壳应答没有「换边缘重放 + 仍是空壳回 502」的收口（会把 OK 当内容交给前台）' }
    else { Add-Result 'OK' '请求期也认空壳：换边缘重放一次，仍空壳回 502，占位不进前台' }
}

# 35) 归档域口径：codeload 走直连、候选从官方 /meta 的 web 段动态派生，不进镜像、不写死地址
#     现场（2026-12-21 真重启后复核三遍）：
#       ① 系统 DNS 给该域只有 20.x 共享前置，对 /owner/repo/tar.gz/<ref> 一律 301→github.com→404，
#          连 git/git 都 404，一个字节下不来；
#       ② GitHub 自有段每段的归档前端在固定位置：140.82.112/113/114/116 的 .9 位全部
#          200 + 真 gzip 4,525,570B，3.1–4.2s；同段 .3 位是主站边缘，用归档 SNI 打它 301→404；
#       ③ 归档路径是 tar.gz/<分支> 或 zip/<分支>，写成 tar.gz/refs/heads/<分支> 会被
#          301 到 github.com 同路径再 404（路径口径，不是链路故障）。
#     所以口径是「直连 + 段表动态派生」，不是「交给镜像」，也不是「写死几个 IP」——
#     写死的话地址一死整域报废，段表更新也不会自动换。
#     判据同时锁四处，任一被改回去即 FAIL。
$cf2 = Join-Path $Root 'conf/config.conf'
if (-not (Test-Path -LiteralPath $cf2)) {
    Add-Result 'FAIL' '缺 config.conf，无法核对归档域口径'
} else {
    $cft2 = [IO.File]::ReadAllText($cf2, [Text.Encoding]::UTF8)
    $bad2 = @()
    if ($cft2 -match 'RS_MIRROR="[^"]*codeload\.github\.com=') {
        $bad2 += 'codeload 又进了 RS_MIRROR（归档交给镜像只是转第三方，且本地已有真边缘可派生）'
    }
    if ($cft2 -notmatch 'DOM_ARCHIVE="[^"]*codeload\.github\.com') {
        $bad2 += 'DOM_ARCHIVE 里没有 codeload（归档域候选就不会走段表派生）'
    }
    if ($cft2 -match 'GHRP_FIXED_CAND="[^"]*codeload\.github\.com') {
        $bad2 += 'codeload 又写成固定候选（地址一死整域报废，必须走段表动态派生）'
    }
    $hs2 = Join-Path $Root 'lib\hint.sh'
    if (Test-Path -LiteralPath $hs2) {
        $hst2 = [IO.File]::ReadAllText($hs2, [Text.Encoding]::UTF8)
        if ($hst2 -notmatch 'hint_archive_cands') {
            $bad2 += 'hint.sh 缺 hint_archive_cands（配置写了也不生效）'
        } elseif ($hst2 -notmatch 'META_RAW|meta\.raw\.json') {
            $bad2 += 'hint_archive_cands 没从官方 meta 读段（等于凭空造地址）'
        }
    }
    if ($bad2.Count -gt 0) {
        Add-Result 'FAIL' ('归档域口径被改回去了：' + ($bad2 -join '；'))
    } else {
        Add-Result 'OK' '归档域走直连 + 段表动态派生：codeload 不进镜像、不写死地址，候选由官方 web 段每 /24 的归档位现算，仍过证书自证与双枪探针'
    }
}

# 36) 归档域请求期收口：3xx 弹到别的主机 = 该边缘不服务归档，必须换边重放
#     现场（2026-12-21 真重启后）：池里已经有 140.82.x.9（直连 200 + 4,525,570B 真 gzip），
#     但请求仍回 301→github.com→404 ——因为 20.x 共享前置握手更快（0.2s 对 0.78s），
#     竞速优先选了它。扫描期判据再好也拦不住竞速选快的坏边缘，必须在请求期收口：
#     归档域收到 3xx 且 Location 主机不是本域 → 判该边缘不服务归档 → 换边重放一次；
#     仍不服务回 502 让浏览器重试，绝不把 301 透传给前台（那等于把用户送进 404）。
$mg2 = Join-Path $Root 'src\ghrp\main.go'
$gs2 = Join-Path $Root 'lib\ghrp.sh'
$bad3 = @()
if (Test-Path -LiteralPath $mg2) {
    $mgt2 = [IO.File]::ReadAllText($mg2, [Text.Encoding]::UTF8)
    if ($mgt2 -notmatch 'func isArchiveMissEdge') { $bad3 += 'main.go 缺 isArchiveMissEdge' }
    if ($mgt2 -notmatch 'archiveSet') { $bad3 += 'main.go 缺 archiveSet（-archive 没接进判据）' }
    if ($mgt2 -notmatch 'stage=replayarch') { $bad3 += 'main.go 缺请求期收口（换边后仍不服务要回 502，不能透传 301）' }
} else { $bad3 += '缺 src\ghrp\main.go' }
if (Test-Path -LiteralPath $gs2) {
    if ([IO.File]::ReadAllText($gs2, [Text.Encoding]::UTF8) -notmatch '\-archive') {
        $bad3 += 'lib/ghrp.sh 启动没传 -archive（判据拿不到归档域清单）'
    }
} else { $bad3 += '缺 lib/ghrp.sh' }
if ($bad3.Count -gt 0) {
    Add-Result 'FAIL' ('归档请求期收口缺件：' + ($bad3 -join '；'))
} else {
    Add-Result 'OK' '归档请求期收口：3xx 弹别域判坏边缘并换边重放，仍不服务回 502，301 不透传前台'
}

# 28) 输出
$out | ForEach-Object { Write-Output $_ }
Write-Output ("--- 检查结束: {0} 项失败, {1} 项警告 ---" -f $script:fail, $script:warn)
if ($script:fail -gt 0) { exit 1 } else { exit 0 }
