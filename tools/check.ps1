# 模块基线 · 打包前静态检查
# 用法: .\tools\check.ps1 [-Root <模块目录>]
param([string]$Root = '')

if ([string]::IsNullOrWhiteSpace($Root)) {
    $Root = Split-Path -Parent $PSScriptRoot
}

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
        if ($prop['id'] -match '^[a-z][a-z0-9._-]*$') { Add-Result 'OK' "id 合法: $($prop['id'])" }
        else { Add-Result 'FAIL' "id 必须小写、无空格、仅 a-z0-9._- : $($prop['id'])" }
    }
    if ($prop.ContainsKey('version')) {
        # 允许可选的 v 前缀：v2.6.3 与 2.6.3 都算合规。Magisk 生态普遍带 v，
        # 强行要求裸数字会让所有历史模块在检查里常红，反而盖住真正的问题。
        # 每段仍只允许一位数字（超 9 进位），这是硬规则。
        $verText = $prop['version'] -replace '^v', ''
        $segs = $verText -split '\.'
        $bad = @($segs | Where-Object { $_ -notmatch '^\d$' })
        if ($bad.Count -eq 0) { Add-Result 'OK' "version 分段合规: $($prop['version'])" }
        else { Add-Result 'FAIL' "version 每段只能一位数字(0-9)，超 9 需进位: $($prop['version'])" }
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

# 4) 换行符 / BOM（Windows 上最容易踩的坑）
$scan = Get-ChildItem -LiteralPath $Root -Recurse -File |
    Where-Object { $_.Extension -in @('.sh', '.prop') -or $_.Name -in @('update-binary','updater-script') } |
    Where-Object { $_.FullName -notlike '*\dist\*' -and $_.FullName -notlike '*\tools\*' }

foreach ($f in $scan) {
    $b = [IO.File]::ReadAllBytes($f.FullName)
    $crlf = 0
    for ($i = 1; $i -lt $b.Length; $i++) { if ($b[$i] -eq 10 -and $b[$i-1] -eq 13) { $crlf++ } }
    $bom = ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF)
    $rel = $f.FullName.Substring($Root.Length + 1)
    if ($crlf -gt 0) { Add-Result 'FAIL' "CRLF 换行会导致 shell 执行失败: $rel ($crlf 处)" }
    if ($bom) { Add-Result 'FAIL' "文件带 UTF-8 BOM，shell 会报错: $rel" }
}
if ($script:fail -eq 0) { Add-Result 'OK' '换行符与 BOM 检查通过（全部 LF、无 BOM）' }

# 5) 输出
$out | ForEach-Object { Write-Output $_ }
Write-Output ("--- 检查结束: {0} 项失败, {1} 项警告 ---" -f $script:fail, $script:warn)
if ($script:fail -gt 0) { exit 1 } else { exit 0 }
