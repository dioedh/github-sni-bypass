# 模块基线 · 一键打包
# 用法: .\build.ps1            在 modules\ 下自动递增版本后打包；骨架模板目录保持原版本
#       .\build.ps1 -Bump      强制递增版本（任何目录）
#       .\build.ps1 -NoBump    不改版本，原样打包
param([switch]$NoBump, [switch]$Bump, [string]$Root)

$ErrorActionPreference = 'Stop'
if (-not $Root) { $Root = $PSScriptRoot }
$Root = (Resolve-Path -LiteralPath $Root).Path
$DistDir = Join-Path $Root 'dist'

# ---- 1. 静态检查 ----
# 每个模块自带一份 tools\check.ps1，各管各的规则，互不影响。
# 刻意不做"仓库共享一份"：共享脚本一旦改坏，所有模块会同时打不出包，
# 一个模块的问题会扩散到全部模块。宁可多存几份，也不要这种耦合。
$check = Join-Path $Root 'tools\check.ps1'
if (-not (Test-Path -LiteralPath $check)) {
    throw "缺少 tools\check.ps1：$check`n（每个模块一份，从骨架新建模块时会自带）"
}
& $check -Root $Root
if ($LASTEXITCODE -ne 0) { throw '静态检查未通过，已中止打包。' }

# ---- 2. 读取 module.prop ----
$propPath = Join-Path $Root 'module.prop'
$lines = Get-Content -LiteralPath $propPath -Encoding UTF8
$prop = @{}
foreach ($l in $lines) {
    if ($l -match '^\s*([A-Za-z0-9_.-]+)\s*=(.*)$') { $prop[$Matches[1]] = $Matches[2].Trim() }
}
$id = $prop['id']
# 版本号后的 (N) 是历史版本数（= versionCode）的展示位：进位、算包名都只用裸版本，
# 后缀在写回 module.prop 与出包时按新的 versionCode 补，旧格式（不带后缀）也能直接接。
$ver = ($prop['version'] -replace '\s*\(\d+\)\s*$', '').Trim()
$code = [int]$prop['versionCode']


# ---- 3. 版本递增（除最高位外每段一位，超 9 进位；versionCode +1）----
# 骨架模板自己（不在 modules\ 下）绝不写回版本：否则 clone 出来打一次包，
# 仓库就多一处未提交改动，"基点"就不再是干净状态。
# 实际模块 ...\modules\<id> 每次打包自动 +1，符合"改动即递增"。
$inModule = ($Root -match '\\modules\\[^\\]+$')
$doBump = (-not $NoBump) -and ($Bump -or $inModule)
if ($doBump) {
    # version 允许带 v 前缀（v1.2.3），check.ps1 就是这么判的。
    # 递增只在裸数字上做，前缀原样保留，否则 [int]'v1' 会直接抛异常。
    $vp = if ($ver -cmatch '^v') { 'v' } else { '' }
    $bare = ($ver -replace '^v', '') -replace '\s*\(\d+\)\s*$', ''
    # 封版名（<主> 系特殊版 / <主> 系最终版 / <主> 系最终预览版）不做数字递增：它是终态标签，
    # 版本推进只走 versionCode，写回时保留原字样，只换括号里的版数。
    # 不认这个形式就会在下面 [int]'6 系特殊版' 直接抛 InvalidArgument，打包停在第一段。
    if ($bare -match '^(\d+\s*系(最终预览版|最终版|特殊版)|\d+(?:\.\d+){1,2}\s+\S+)$') {
        $code = $code + 1
        $ver = $bare
    } else {
    # 末位加 1，段值超过 9 就归零向高位进。最高位没有上限：
    # 9.9.9 -> 10.0.0，段数不变，不额外加段。
    $parts = @($bare -split '\.')
    $i = $parts.Count - 1
    while ($i -ge 0) {
        $n = [int]$parts[$i] + 1
        if ($n -le 9 -or $i -eq 0) { $parts[$i] = "$n"; break }
        $parts[$i] = '0'
        $i--
    }
    $ver = $vp + ($parts -join '.')
    $code = $code + 1
    }

    $newLines = foreach ($l in $lines) {
        if ($l -match '^\s*version\s*=') { "version=$ver ($code)" }
        elseif ($l -match '^\s*versionCode\s*=') { "versionCode=$code" }
        else { $l }
    }
    # 必须显式写 LF，Set-Content 在 Windows 上会写成 CRLF，刷入后直接坏
    $text = ($newLines -join "`n") + "`n"
    [IO.File]::WriteAllText($propPath, $text, (New-Object System.Text.UTF8Encoding($false)))
    Write-Output "[版本] $ver  (versionCode $code)"
} else {
    Write-Output "[版本] 未递增: $ver  (versionCode $code)"
}

# ---- 4. 打包（保留 Unix 权限位，sh 与安装器给 0755）----
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

if (-not (Test-Path -LiteralPath $DistDir)) { New-Item -ItemType Directory -Path $DistDir | Out-Null }
# 包名统一带 v：R31 与 check.ps1 第 27 段只认 <id>-v<版本>.zip。
# module.prop 里写 1.2.3 还是 v1.2.3 都归一到同一个名字，否则清单少写一个 v，
# 打出来的包立刻被自己的检查判 FAIL，等于一条规则把另一条堵死。
# 封版名是例外：check.ps1 认的是 <id>-<主> 系特殊版 (N).zip，再加 v 会被判认不出命名。
$bareVer = $ver -replace '^v', ''
$zipPath = if ($bareVer -match '^\d+\s*系(最终预览版|最终版|特殊版)$') {
    Join-Path $DistDir ("{0}-{1} ({2}).zip" -f $id, $bareVer, $code)
} else {
    Join-Path $DistDir ("{0}-v{1} ({2}).zip" -f $id, $bareVer, $code)
}
if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }

# 排除按"规则"来，不靠文件名清单：清单法漏一个名字，那个文件就会跟着包上手机。
# 加一个 install-adb.ps1 就得回来补一行，漏掉的代价是开发脚本被发到用户设备上执行。
# .upload-baseline 是上传基线的记账文件（一个 versionCode 数字），属于仓库侧状态，
# 进了包就等于把"上次什么时候上传的"一起发给设备，且设备侧没有任何代码读它。
$excludeNames = @('install.zip', 'update.json', '.gitattributes', '.gitignore', 'placeholder', '.upload-baseline')
$excludeDirs = @('dist', 'tools', '.git', 'src', 'run', '_history')   # run/ 是运行时打点目录，属设备侧产物
$excludeExt = @('.ps1', '.md', '.zip', '.sha256')   # 开发侧脚本、文档、历史包，一律不进包

$files = Get-ChildItem -LiteralPath $Root -Recurse -File | Sort-Object FullName
$fs = [IO.File]::Open($zipPath, [IO.FileMode]::Create)
$zip = New-Object IO.Compression.ZipArchive($fs, [IO.Compression.ZipArchiveMode]::Create)
$count = 0
try {
    foreach ($f in $files) {
        $rel = $f.FullName.Substring($Root.Length + 1).Replace('\', '/')
        $seg = $rel -split '/'
        $skip = $false
        foreach ($d in $excludeDirs) { if ($seg -contains $d) { $skip = $true } }
        foreach ($n in $excludeNames) { if ($seg[-1] -eq $n) { $skip = $true } }
        if ($excludeExt -contains $f.Extension.ToLower()) { $skip = $true }
        if ($skip) { continue }

        $mode = [Convert]::ToInt32('100755', 8)

        $entry = $zip.CreateEntry($rel, [IO.Compression.CompressionLevel]::Optimal)
        $entry.LastWriteTime = $f.LastWriteTime
        $entry.ExternalAttributes = [int]($mode -shl 16)

        $bytes = [IO.File]::ReadAllBytes($f.FullName)
        $s = $entry.Open()
        $s.Write($bytes, 0, $bytes.Length)
        $s.Dispose()
        $count++
    }

    # ---- 构建信息：只用于排错，不参与模块运行 ----
    # 装上出问题时能一眼看出这包是哪次提交、什么时候打的
    $commit = ''
    $oldEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $c = & git -C $Root rev-parse --short HEAD 2>&1
        if ($LASTEXITCODE -eq 0 -and $c) { $commit = (($c | Out-String).Trim() -split "`n")[0] }
    } catch { }
    # 脚本没显式 exit 时，PowerShell 会把最后一条外部命令的退出码带出去。
    # git 在非仓库目录会返回 128，调用方（build-all.ps1、CI）会误判成打包失败。
    $global:LASTEXITCODE = 0
    $ErrorActionPreference = $oldEap

    $infoLines = @(
        "id=$id",
        "version=$ver",
        "versionCode=$code",
        "built=$((Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz'))",
        "host=$env:COMPUTERNAME",
        "commit=$commit"
    )
    $ib = [Text.Encoding]::UTF8.GetBytes(($infoLines -join "`n") + "`n")
    $bi = $zip.CreateEntry('build-info.txt', [IO.Compression.CompressionLevel]::Optimal)
    $bi.ExternalAttributes = [int]([Convert]::ToInt32('100755', 8) -shl 16)
    $bs = $bi.Open()
    $bs.Write($ib, 0, $ib.Length)
    $bs.Dispose()
    $count++
} finally {
    $zip.Dispose()
    $fs.Dispose()
}

$kb = [math]::Round((Get-Item -LiteralPath $zipPath).Length / 1KB, 1)

# ---- 5. SHA256（校验包完整性，装机/下发时对一下就知道有没有被改）----
$sha = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLower()
$shaFile = "$zipPath.sha256"
[IO.File]::WriteAllText($shaFile, "$sha  $([IO.Path]::GetFileName($zipPath))`n",
    (New-Object System.Text.UTF8Encoding($false)))

Write-Output ""
Write-Output "[完成] $zipPath"
Write-Output "[内容] $count 个文件, $kb KB, 版本 $ver (versionCode $code)"
Write-Output "[SHA256] $sha"
