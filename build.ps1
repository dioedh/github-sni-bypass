# 模块基线 · 一键打包
# 用法: .\build.ps1            自动递增版本后打包
#       .\build.ps1 -NoBump    不改版本，原样打包
param([switch]$NoBump, [string]$Root)

$ErrorActionPreference = 'Stop'
if (-not $Root) { $Root = $PSScriptRoot }
$Root = (Resolve-Path -LiteralPath $Root).Path
$DistDir = Join-Path $Root 'dist'

# ---- 1. 静态检查 ----
# 单仓多模块：模块目录不必自带 tools\check.ps1，找不到时自动回退到仓库根共享的
# 模块基线\tools\check.ps1。检查规则只维护一份，改一次对所有模块生效。
$check = Join-Path $Root 'tools\check.ps1'
if (-not (Test-Path -LiteralPath $check)) {
    $shared = Join-Path $Root '..\..\模块基线\tools\check.ps1'
    if (Test-Path -LiteralPath $shared) { $check = (Resolve-Path -LiteralPath $shared).Path }
}
if (-not (Test-Path -LiteralPath $check)) { throw '缺少 tools\check.ps1（模块内与仓库共享路径均未找到）' }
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
$ver = $prop['version']
$code = [int]$prop['versionCode']

# ---- 3. 版本递增（每段一位，超 9 进位；versionCode +1）----
if (-not $NoBump) {
    $parts = @($ver -split '\.')
    $i = $parts.Count - 1
    while ($i -ge 0) {
        $n = [int]$parts[$i] + 1
        if ($n -le 9) { $parts[$i] = "$n"; break }
        $parts[$i] = '0'
        $i--
    }
    if ($i -lt 0) { $parts = @('1') + $parts }
    $ver = $parts -join '.'
    $code = $code + 1

    $newLines = foreach ($l in $lines) {
        if ($l -match '^\s*version\s*=') { "version=$ver" }
        elseif ($l -match '^\s*versionCode\s*=') { "versionCode=$code" }
        elseif ($l.Trim() -ne '') { $l }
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
$zipPath = Join-Path $DistDir ("{0}-{1}.zip" -f $id, $ver)
if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }

$excludeNames = @('build.ps1', 'install.zip', 'README.md', 'changelog.md', 'update.json', '.gitattributes', '.gitignore')
$excludeDirs = @('dist', 'tools', '.git', 'src')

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
        if ($skip) { continue }

        $isExec = ($rel -match '\.sh$') -or ($rel -match 'META-INF/com/google/android/(update-binary|updater-script)')
        $mode = if ($isExec) { [Convert]::ToInt32('100755', 8) } else { [Convert]::ToInt32('100644', 8) }

        $entry = $zip.CreateEntry($rel, [IO.Compression.CompressionLevel]::Optimal)
        $entry.LastWriteTime = $f.LastWriteTime
        $entry.ExternalAttributes = [int]($mode -shl 16)

        $bytes = [IO.File]::ReadAllBytes($f.FullName)
        $s = $entry.Open()
        $s.Write($bytes, 0, $bytes.Length)
        $s.Dispose()
        $count++
    }
} finally {
    $zip.Dispose()
    $fs.Dispose()
}

$kb = [math]::Round((Get-Item -LiteralPath $zipPath).Length / 1KB, 1)
Write-Output ""
Write-Output "[完成] $zipPath"
Write-Output "[内容] $count 个文件, $kb KB, 版本 $ver (versionCode $code)"
