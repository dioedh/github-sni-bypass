# 模块基线 · 一键打包
# 用法: .\build.ps1            在 modules\ 下自动递增版本后打包；骨架模板目录保持原版本
#       .\build.ps1 -Bump      强制递增版本（任何目录）
#       .\build.ps1 -NoBump    不改版本，原样打包
param([switch]$NoBump, [switch]$Bump, [string]$Root)

$ErrorActionPreference = 'Stop'
if (-not $Root) { $Root = Split-Path -Parent $PSScriptRoot }
$Root = (Resolve-Path -LiteralPath $Root).Path
$DistDir = Join-Path $Root 'dist'

# ---- 0. 产物留存：dist 历史版本一律全保留（R31 / 执行者约束 §18）----
# 这里不删任何旧包：旧包是回滚锚点和追溯源码的依据（§28）。任何"攒多了就清"的处理都禁止。

# ---- 0.5 出包必须对应一个提交 ----
# v5.7.9 现场事故：设备包 build-info 记 commit=d74047d，仓库全部分支 103 个提交里都查不到这个对象，
# 包内 34 个文件有 29 个与 HEAD 字节不同——包是从「未提交、后来又被丢弃的工作区」打出来的。
# 装上出问题就回不到当时的源码，这比包本身坏更难查。
# 判据：工作区必须干净；唯一允许的改动是 module.prop（版本号由本脚本写回）。
# 不干净就拒绝出包并点名文件，不许打一个 dirty 包再标「同版本重打」。
$gitHead = ''
$gitBranch = ''
$gitDirty = @()
if (Get-Command git -ErrorAction SilentlyContinue) {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $topOut = & git -C $Root rev-parse --show-toplevel 2>$null
    if ($LASTEXITCODE -eq 0 -and $topOut) {
        $gitHead = ((& git -C $Root rev-parse HEAD 2>$null) | Out-String).Trim()
        $gitBranch = ((& git -C $Root rev-parse --abbrev-ref HEAD 2>$null) | Out-String).Trim()
        $st = & git -C $Root status --porcelain -- . 2>$null
        $gitDirty = @($st | Where-Object { "$_".Trim() -ne '' } | ForEach-Object { "$_".Trim() })
    }
    # 外部命令的退出码会漏给调用方，这里显式归零
    $global:LASTEXITCODE = 0
    $ErrorActionPreference = $prevEap
} else {
    throw '未安装 git：出包必须能记录对应的提交，装好 git 再出包。'
}
if (-not $gitHead) {
    throw ("$Root 不是 git 工作区：出包必须对应一个提交，否则装上出问题无法回溯源码。")
}
$gitBad = @($gitDirty | Where-Object { $_ -notmatch '\smodule\.prop$' })
if ($gitBad.Count -gt 0) {
    throw ("工作区不干净，拒绝出包（打出的包将无法对应任何提交）：`n  " + ($gitBad -join "`n  ") + "`n先把改动提交，再出包。")
}
$dirtyNote = ''
if ($gitDirty.Count -gt 0) { $dirtyNote = "，待写回：$($gitDirty -join ';')" }
Write-Output ("[提交] {0} ({1}){2}" -f $gitHead, $gitBranch, $dirtyNote)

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
$ver = $prop['version']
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
    $parts = @(($ver -replace '^v', '') -split '\.')
    # 末位加 1，段值超过 9 就归零向高位进。最高位没有上限：
    # 9.9.9 -> 10.0.0，段数不变，不额外加段。
    $i = $parts.Count - 1
    while ($i -ge 0) {
        $n = [int]$parts[$i] + 1
        if ($n -le 9 -or $i -eq 0) { $parts[$i] = "$n"; break }
        $parts[$i] = '0'
        $i--
    }
    $ver = $vp + ($parts -join '.')
    $code = $code + 1

    $newLines = foreach ($l in $lines) {
        if ($l -match '^\s*version\s*=') { "version=$ver" }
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
# 包名 = <id>-v<主>.<次>.<修>.zip，与骨架 R31 判据同一口径（check.ps1 只认这个形状）。
# 唯一键是 version 本身：本脚本第 3 段只做递增，version 与 versionCode 一一对应且同步 +1，
# 所以「同名」只可能是同一版本重打，那本来就该覆盖。
# 历史上 361 事故是封版名「5 系最终预览版」不含数字，全都没数字才会互相覆盖；
# 现在 version 恒为 v<主>.<次>.<修> 形状，带数字，不再有这个问题，versionCode 不必再进文件名。
# 防止手填造成撞名：下面直接比对已存在包的内嵌 module.prop 版本，不一致就换个名字不覆盖。
$zipPath = Join-Path $DistDir ("{0}-{1}.zip" -f $id, $ver)
if (Test-Path -LiteralPath $zipPath) {
    $oldVer = ''
    try {
        $oz = [IO.Compression.ZipFile]::OpenRead($zipPath)
        $oe = $oz.Entries | Where-Object { $_.FullName -eq 'module.prop' } | Select-Object -First 1
        if ($null -ne $oe) {
            $sr = New-Object IO.StreamReader($oe.Open())
            $oldTxt = $sr.ReadToEnd(); $sr.Close()
            $m = [regex]::Match($oldTxt, '(?m)^versionCode=(\d+)\s*$')
            if ($m.Success) { $oldVer = $m.Groups[1].Value }
        }
        $oz.Dispose()
    } catch { $oldVer = '' }
    if ($oldVer -ne '' -and $oldVer -ne "$code") {
        $zipPath = Join-Path $DistDir ("{0}-{1}-{2}.zip" -f $id, $ver, $code)
        Write-Output "[包名] 已存在同名包但 versionCode=$oldVer ≠ 当前 $code，改存 $([IO.Path]::GetFileName($zipPath))，不覆盖"
    } else {
        Remove-Item -LiteralPath $zipPath -Force
    }
}

# 排除按"规则"来，不靠文件名清单：清单法漏一个名字，那个文件就会跟着包上手机。
# 加一个 install-adb.ps1 就得回来补一行，漏掉的代价是开发脚本被发到用户设备上执行。
$excludeNames = @('install.zip', '.gitattributes', '.gitignore', 'placeholder')
$excludeDirs = @('dist', 'tools', '.git', 'src', 'run', 'docs')   # run/ 是运行时打点目录，属设备侧产物；docs/ 是开发文档，不进包
$excludeExt = @('.ps1', '.md')   # 开发侧脚本与文档，一律不进包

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

        # bin/ 下无扩展名的可执行二进制（ghrp/ciadpi）不是 .sh，打包层必须显式判 0755；
        # 否则 zip 落 0644，装机后缺运行时补权的那个二进制直接起不来（实测 ghrp 0644  rc=1）。
        # cert-helper.dex 由 app_process 加载，不直接执行，保持 0644，不在此列。
        $isExec = ($rel -match '\.sh$') -or ($rel -match '^bin/(ghrp|ciadpi)$') -or ($rel -match 'META-INF/com/google/android/(update-binary|updater-script)')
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

    # ---- 构建信息：只用于排错，不参与模块运行 ----
    # commit 记全 40 位：短 sha 就是这次事故的入口——包上写着 d74047d，仓库里查不到这个对象。
    # 同时记分支与脏文件清单，装上出问题时能对上「哪次提交 + 工作区有没有被改」。
    $infoLines = @(
        "id=$id",
        "version=$ver",
        "versionCode=$code",
        "built=$((Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz'))",
        "host=$env:COMPUTERNAME",
        "commit=$gitHead",
        "branch=$gitBranch",
        "dirty=$($gitDirty -join ';')"
    )
    $ib = [Text.Encoding]::UTF8.GetBytes(($infoLines -join "`n") + "`n")
    $bi = $zip.CreateEntry('build-info.txt', [IO.Compression.CompressionLevel]::Optimal)
    $bi.ExternalAttributes = [int]([Convert]::ToInt32('100644', 8) -shl 16)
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

# ---- 5.5 产物留存：不做任何清理，历史版本全保留（R31）----

Write-Output ""
Write-Output "[完成] $zipPath"
Write-Output "[内容] $count 个文件, $kb KB, 版本 $ver (versionCode $code)"
Write-Output "[SHA256] $sha"
