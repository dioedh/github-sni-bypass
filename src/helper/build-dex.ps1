# 模块基线 · cert-helper.dex 重建
# 为什么存在：bin\cert-helper.dex 是装进设备执行的二进制，源在 src\helper\CertHelper.java。
# 没有这个脚本时，"改了 Java 但装的还是旧 dex"没有任何人能发现——旧 dex 不报错，只是照旧行为。
# 用法: .\src\helper\build-dex.ps1
#       .\src\helper\build-dex.ps1 -Javac <path> -AndroidJar <path> -D8 <path>
param(
    [string]$Javac,
    [string]$AndroidJar,
    [string]$D8,
    [int]$MinApi = 29
)

$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$module = Split-Path -Parent (Split-Path -Parent $here)
$src = Join-Path $here 'CertHelper.java'
$out = Join-Path $module 'bin\cert-helper.dex'
if (-not (Test-Path -LiteralPath $src)) { throw "缺少源码: $src" }

function Pick-Javac {
    if ($Javac -and (Test-Path -LiteralPath $Javac)) { return $Javac }
    $c = @(
        'D:\AndroidToolchain\jdk-17.0.21.1+2\bin\javac.exe',
        'D:\jdk21\bin\javac.exe',
        'D:\实用软件\AndroidBuild\jdk\bin\javac.exe'
    )
    foreach ($p in $c) { if (Test-Path -LiteralPath $p) { return $p } }
    $onPath = Get-Command javac -ErrorAction SilentlyContinue
    if ($onPath) { return $onPath.Source }
    throw '找不到 javac，用 -Javac 指定'
}

function Pick-Jar {
    if ($AndroidJar -and (Test-Path -LiteralPath $AndroidJar)) { return $AndroidJar }
    $roots = @(
        'D:\sdk\platforms',
        'D:\实用软件\AndroidBuild\sdk\platforms',
        'D:\AndroidToolchain'
    )
    $all = @()
    foreach ($r in $roots) {
        if (Test-Path -LiteralPath $r) {
            $all += @(Get-ChildItem -LiteralPath $r -Recurse -Filter android.jar -File -ErrorAction SilentlyContinue)
        }
    }
    if (-not $all) { throw '找不到 android.jar，用 -AndroidJar 指定' }
    # 取版本号最大的那份，避免用到低版本 api
    $best = $all | Sort-Object { [int](([regex]::Match($_.DirectoryName, 'android-(\d+)').Groups[1].Value) -replace '','0') } -Descending | Select-Object -First 1
    return $best.FullName
}

function Pick-D8 {
    if ($D8 -and (Test-Path -LiteralPath $D8)) { return $D8 }
    $c = @(
        'D:\sdk\build-tools\36.0.0\d8.bat',
        'D:\AndroidToolchain\android-14\d8.bat',
        'D:\实用软件\AndroidBuild\sdk\build-tools\34.0.0\d8.bat'
    )
    foreach ($p in $c) { if (Test-Path -LiteralPath $p) { return $p } }
    throw '找不到 d8，用 -D8 指定'
}

$javac = Pick-Javac
$jar = Pick-Jar
$d8 = Pick-D8
Write-Output "[工具] javac=$javac"
Write-Output "[工具] android.jar=$jar"
Write-Output "[工具] d8=$d8"

# 中间产物放系统临时目录，不进仓库（执行者约束 §8）
$tmp = Join-Path $env:TEMP ("certhlp_" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp -Force | Out-Null
try {
    $classes = Join-Path $tmp 'classes'
    New-Item -ItemType Directory -Path $classes -Force | Out-Null
    $env:JAVA_HOME = Split-Path -Parent (Split-Path -Parent $javac)
    $env:PATH = "$env:JAVA_HOME\bin;$env:PATH"

    & $javac -source 8 -target 8 -bootclasspath $jar -encoding UTF-8 -d $classes $src
    if ($LASTEXITCODE -ne 0) { throw "javac 失败 (exit $LASTEXITCODE)" }

    # d8（R8 8.x）不接受裸 class 目录（Unsupported source file type），先打 jar
    $jarPack = Join-Path $tmp 'classes.jar'
    & (Join-Path $env:JAVA_HOME 'bin\jar.exe') cf $jarPack -C $classes .
    if ($LASTEXITCODE -ne 0) { throw "jar 打包失败 (exit $LASTEXITCODE)" }

    $dexOut = Join-Path $tmp 'dex'
    New-Item -ItemType Directory -Path $dexOut -Force | Out-Null
    & $d8 --lib $jar --min-api $MinApi --output $dexOut $jarPack
    if ($LASTEXITCODE -ne 0) { throw "d8 失败 (exit $LASTEXITCODE)" }

    $dex = Join-Path $dexOut 'classes.dex'
    if (-not (Test-Path -LiteralPath $dex)) { throw "d8 未产出 classes.dex" }
    Copy-Item -LiteralPath $dex -Destination $out -Force
    $f = Get-Item -LiteralPath $out
    Write-Output ("[完成] bin\cert-helper.dex {0} bytes sha256={1}" -f $f.Length, (Get-FileHash -LiteralPath $out -Algorithm SHA256).Hash.ToLower())
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
