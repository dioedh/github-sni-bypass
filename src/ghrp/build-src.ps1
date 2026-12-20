# 模块基线 · ghrp 重建（Android/arm64）
# 为什么存在：bin\ghrp 是装进设备执行的反代主进程，源在 src\ghrp\main.go。
# 没有这个脚本时，"改了 Go 但装的还是旧二进制"没有任何人能发现——旧二进制不报错，只是照旧行为。
# 交叉编译必须 CGO_ENABLED=0：设备侧不允许依赖任何 libc 动态库，产物自包含。
# 用法: .\src\ghrp\build-src.ps1
#       .\src\ghrp\build-src.ps1 -Go <path>\go.exe -NoCopy
param(
    [string]$Go,
    [switch]$NoCopy
)

$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$module = Split-Path -Parent (Split-Path -Parent $here)
$out = Join-Path $module 'bin\ghrp'

function Pick-Go {
    if ($Go -and (Test-Path -LiteralPath $Go)) { return $Go }
    $c = @(
        'D:\实用软件\Go\bin\go.exe',
        'C:\Program Files\Go\bin\go.exe',
        'D:\Go\bin\go.exe'
    )
    foreach ($p in $c) { if (Test-Path -LiteralPath $p) { return $p } }
    $onPath = Get-Command go -ErrorAction SilentlyContinue
    if ($onPath) { return $onPath.Source }
    throw '找不到 go，用 -Go 指定'
}

$goExe = Pick-Go
Write-Output "[工具] go=$goExe"
Write-Output ("[工具] " + (& $goExe version))

# 中间产物放系统临时目录，不进仓库（执行者约束 §8）
$tmp = Join-Path $env:TEMP ("ghrp_" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp -Force | Out-Null
$built = Join-Path $tmp 'ghrp'
try {
    $env:CGO_ENABLED = '0'
    $env:GOOS = 'linux'
    $env:GOARCH = 'arm64'
    $env:GOFLAGS = ''

    Push-Location $here
    try {
        & $goExe vet ./...
        if ($LASTEXITCODE -ne 0) { throw "go vet 失败 (exit $LASTEXITCODE)" }

        # -buildvcs=false：默认会把 commit 号与「工作树是否脏」嵌进二进制，导致同一份源码
        # 在不同目录、不同提交状态下编出不同字节，「包内 bin\ghrp 是否等于仓库源码」永远核对不了。
        # 已出过：bin\ghrp 带 vcs.modified=true、vcs.revision 停在上一个提交，无法证明它是不是当前源码。
        & $goExe build -buildvcs=false -trimpath -ldflags '-s -w' -o $built .
        if ($LASTEXITCODE -ne 0) { throw "go build 失败 (exit $LASTEXITCODE)" }
    } finally {
        Pop-Location
    }

    if (-not (Test-Path -LiteralPath $built)) { throw "go build 未产出二进制" }
    $f = Get-Item -LiteralPath $built
    # 判据：产物必须是 ELF aarch64 且自包含（CGO 关掉后才是静态单文件）
    if ($f.Length -lt 4MB) { throw ("产物过小({0} bytes)，疑似构建参数错" -f $f.Length) }
    $magic = [System.IO.File]::ReadAllBytes($built)[0..3]
    if (-not ($magic[0] -eq 0x7F -and $magic[1] -eq 0x45 -and $magic[2] -eq 0x4C -and $magic[3] -eq 0x46)) {
        throw '产物不是 ELF'
    }

    if ($NoCopy) {
        Write-Output ("[完成] 临时产物 {0} {1} bytes sha256={2}" -f $built, $f.Length, (Get-FileHash -LiteralPath $built -Algorithm SHA256).Hash.ToLower())
    } else {
        Copy-Item -LiteralPath $built -Destination $out -Force
        $o = Get-Item -LiteralPath $out
        Write-Output ("[完成] bin\ghrp {0} bytes sha256={1}" -f $o.Length, (Get-FileHash -LiteralPath $out -Algorithm SHA256).Hash.ToLower())
    }
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
