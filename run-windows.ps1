# run-windows.ps1  --  Warpnest launcher for Windows (PowerShell 5.1)
#
# THE SHORT VERSION
#   Never run "go run main.go" or "go run sstp.go" on their own.
#     * sstp.go has no func main  -> "function main is undeclared in the main package"
#     * main.go alone            -> "undefined: sstpConfig" and friends, because
#                                   sstpConfig lives in sstp.go
#   Both files are ONE package. Build the package directory, not a single file.
#
#   .\run-windows.ps1              # GUI on http://127.0.0.1:8787/  (opens browser)
#   .\run-windows.ps1 -Sstp        # same GUI, starts with the MS-SSTP panel selected
#   .\run-windows.ps1 -Doctor      # one-shot: dial VPN Gate, check, print, exit
#   .\run-windows.ps1 -Exe         # just use the prebuilt .exe, no Go needed
#
# Examples with extra flags:
#   .\run-windows.ps1 -ArgList "-listen","0.0.0.0:8787"
#   .\run-windows.ps1 -ArgList "-sstp-list"
#   .\run-windows.ps1 -ArgList "-profile-save","japan1","-engine","sstp","-sstp-host","public-vpn-55.opengw.net"
#
# Quote the arguments (-ArgList "-listen","0.0.0.0:8787") or PowerShell 5.1 will
# read "-listen" as a parameter of this script.

[CmdletBinding()]
param(
    [string]   $GoDir     = "",                       # folder holding main.go + sstp.go + go.mod
    [string]   $Data      = "", # use the app's standard directory unless overridden
    [string]   $Listen    = "127.0.0.1:8787",
    [string]   $Host_     = "public-vpn-90.opengw.net",
    [string]   $User_     = "vpn",
    [string]   $Pass_     = "vpn",
    [string[]] $ArgList   = @(),
    [switch]   $Exe,
    [switch]   $Sstp,
    [switch]   $Doctor,
    [switch]   $Full,
    [switch]   $NoOpen,
    [switch]   $NoBrowserBuild
)

$ErrorActionPreference = "Stop"
function Step($m) { Write-Host "==> $m" -ForegroundColor Cyan }
function Ok($m)   { Write-Host "    $m" -ForegroundColor DarkGray }
function Die($m)  { Write-Host ""; Write-Host $m -ForegroundColor Red; exit 1 }

# ---------------------------------------------------------------- 0. where is the source
if (-not $GoDir) {
    $GoDir = $PSScriptRoot
    if (-not $GoDir) { $GoDir = (Get-Location).Path }
}
if (-not $Exe -and -not (Test-Path (Join-Path $GoDir "main.go"))) {
    Die "main.go not found in '$GoDir'. Pass -GoDir <folder that contains main.go and sstp.go>."
}
if (-not $Exe -and -not (Test-Path (Join-Path $GoDir "sstp.go"))) {
    Die "sstp.go not found in '$GoDir'. Both files are required: they are one package."
}
$GoDir = (Resolve-Path $GoDir).Path
Push-Location $GoDir
try {
$env:GOCACHE = Join-Path $GoDir ".go-build"
Ok "package: $GoDir"

# ---------------------------------------------------------------- 1. arguments
$args_ = @("-listen", $Listen)
if ($Data) { $args_ += "-data", $Data }
$args_ += $ArgList

if ($Sstp) {
    $args_ += "-engine", "sstp", "-sstp-host", $Host_, "-sstp-user", $User_, "-sstp-pass", $Pass_
}
if ($Doctor) {
    $args_ += "-doctor", "-sstp-host", $Host_, "-sstp-user", $User_, "-sstp-pass", $Pass_
}
if ($Full) { $args_ += "-full", "-tun" }
if ($NoOpen) { $args_ += "-open=false" }

# ---------------------------------------------------------------- 2. prebuilt exe path
if ($Exe) {
    $nativeArch = $env:PROCESSOR_ARCHITEW6432
    if (-not $nativeArch) { $nativeArch = $env:PROCESSOR_ARCHITECTURE }
    $targetArch = switch ($nativeArch.ToUpperInvariant()) {
        "AMD64" { "amd64" }
        "ARM64" { "arm64" }
        default { throw "No bundled binary for architecture '$nativeArch'." }
    }
    $cands = @("warpnest-windows-$targetArch.exe")
    $exePath = $null
    foreach ($c in $cands) {
        $p = Join-Path $GoDir $c
        if (Test-Path $p) { $exePath = $p; break }
    }
    if (-not $exePath) { Die "No warpnest-windows-*.exe in $GoDir. Drop -Exe to build from source." }
    Step "Running $exePath"
    & $exePath @args_
    exit $LASTEXITCODE
}

# ---------------------------------------------------------------- 3. go present?
$go = Get-Command go -ErrorAction SilentlyContinue
if (-not $go) {
    Write-Host ""
    Write-Host "Go is not on PATH." -ForegroundColor Yellow
    Write-Host "Either install Go 1.25+   : winget install --id GoLang.Go   (then reopen PowerShell)" -ForegroundColor White
    Write-Host "or use the prebuilt binary: .\run-windows.ps1 -Exe   (no Go needed)"        -ForegroundColor White
    exit 1
}
$ver = (& go version) -replace '.*go(\d+\.\d+(\.\d+)?).*', '$1'
Step "Go $ver"

# module must exist next to the .go files, otherwise Go walks up the tree and fails
if (-not (Test-Path (Join-Path $GoDir "go.mod"))) {
    Step "Creating go.mod (pinned dependency versions)"
    & go mod init warpnest | Out-Null
    $pins = @(
        "github.com/Diniboy1123/connect-ip-go@v0.0.0-20260613064811-66cba32d7d33",
        "github.com/quic-go/quic-go@v0.60.0",
        "github.com/refraction-networking/utls@v1.7.3",
        "github.com/cloudflare/circl@v1.5.0",
        "github.com/yosida95/uritemplate/v3@v3.0.2",
        "golang.org/x/net@v0.56.0",
        "golang.org/x/crypto@v0.53.0",
        "golang.org/x/sys@v0.46.0",
        "golang.org/x/text@v0.38.0",
        "golang.org/x/time@v0.7.0",
        "golang.zx2c4.com/wireguard@v0.0.0-20261024220952-b3bc704ef0ee",
        "gvisor.dev/gvisor@v0.0.0-20250503011706-39ed1f5ac29c"
    )
    Ok "downloading modules (~100 MB the first time)"
    & go get @pins
    if ($LASTEXITCODE -ne 0) { Die "go get failed. Try: go env -w GOPROXY=https://proxy.golang.org,direct" }
    & go mod tidy
    if ($LASTEXITCODE -ne 0) { Die "go mod tidy failed. Try: go clean -modcache" }
} else {
    Ok "go.mod found - reusing it"
}

# ---------------------------------------------------------------- 4. build and run
# NOTE the dot: "go build ." / "go run ." compiles the whole package
# (main.go AND sstp.go). "go run main.go" compiles one file and fails.
if ($NoBrowserBuild -or $Doctor) {
    $out = Join-Path $GoDir "warpnest.exe"
    Step "Building $out"
    & go build -o $out .
    if ($LASTEXITCODE -ne 0) { Die "build failed - see the errors above" }
    Step "Running .\warpnest.exe"
    & $out @args_
    exit $LASTEXITCODE
}

Step "Building and running the package"
Write-Host "    GUI: http://$Listen/   (Ctrl+C to stop)" -ForegroundColor DarkGray
Write-Host ""
& go run . @args_
exit $LASTEXITCODE
} finally {
    Pop-Location
}
