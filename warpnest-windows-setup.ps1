# Build the complete package with its supplied dependency lock files (PowerShell 5.1).
# -Fresh rebuilds packages without deleting directories.
[CmdletBinding()]
param(
    [string] $Source = "",
    [string] $WorkDir = "",
    [string[]] $ArgList = @(),
    [switch] $NoRun,
    [switch] $Fresh
)
$ErrorActionPreference = "Stop"
$scriptDir = $PSScriptRoot
if (-not $scriptDir) { $scriptDir = (Get-Location).Path }
if (-not $Source) { $Source = Join-Path $scriptDir "main.go" }
if (-not $WorkDir) { $WorkDir = Join-Path $scriptDir "warpnest-build" }
$Source = (Resolve-Path -LiteralPath $Source).Path
$sourceDir = Split-Path -Parent $Source
foreach ($name in @("sstp.go", "go.mod", "go.sum")) {
    if (-not (Test-Path -LiteralPath (Join-Path $sourceDir $name) -PathType Leaf)) {
        throw "Missing $name beside $Source. Keep both source files and both module files together."
    }
}
if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    throw "Install Go 1.25 or newer, then reopen PowerShell."
}
$version = & go version
if ($LASTEXITCODE -ne 0) { throw "Cannot run Go." }
Write-Host $version
if (-not (Test-Path -LiteralPath $WorkDir)) {
    New-Item -ItemType Directory -Path $WorkDir | Out-Null
}
$WorkDir = (Resolve-Path -LiteralPath $WorkDir).Path
$env:GOCACHE = Join-Path $WorkDir ".go-build"
foreach ($entry in @(
    @{ From = $Source; Name = "main.go" },
    @{ From = (Join-Path $sourceDir "sstp.go"); Name = "sstp.go" },
    @{ From = (Join-Path $sourceDir "go.mod"); Name = "go.mod" },
    @{ From = (Join-Path $sourceDir "go.sum"); Name = "go.sum" }
)) {
    $dest = Join-Path $WorkDir $entry.Name
    if (-not [string]::Equals($entry.From, $dest, [StringComparison]::OrdinalIgnoreCase)) {
        Copy-Item -LiteralPath $entry.From -Destination $dest -Force
    }
}
Push-Location $WorkDir
try {
    $buildArgs = @("build", "-mod=readonly", "-o", "warpnest.exe")
    if ($Fresh) { $buildArgs += "-a" }
    $buildArgs += "."
    & go @buildArgs
    if ($LASTEXITCODE -ne 0) { throw "Build failed. See Go's errors above." }
    $binary = Join-Path $WorkDir "warpnest.exe"
    Write-Host "Built: $binary" -ForegroundColor Green
    if (-not $NoRun) {
        & $binary @ArgList
        exit $LASTEXITCODE
    }
} finally {
    Pop-Location
}
