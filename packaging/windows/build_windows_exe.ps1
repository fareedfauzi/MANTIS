<#
.SYNOPSIS
    Builds a portable Windows --onedir package (dist\MANTIS\MANTIS.exe).
.DESCRIPTION
    Compiles packaging\windows\mantis_launcher.py with PyInstaller and stages
    backend/ (excluding local DBs/secrets/caches), tracked seed data, frontend/,
    VERSION, LICENSE, and .env.example next to MANTIS.exe.
#>
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$SpecFile = Join-Path $PSScriptRoot "mantis.spec"
$DistDir  = Join-Path $RepoRoot "dist\MANTIS"
$WorkDir  = Join-Path $RepoRoot "build\pyinstaller-windows"

Write-Host "[1/4] Running PyInstaller (--onedir)..." -ForegroundColor Cyan
Push-Location $RepoRoot
try {
    python -m PyInstaller --noconfirm --clean --workpath $WorkDir --distpath (Join-Path $RepoRoot "dist") $SpecFile
    if ($LASTEXITCODE -ne 0) {
        throw "PyInstaller failed with exit code $LASTEXITCODE"
    }
} finally {
    Pop-Location
}

Write-Host "[2/4] Staging backend/ source modules (excluding data/, tests/, __pycache__/)..." -ForegroundColor Cyan
$DestBackend = Join-Path $DistDir "backend"
if (Test-Path $DestBackend) { Remove-Item -Recurse -Force $DestBackend }
New-Item -ItemType Directory -Force -Path $DestBackend | Out-Null

$SrcBackend = Join-Path $RepoRoot "backend"
$SkipDirs = @("data", "__pycache__", "tests", "scripts")
Get-ChildItem -Path $SrcBackend -Force | ForEach-Object {
    if ($_.PSIsContainer) {
        if ($SkipDirs -notcontains $_.Name) {
            Copy-Item -Path $_.FullName -Destination (Join-Path $DestBackend $_.Name) -Recurse -Force
        }
    } else {
        if ($_.Name -notlike "test_*.py" -and $_.Extension -ne ".pyc") {
            Copy-Item -Path $_.FullName -Destination (Join-Path $DestBackend $_.Name) -Force
        }
    }
}
# Remove nested __pycache__ directories inside copied backend packages
Get-ChildItem -Path $DestBackend -Recurse -Directory -Filter "__pycache__" -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force

Write-Host "[3/4] Staging clean tracked seed files into backend/data/ (no local DBs or secrets)..." -ForegroundColor Cyan
$DestData = Join-Path $DestBackend "data"
New-Item -ItemType Directory -Force -Path $DestData | Out-Null

$SeedItems = @(
    "auto_update_state.json",
    "cti_catalog.json",
    "cti_feeds.txt",
    "feeds.json",
    "sec_feeds_full.xml",
    "x_monitor_accounts_seed.txt",
    "yara_deleted_rules.json",
    "c2_hunting_rules"
)
foreach ($item in $SeedItems) {
    $src = Join-Path $SrcBackend "data\$item"
    if (Test-Path $src) {
        Copy-Item -Path $src -Destination (Join-Path $DestData $item) -Recurse -Force
    }
}
$EmptyDirs = @(
    "binary_lab\jobs",
    "binary_lab\output",
    "binary_lab\temp",
    "binary_lab\uploads",
    "misp",
    "pocindex",
    "reports",
    "temp",
    "yara-rules"
)
foreach ($d in $EmptyDirs) {
    New-Item -ItemType Directory -Force -Path (Join-Path $DestData $d) | Out-Null
}

Write-Host "[4/4] Staging frontend/ and root metadata files..." -ForegroundColor Cyan
$DestFrontend = Join-Path $DistDir "frontend"
if (Test-Path $DestFrontend) { Remove-Item -Recurse -Force $DestFrontend }
Copy-Item -Path (Join-Path $RepoRoot "frontend") -Destination $DestFrontend -Recurse -Force

foreach ($meta in @("VERSION", "LICENSE", ".env.example")) {
    $src = Join-Path $RepoRoot $meta
    if (Test-Path $src) {
        Copy-Item -Path $src -Destination (Join-Path $DistDir $meta) -Force
    }
}

$ExePath = Join-Path $DistDir "MANTIS.exe"
if (-not (Test-Path $ExePath)) {
    throw "Expected output not found: $ExePath"
}
$SizeMB = [math]::Round(((Get-ChildItem -Path $DistDir -Recurse -File | Measure-Object -Property Length -Sum).Sum / 1MB), 1)
Write-Host ""
Write-Host "Build complete!" -ForegroundColor Green
Write-Host "  Executable : $ExePath"
Write-Host "  Bundle size: $SizeMB MB (portable folder: $DistDir)"
