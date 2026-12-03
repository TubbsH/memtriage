# Build the standalone Windows release: dist\memtriage\ and dist\memtriage-<version>-windows-x64.zip
# Usage (from the repo root, in the project's venv):  .\packaging\build.ps1
#
# Native tools (pip, PyInstaller) log to stderr, which Windows PowerShell 5.1 turns into
# errors, so failures are detected by exit code rather than $ErrorActionPreference.
$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

function Invoke-Step($what, [scriptblock]$cmd) {
    & $cmd
    if ($LASTEXITCODE -ne 0) { Write-Error "$what failed (exit $LASTEXITCODE)"; exit 1 }
}

Invoke-Step "pip install" { python -m pip install --quiet -e ".[gui,ghidra,build]" 2>&1 | Out-Host }
Invoke-Step "PyInstaller" {
    python -m PyInstaller --noconfirm --clean --log-level WARN --distpath dist `
        --workpath build packaging\memtriage.spec 2>&1 | Out-Host
}

# Smoke tests: the CLI and the bundled Volatility must both start.
Invoke-Step "memtriage-cli.exe --version" { & dist\memtriage\memtriage-cli.exe --version }
Invoke-Step "bundled Volatility" {
    # Collect all output first: cutting the pipeline short kills the process (exit -1).
    $help = & dist\memtriage\memtriage-cli.exe --volatility -h 2>&1
    if (-not ($help -match "windows\.malware\.malfind")) { $global:LASTEXITCODE = 1; return }
    Write-Host "bundled $($help[0])"
}

# The Ghidra stage must be in the bundle (PyGhidra + JPype's Java bridge); without them
# the release would quietly ship without it.
foreach ($need in @("dist\memtriage\_internal\pyghidra", "dist\memtriage\_internal\org.jpype.jar",
                    "dist\memtriage\_internal\memtriage\data\yara\memtriage_starter.yar")) {
    if (-not (Test-Path $need)) { Write-Error "missing from bundle: $need"; exit 1 }
}
if (-not (Get-ChildItem dist\memtriage\_internal -Filter "yara*.pyd" -ErrorAction SilentlyContinue)) {
    Write-Error "missing from bundle: the YARA engine (yara*.pyd)"; exit 1
}
Write-Host "bundled Ghidra stage (PyGhidra, JPype), YARA engine and starter rules"

$version = python -c "import memtriage; print(memtriage.__version__)"
$zip = "dist\memtriage-$version-windows-x64.zip"
if (Test-Path $zip) { Remove-Item $zip }
Compress-Archive -Path dist\memtriage -DestinationPath $zip
$size = [math]::Round((Get-Item $zip).Length / 1MB, 1)
Write-Host "Built $zip ($size MB)"
