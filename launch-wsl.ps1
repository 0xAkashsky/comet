# Starts the Comet web console inside WSL from Windows.
#   .\launch-wsl.ps1                  normal use: every configured provider and model
#   .\launch-wsl.ps1 -TestMode        development: only composer-2.5 can run (COMET_TEST_ONLY_COMPOSER=1)
#   -Distribution, -Python and -Port override the defaults. Nothing is installed automatically.
param(
    [string]$Distribution = 'Ubuntu',
    [string]$Python = '',
    [ValidateRange(1, 65535)][int]$Port = 8770,
    [switch]$TestMode
)
$ErrorActionPreference = 'Stop'
$cometLaunchRoot = $PSScriptRoot
if (-not $Python) {
    $cometDetectedPython = & wsl.exe -d $Distribution --cd $cometLaunchRoot -- sh -c 'if test -x .venv/bin/python; then echo .venv/bin/python; elif test -x ~/.local/share/comet2/venv/bin/python; then echo ~/.local/share/comet2/venv/bin/python; else command -v python3; fi'
    if ($LASTEXITCODE -ne 0 -or -not $cometDetectedPython) { throw 'No WSL Python found. Install Comet inside WSL first (see README), or supply -Python.' }
    $Python = ($cometDetectedPython -join "`n").Trim()
}
if ($TestMode) {
    & wsl.exe -d $Distribution --cd $cometLaunchRoot -- env COMET_TEST_ONLY_COMPOSER=1 $Python -m comet web --port $Port
} else {
    & wsl.exe -d $Distribution --cd $cometLaunchRoot -- $Python -m comet web --port $Port
}
if ($LASTEXITCODE -ne 0) { throw "Comet exited with code $LASTEXITCODE" }
