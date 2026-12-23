# Installs Comet on Windows by running install.sh inside WSL.
#   .\install.ps1
#   .\install.ps1 -Distribution Ubuntu
param(
    [string]$Distribution = ''
)
$ErrorActionPreference = 'Stop'
$cometRepo = $PSScriptRoot

if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
    throw 'WSL is not installed. Run "wsl --install -d Ubuntu" in an administrator terminal, reboot, then rerun this script.'
}

if (-not $Distribution) {
    $raw = (& wsl.exe --list --quiet) 2>$null
    $names = @($raw -replace "`0", '' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($names.Count -eq 0) {
        throw 'No WSL distribution is installed. Run "wsl --install -d Ubuntu", reboot, then rerun this script.'
    }
    if ($names -contains 'Ubuntu') {
        $Distribution = 'Ubuntu'
    } else {
        $Distribution = $names[0]
    }
}

& wsl.exe -d $Distribution --cd $cometRepo -- sh ./install.sh
if ($LASTEXITCODE -ne 0) {
    throw "Comet installation failed inside WSL '$Distribution' (exit code $LASTEXITCODE)."
}

$wslInfo = & wsl.exe -d $Distribution -- sh -c 'printf "%s\n%s\n" "$HOME/.config/comet2/credentials.env" "$(wslpath -w "$HOME/.config/comet2/credentials.env" 2>/dev/null || true)"'
$infoLines = @($wslInfo -replace "`0", '' | ForEach-Object { $_.Trim() })
$credWsl = if ($infoLines.Count -ge 1 -and $infoLines[0]) { $infoLines[0] } else { '~/.config/comet2/credentials.env' }
$credWin = if ($infoLines.Count -ge 2) { $infoLines[1] } else { '' }
$repoWsl = (& wsl.exe -d $Distribution --cd $cometRepo -- pwd) -replace "`0", ''
if ($LASTEXITCODE -ne 0 -or -not $repoWsl) { $repoWsl = $cometRepo }
$repoWsl = $repoWsl.Trim()

Write-Host ''
Write-Host 'Next steps (Windows):'
Write-Host "  1. Add an API key inside WSL:"
Write-Host "       wsl -d $Distribution nano `"$credWsl`""
if ($credWin) {
    Write-Host "     Windows path: $credWin"
}
Write-Host '     Uncomment CURSOR_API_KEY= and paste your key (or OPENAI_API_KEY / ANTHROPIC_API_KEY).'
Write-Host '  2. Verify the installation (runs no model):'
Write-Host "       wsl -d $Distribution --cd `"$repoWsl`" .venv/bin/python -m comet doctor"
Write-Host '  3. Launch the Comet console:'
Write-Host "       .\launch-wsl.ps1 -Distribution $Distribution"
Write-Host '     Then open http://localhost:8770'
