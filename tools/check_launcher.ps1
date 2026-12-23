# Offline launcher check: shadow WSL, so no browser, server or model is launched.
$ErrorActionPreference = 'Stop'
$global:cometLauncherCalls = [System.Collections.Generic.List[object]]::new()
function wsl.exe {
    $global:cometLauncherCalls.Add(@($args))
    $global:LASTEXITCODE = 0
    if ($args -contains 'sh') { '.venv/bin/python' }
}
$cometLauncher = Join-Path $PSScriptRoot '..\launch-wsl.ps1'
$cometExpectedRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
& $cometLauncher -Distribution TestDistribution -Port 8771 -TestMode
if ($global:cometLauncherCalls.Count -ne 2) { throw 'Expected Python detection and launch.' }
$cometLaunchCall = $global:cometLauncherCalls[1]
if ($cometLaunchCall[$cometLaunchCall.IndexOf('--cd') + 1] -ne $cometExpectedRoot) { throw 'Checkout path was not derived dynamically.' }
foreach ($cometRequired in @('TestDistribution', '.venv/bin/python', 'COMET_TEST_ONLY_COMPOSER=1', '8771')) {
    if ($cometLaunchCall -notcontains $cometRequired) { throw "Missing argument: $cometRequired" }
}
$global:cometLauncherCalls.Clear()
# Without -TestMode users get every configured model: the Composer-only flag must not be passed.
& $cometLauncher -Distribution TestDistribution -Port 8772
$cometLaunchCall = $global:cometLauncherCalls[1]
if ($cometLaunchCall -contains 'COMET_TEST_ONLY_COMPOSER=1') { throw 'Normal launch must not force Composer-only test mode.' }
foreach ($cometRequired in @('TestDistribution', '.venv/bin/python', 'web', '8772')) {
    if ($cometLaunchCall -notcontains $cometRequired) { throw "Missing argument: $cometRequired" }
}
$global:cometLauncherCalls.Clear()
& $cometLauncher -Python '/custom environment/bin/python' -Port 9000
if ($global:cometLauncherCalls.Count -ne 1) { throw 'Explicit Python should skip detection.' }
if ($global:cometLauncherCalls[0] -notcontains '/custom environment/bin/python') { throw 'Explicit Python path was not preserved as one argument.' }
Remove-Variable -Name cometLauncherCalls -Scope Global
'Verified: WSL launcher derives its directory, keeps test mode opt-in and preserves configurable Python arguments.'
