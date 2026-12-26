# On a real Windows (GitHub's own throwaway machine, .github/workflows/windows-policy-test.yml): the SOC 2 sign-in checks
# (sca/sca_soc2_windows.yml, 3003-3005) say what this computer is really set to, and the account lockout fix
# (nixguard-harden.ps1) reads, changes and puts back the real policy. It CHANGES this computer's sign-in policy: never run
# it on a computer someone uses.
# Run: powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests/real/windows-policy.ps1
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'This changes the sign-in policy of the computer it runs on. It is for a throwaway machine only.' }
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$script:Fails = 0
function Check([string]$Name, $Want, $Got) {
    if ([string]$Want -ceq [string]$Got) { Write-Host "ok $Name" } else { $script:Fails++; Write-Host "not ok $Name - wanted [$Want], got [$Got]" }
}
function Set-Accounts { & net.exe accounts @args | Out-Null; if ($LASTEXITCODE -ne 0) { throw "net accounts $args failed" } }
function Set-Logon([string]$Success, [string]$Failure) {
    & auditpol.exe /set '/subcategory:{0CCE9215-69AE-11D9-BED3-505054503030}' "/success:$Success" "/failure:$Failure" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'auditpol /set failed' }
}

# The rules as they stand in the policy file, run as Wazuh runs them: no shell, and the 32-bit PowerShell, because the
# agent is a 32-bit program.
$rules = @{}
$id = 0
foreach ($line in (Get-Content (Join-Path $root 'sca/sca_soc2_windows.yml'))) {
    if ($line -match '^  - id: (\d+)') { $id = [int]$Matches[1]; $rules[$id] = @() }
    if ($line -match "^      - 'c:(.+)'\s*$") { $rules[$id] += $Matches[1].Replace("''", "'") }
}
function Test-Pattern([string]$Pattern, [string]$Line) {
    if ($Pattern -match '^r:(.+)$') { return $Line -cmatch $Matches[1] }
    if ($Pattern -notmatch '^n:(.+) compare (>=|<=|>) (\d+)$') { throw "a pattern this test cannot read: $Pattern" }
    $regex = $Matches[1]; $op = $Matches[2]; $than = [int]$Matches[3]
    if ($Line -cnotmatch $regex) { return $false }
    $n = [int]$Matches[1]
    switch ($op) { '>=' { return $n -ge $than } '<=' { return $n -le $than } '>' { return $n -gt $than } }
}
function Get-Verdict([int]$Id) {
    foreach ($rule in $rules[$Id]) {
        $command, $patterns = $rule -split ' -> ', 2
        if ($command -notmatch '^powershell\.exe (.+)$') { throw "a command this test cannot run: $command" }
        $start = New-Object Diagnostics.ProcessStartInfo
        $start.FileName = Join-Path $env:SystemRoot 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe'
        $start.Arguments = $Matches[1]; $start.UseShellExecute = $false; $start.RedirectStandardOutput = $true
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $p = [Diagnostics.Process]::Start($start)
        $out = $p.StandardOutput.ReadToEnd(); $p.WaitForExit()
        Write-Host "   $Id printed [$($out.Trim())] in $([int]$clock.ElapsedMilliseconds) ms"
        # Wazuh gives a command 30 seconds.
        if ($clock.Elapsed.TotalSeconds -gt 20) { return 'too slow' }
        $lines = @($out -split "`r?`n" | Where-Object { $_ -ne '' })
        if (-not @($lines | Where-Object { $l = $_; -not @($patterns -split ' && ' | Where-Object { -not (Test-Pattern $_ $l) }).Count }).Count) { return 'failed' }
    }
    return 'passed'
}
foreach ($n in 3003, 3004, 3005) { Check "check $n has a rule" 1 $rules[$n].Count }

$before = @(Get-ChildItem $env:TEMP -Filter 'nixguard-audit-*').Count
foreach ($case in @(0, 'failed'), @(7, 'failed'), @(8, 'passed'), @(14, 'passed')) { Set-Accounts "/minpwlen:$($case[0])"; Check "password length $($case[0])" $case[1] (Get-Verdict 3003) }
Set-Accounts /lockoutthreshold:5
Set-Accounts /lockoutduration:30
Set-Accounts /lockoutwindow:30
foreach ($case in @(0, 'failed'), @(1, 'passed'), @(5, 'passed'), @(6, 'failed'), @(10, 'failed')) { Set-Accounts "/lockoutthreshold:$($case[0])"; Check "lockout after $($case[0])" $case[1] (Get-Verdict 3004) }
foreach ($case in @('disable', 'disable', 'failed'), @('enable', 'disable', 'failed'), @('disable', 'enable', 'failed'), @('enable', 'enable', 'passed')) {
    Set-Logon $case[0] $case[1]; Check "logon audit, success $($case[0]), failure $($case[1])" $case[2] (Get-Verdict 3005)
}
Check 'no audit file is left behind' $before @(Get-ChildItem $env:TEMP -Filter 'nixguard-audit-*').Count

# The fix, with the real policy: what it reads is what was set, and Undo puts exactly that back.
. (Join-Path $root 'windows/active-response/nixguard-harden.ps1') -Library
$script:StateRoot = Join-Path $env:RUNNER_TEMP 'ng-state'
$script:LogFile = Join-Path $env:RUNNER_TEMP 'ng-active-responses.log'
function Read-Policy { $r = Get-NgLockout; if ($null -eq $r) { return 'unread' }; return "$($r.Threshold)/$($r.Duration)/$($r.Window)" }
Set-Accounts /lockoutthreshold:10
Set-Accounts /lockoutwindow:10
Set-Accounts /lockoutduration:12
Check 'the fix reads the lockout policy' '10/12/10' (Read-Policy)
Check 'below target' False (Invoke-FixWinAccountLockout 'check')
Check 'the fix is not refused' '' (Invoke-FixWinAccountLockout 'apply')
Check 'the fix changes it' '5/15/15' (Read-Policy)
Check 'at target' True (Invoke-FixWinAccountLockout 'check')
Check 'and check 3004 passes' passed (Get-Verdict 3004)
Invoke-FixWinAccountLockout 'undo' | Out-Null
Check 'undo puts it back' '10/12/10' (Read-Policy)

# Locked until an administrator unlocks it. net accounts cannot set that, so it could not put it back: the fix stays out.
$inf = Join-Path $env:RUNNER_TEMP 'forever.inf'
"[Unicode]`r`nUnicode=yes`r`n[Version]`r`nsignature=`"`$CHICAGO`$`"`r`nRevision=1`r`n[System Access]`r`nLockoutBadCount = 10`r`nResetLockoutCount = 10`r`nLockoutDuration = -1`r`n" | Set-Content -LiteralPath $inf -Encoding Unicode
& secedit.exe /configure /db (Join-Path $env:RUNNER_TEMP 'forever.sdb') /cfg $inf /areas SECURITYPOLICY | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'secedit failed' }
$forever = Get-NgLockoutRaw
Write-Host "   a lockout with no end reads as [$($forever.DurationSeconds)] seconds, threshold [$($forever.Threshold)]"
Check 'a lockout with no end is refused' 'unread' (Read-Policy)

if ($script:Fails) { Write-Host "windows-policy: $($script:Fails) failed"; exit 1 }
Write-Host 'windows-policy: all passed'
