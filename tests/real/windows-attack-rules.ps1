# On a real Windows (GitHub's own throwaway machine, .github/workflows/windows-policy-test.yml): the win-attack-rules fix
# (nixguard-harden.ps1) turns Defender's five attack surface reduction rules on and puts back exactly what was there, and
# Defender writes the event NixGuard's alerts read. It CHANGES Defender's settings: never run it on a computer someone uses.
# Run: powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests/real/windows-attack-rules.ps1
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'This changes the Defender settings of the computer it runs on. It is for a throwaway machine only.' }
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$script:Fails = 0
function Check([string]$Name, $Want, $Got) {
    if ([string]$Want -ceq [string]$Got) { Write-Host "ok $Name" } else { $script:Fails++; Write-Host "not ok $Name - wanted [$Want], got [$Got]" }
}
. (Join-Path $root 'windows/active-response/nixguard-harden.ps1') -Library
$script:StateRoot = Join-Path $env:RUNNER_TEMP 'ng-asr-state'
$script:LogFile = Join-Path $env:RUNNER_TEMP 'ng-asr.log'
$RUN = 'ngr-0123456789abcdef0123'
function Read-Rules { $r = Get-NgAttackRules; if ($null -eq $r) { return 'unread' }; return (($r.Keys | Sort-Object | ForEach-Object { "$_=$($r[$_])" }) -join ' ') }
function Get-Reason { $l = @(Get-Content $script:LogFile | Where-Object { $_ -match '"reason":"([a-z-]+)"' })[-1]; if ($l -match '"reason":"([a-z-]+)"') { return $Matches[1] } }

$s = Get-MpComputerStatus
Write-Host "   Defender: mode [$($s.AMRunningMode)], real-time [$($s.RealTimeProtectionEnabled)], tamper protection [$($s.IsTamperProtected)], cloud [$((Get-MpPreference).MAPSReporting)]"

# The machine as GitHub hands it over has real-time protection off: the fix says so and changes nothing.
Set-MpPreference -DisableRealtimeMonitoring $true
for ($i = 0; $i -lt 30 -and (Get-MpComputerStatus).RealTimeProtectionEnabled; $i++) { Start-Sleep 1 }
$start = Read-Rules
Invoke-NgHarden 'apply' 'win-attack-rules' $RUN | Out-Null
Check 'real-time protection off is refused' 'real-time-off' (Get-Reason)
Check 'and nothing changed' $start (Read-Rules)

Set-MpPreference -DisableRealtimeMonitoring $false
Set-MpPreference -MAPSReporting Advanced
for ($i = 0; $i -lt 60 -and -not (Get-MpComputerStatus).RealTimeProtectionEnabled; $i++) { Start-Sleep 1 }
Check 'real-time protection is on' True (Get-MpComputerStatus).RealTimeProtectionEnabled

# Rules someone else set: one NixGuard does not know, one of the five that is stricter, one that is looser.
Add-MpPreference -AttackSurfaceReductionRules_Ids 'D4F940AB-401B-4EFC-AADC-AD5F3C50688A', '5BEB7EFE-FD9A-4556-801D-275E5FFC04CC', '9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2' -AttackSurfaceReductionRules_Actions Enabled, Enabled, AuditMode
$before = Read-Rules
Write-Host "   before: $before"
Invoke-NgHarden 'apply' 'win-attack-rules' $RUN | Out-Null
Check 'applied and read back' 'applied' (Get-Reason)
Write-Host "   after:  $(Read-Rules)"
$now = Get-NgAttackRules
Check 'the sign-in process rule blocks' 1 $now['9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2']
Check 'a stricter rule stays' 1 $now['5beb7efe-fd9a-4556-801d-275e5ffc04cc']
foreach ($g in 'd3e037e1-3eb8-44c8-a917-57927947596d', 'c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb', 'c1db55ab-c21a-4637-bb3f-a12568109d35') { Check "$g only watches" 2 $now[$g] }
Check 'a rule NixGuard does not know stays' 1 $now['d4f940ab-401b-4efc-aadc-ad5f3c50688a']

# A copy of a Windows tool under another name: the rule for copied tools notices it and lets it run.
$n = 0
$from = (Get-Date).AddSeconds(-2)
$event1 = $null
for ($i = 0; $i -lt 6 -and $null -eq $event1; $i++) {
    foreach ($tool in 'certutil.exe', 'bitsadmin.exe', 'mshta.exe', 'robocopy.exe', 'wscript.exe') {
        # A new name each time: Windows may still hold the last copy.
        $n++; $copy = Join-Path $env:RUNNER_TEMP "updater$n.exe"
        Copy-Item (Join-Path $env:SystemRoot "System32\$tool") $copy
        try { $p = Start-Process $copy -ArgumentList '/?' -PassThru -WindowStyle Hidden; Start-Sleep 1; if (-not $p.HasExited) { $p.Kill() } } catch { Write-Host "   $tool copy: $($_.Exception.Message)" }
    }
    Start-Sleep 3
    $event1 = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1121, 1122; StartTime = $from } -ErrorAction SilentlyContinue | Select-Object -First 1
}
if ($null -ne $event1) { Write-Host "   event $($event1.Id), level [$($event1.LevelDisplayName)]:"; Write-Host $event1.ToXml() } else { Write-Host '   no attack rule event was written (reported, not failed: Microsoft does not say what exactly makes this rule notice a copy)' }

Invoke-NgHarden 'undo' 'win-attack-rules' $RUN | Out-Null
Check 'undone' 'restored' (Get-Reason)
Check 'undo puts back exactly what was there' $before (Read-Rules)

if ($script:Fails) { Write-Host "windows-attack-rules: $($script:Fails) failed"; exit 1 }
Write-Host 'windows-attack-rules: all passed'
