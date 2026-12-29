# Checks windows/active-response/nixguard-harden.ps1 without Windows: PowerShell 7 on any OS. The script is
# dot-sourced as a library and its Get-Ng*/Set-Ng* functions, the only ones that read or change the system, are
# replaced by fakes over an in-memory registry, lockout policy and audit policy. Nothing on this machine changes.
# Run: pwsh -NoProfile -File tests/windows-harden.test.ps1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'windows/active-response/nixguard-harden.ps1') -Library

$work = Join-Path ([IO.Path]::GetTempPath()) ('ng-harden-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$script:LogFile = Join-Path $work 'active-responses.log'
$script:StateRoot = Join-Path $work 'state'
$script:Passes = 0; $script:Fails = 0
$RUN = 'ngr-0123456789abcdef0123'

# --- Reading the lockout policy: numbers only, and nothing guessed (the real reading: tests/real/windows-policy.ps1) ----
function Read-Lockout($Threshold, $Duration, $Window) {
    $script:Raw = @{ Threshold = $Threshold; DurationSeconds = $Duration; WindowSeconds = $Window }
    function Get-NgLockoutRaw { return $script:Raw }
    $r = Get-NgLockout; if ($null -eq $r) { return 'refused' }; return "$($r.Threshold)/$($r.Duration)/$($r.Window)"
}
$script:LockoutReads = [ordered]@{
    'whole minutes' = @('5/15/10', (Read-Lockout 5 900 600)); 'never locks' = @('0/30/30', (Read-Lockout 0 1800 1800))
    'until an administrator unlocks' = @('refused', (Read-Lockout 5 -1 1800)); 'not whole minutes' = @('refused', (Read-Lockout 5 90 60))
    'nothing read' = @('refused', (Read-Lockout $null $null $null)); 'one value missing' = @('refused', (Read-Lockout 5 900 $null))
}

# --- The fake system --------------------------------------------------------------------------------------------------
function Reset-Fake {
    $script:Reg = @{}          # path -> @{ name -> @{ Type; Value } }
    $script:Lockout = @{ Threshold = 10; Duration = 10; Window = 10 }   # Windows 11 22H2+ defaults
    $script:FakeAudit = @{}        # GUID -> 0..3
    foreach ($g in $script:AUDIT.Keys) { $script:FakeAudit[$g] = 0 }
    $script:FakeAudit['{0CCE9215-69AE-11D9-BED3-505054503030}'] = 1   # Logon: success, as Windows ships it
    $script:FakeAudit['{0CCE9216-69AE-11D9-BED3-505054503030}'] = 1   # Logoff
    $script:Computer = @{ PartOfDomain = $false; DomainController = $false }
    $script:Defender = 'active'
    $script:Smb1InUse = $false
    $script:DefenderNeeds = @{ RealTime = $true; Cloud = $true }
    $script:AttackRules = @{ 'd4f940ab-401b-4efc-aadc-ad5f3c50688a' = 1 }   # a rule someone else set, never NixGuard's
    $script:AttackIgnored = $false
    $script:Calls = New-Object System.Collections.ArrayList
    $script:FailNext = ''
    Set-FakeReg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation' 'DependOnService' 'MultiString' ([string[]]@('Bowser', 'MRxSmb10', 'MRxSmb20', 'NSI'))
    Set-FakeReg 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start' 'DWord' 2
    Set-FakeReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LsaPid' 'DWord' 700
    if (Test-Path $script:StateRoot) { Remove-Item $script:StateRoot -Recurse -Force }
    if (Test-Path $script:LogFile) { Remove-Item $script:LogFile -Force }
}
function Set-FakeReg($Path, $Name, $Type, $Value) {
    if (-not $script:Reg.ContainsKey($Path)) { $script:Reg[$Path] = @{} }
    $script:Reg[$Path][$Name] = @{ Type = $Type; Value = $Value }
}
function Get-NgReg([string]$Path, [string]$Name) {
    if ($script:Reg.ContainsKey($Path) -and $script:Reg[$Path].ContainsKey($Name)) { $v = $script:Reg[$Path][$Name]; return @{ Type = $v.Type; Value = $v.Value } }
    return $null
}
function Test-NgKey([string]$Path) { return $script:Reg.ContainsKey($Path) }
function Set-NgReg([string]$Path, [string]$Name, [string]$Type, $Value) {
    [void]$script:Calls.Add("set $Path $Name")
    if ($script:FailNext -eq $Name) { throw 'access denied' }
    Set-FakeReg $Path $Name $Type $Value
}
function Remove-NgReg([string]$Path, [string]$Name) { if ($script:Reg.ContainsKey($Path)) { $script:Reg[$Path].Remove($Name) } }
function Remove-NgKeyIfEmpty([string]$Path) { if ($script:Reg.ContainsKey($Path) -and $script:Reg[$Path].Count -eq 0) { $script:Reg.Remove($Path) } }
function Get-NgLockout { if ($script:Lockout -eq $null) { return $null }; return @{ Threshold = $script:Lockout.Threshold; Duration = $script:Lockout.Duration; Window = $script:Lockout.Window } }
# net accounts refuses an observation window longer than the duration; so does the fake.
function Set-NgLockoutValue([string]$Setting, [int]$Value) {
    [void]$script:Calls.Add("net $Setting $Value")
    switch ($Setting) {
        'lockoutthreshold' { $script:Lockout.Threshold = $Value }
        'lockoutduration' { if ($script:Lockout.Window -gt $Value) { throw 'window longer than duration' }; $script:Lockout.Duration = $Value }
        'lockoutwindow' { if ($Value -gt $script:Lockout.Duration) { throw 'window longer than duration' }; $script:Lockout.Window = $Value }
    }
}
function Get-NgComputer { return $script:Computer }
function Get-NgAuditSettings { if ($script:FakeAudit -eq $null) { return $null }; return $script:FakeAudit.Clone() }
# auditpol refuses a GUID that is not one of Windows' subcategories ({0CCE92xx-69AE-11D9-BED3-505054503030}); so does the fake.
function Set-NgAudit([string]$Guid, [int]$Value) { [void]$script:Calls.Add("audit $Guid $Value"); if ($Guid -cnotmatch '^\{0CCE92[0-4][0-9A-F]-69AE-11D9-BED3-505054503030\}$') { throw 'parameter is incorrect' }; if ($script:FailNext -eq $Guid) { throw 'access denied' }; if (-not $script:AuditIgnored) { $script:FakeAudit[$Guid] = $Value } }
function Get-NgDefenderMode { return $script:Defender }
function Test-NgSmb1InUse { return $script:Smb1InUse }
function Get-NgDefenderNeeds { return $script:DefenderNeeds }
function Get-NgAttackRules { if ($null -eq $script:AttackRules) { return $null }; return $script:AttackRules.Clone() }
function Set-NgAttackRule([string]$Guid, [int]$Action) { [void]$script:Calls.Add("asr $Guid $Action"); if ($script:FailNext -eq $Guid) { throw 'access denied' }; if (-not $script:AttackIgnored) { $script:AttackRules[$Guid] = $Action } }
function Remove-NgAttackRule([string]$Guid) { [void]$script:Calls.Add("asr-remove $Guid"); if (-not $script:AttackIgnored) { $script:AttackRules.Remove($Guid) } }

function Snapshot {
    $o = [ordered]@{}
    foreach ($p in ($script:Reg.Keys | Sort-Object)) { foreach ($n in ($script:Reg[$p].Keys | Sort-Object)) { $o["$p|$n"] = "$($script:Reg[$p][$n].Type)=$(@($script:Reg[$p][$n].Value) -join ',')" } }
    $o['lockout'] = "$($script:Lockout.Threshold)/$($script:Lockout.Duration)/$($script:Lockout.Window)"
    foreach ($g in ($script:FakeAudit.Keys | Sort-Object)) { $o["audit$g"] = $script:FakeAudit[$g] }
    if ($null -ne $script:AttackRules) { foreach ($g in ($script:AttackRules.Keys | Sort-Object)) { $o["asr$g"] = $script:AttackRules[$g] } }
    return ($o | ConvertTo-Json -Compress)
}

# --- Helpers ----------------------------------------------------------------------------------------------------------
function Run([string]$Op, [string]$Id, [string]$RunId = $RUN) { $script:Status = @(Invoke-NgHarden $Op $Id $RunId)[-1] }
function Result([string]$Field) {
    $lines = @(Get-Content $script:LogFile | Where-Object { $_ -match '^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d active-response/bin/nixguard-harden: \{' })
    if (-not $lines.Count) { return '(none)' }
    $j = ($lines[-1] -replace '^[^{]*', '') | ConvertFrom-Json
    if ($Field -eq 'command') { return $j.command }
    return $j.nixguard.$Field
}
function Check([string]$Name, $Expected, $Actual) {
    if ("$Expected" -ceq "$Actual") { $script:Passes++ } else { $script:Fails++; Write-Host "FAIL: ${Name}: expected [$Expected], got [$Actual]" }
}
function RegValue($Path, $Name) { $v = Get-NgReg $Path $Name; if ($null -eq $v) { return '(absent)' }; return (@($v.Value) -join ',') }

# --- Every fix: apply, read back, apply again, undo to exactly what was there -----------------------------------------
foreach ($id in $script:FIXES) {
    Reset-Fake
    $before = Snapshot
    Run apply $id
    Check "$id apply" applied (Result reason)
    Check "$id apply result" success (Result result)
    Check "$id apply target" $id (Result target)
    Check "$id apply run" $RUN (Result run)
    Check "$id apply exit" 0 $script:Status
    Check "$id reads back" True (& ('Invoke-Fix' + (($id -split '-' | ForEach-Object { $_.Substring(0, 1).ToUpper() + $_.Substring(1) }) -join '')) 'check')
    $after = Snapshot
    Run apply $id
    Check "$id second apply keeps it" applied (Result reason)
    Check "$id second apply changes nothing" $after (Snapshot)
    Run undo $id
    Check "$id undo" restored (Result reason)
    Check "$id undo command" delete (Result command)
    Check "$id undo action" unharden (Result action)
    Check "$id undo puts back exactly what was there" $before (Snapshot)
    Check "$id state forgotten" False (Test-Path (Join-Path $script:StateRoot $id))
    Run undo $id
    Check "$id undo again" not-applied (Result reason)
}

# --- Already compliant: nothing changes, and undo has nothing to put back ---------------------------------------------
Reset-Fake
Set-FakeReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs' 'DWord' 600
$script:Calls.Clear(); $before = Snapshot
Run apply win-screen-lock
Check 'screen lock already stricter' already-compliant (Result reason)
Check 'already compliant: no write' 0 $script:Calls.Count
Check 'already compliant: unchanged' $before (Snapshot)
Run undo win-screen-lock
Check 'already compliant: undo' not-applied (Result reason)
Check 'already compliant: still 600' 600 (RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs')

Reset-Fake
$script:Lockout = @{ Threshold = 3; Duration = 30; Window = 30 }
Run apply win-account-lockout
Check 'stricter lockout already compliant' already-compliant (Result reason)
Check 'stricter lockout kept' '3/30/30' "$($script:Lockout.Threshold)/$($script:Lockout.Duration)/$($script:Lockout.Window)"

# --- Minimal change: only failing values move, stricter ones stay ----------------------------------------------------
Reset-Fake
$script:Lockout = @{ Threshold = 0; Duration = 30; Window = 30 }
Run apply win-account-lockout
Check 'lockout off -> on' applied (Result reason)
Check 'lockout keeps longer duration' '5/30/30' "$($script:Lockout.Threshold)/$($script:Lockout.Duration)/$($script:Lockout.Window)"
Run undo win-account-lockout
Check 'lockout undo -> off again' '0/30/30' "$($script:Lockout.Threshold)/$($script:Lockout.Duration)/$($script:Lockout.Window)"

# Undo that has to shorten the duration again: the window goes first, or net accounts would refuse.
Reset-Fake
$script:Lockout = @{ Threshold = 10; Duration = 5; Window = 5 }
Run apply win-account-lockout
Check 'lockout from 5 minutes' '5/15/15' "$($script:Lockout.Threshold)/$($script:Lockout.Duration)/$($script:Lockout.Window)"
Run undo win-account-lockout
Check 'lockout undo order' restored (Result reason)
Check 'lockout back to 5 minutes' '10/5/5' "$($script:Lockout.Threshold)/$($script:Lockout.Duration)/$($script:Lockout.Window)"

Reset-Fake
$script:FakeAudit['{0CCE9215-69AE-11D9-BED3-505054503030}'] = 3
$script:FakeAudit['{0CCE9237-69AE-11D9-BED3-505054503030}'] = 3   # stricter than asked (success and failure)
Run apply win-audit-policy
Check 'audit applied' applied (Result reason)
Check 'audit never removes failure auditing' 3 $script:FakeAudit['{0CCE9237-69AE-11D9-BED3-505054503030}']
Check 'audit logon untouched' 0 @($script:Calls | Where-Object { $_ -like 'audit {0CCE9215*' }).Count
Check 'audit force subcategories' 1 (RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'SCENoApplyLegacyAuditPolicy')
Run undo win-audit-policy
Check 'audit undo keeps the stricter one' 3 $script:FakeAudit['{0CCE9237-69AE-11D9-BED3-505054503030}']
Check 'audit undo removes the Lsa value' '(absent)' (RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'SCENoApplyLegacyAuditPolicy')
Check 'audit undo keeps the Lsa key' 700 (RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LsaPid')

# SMB1 client: the Workstation service stops depending on it before the driver is disabled.
Reset-Fake
Run apply win-smb-legacy-off
Check 'smb dependency dropped' 'Bowser,MRxSmb20,NSI' (RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation' 'DependOnService')
Check 'smb1 driver disabled' 4 (RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start')
$dep = [array]::IndexOf(@($script:Calls), 'set HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation DependOnService')
$drv = [array]::IndexOf(@($script:Calls), 'set HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10 Start')
Check 'smb dependency first' True ($dep -ge 0 -and $dep -lt $drv)
Check 'smb guest logons off' 0 (RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation' 'AllowInsecureGuestAuth')
Check 'smb server value not added (absent passes)' '(absent)' (RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1')
Run undo win-smb-legacy-off
Check 'smb undo dependency back, same order' 'Bowser,MRxSmb10,MRxSmb20,NSI' (RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation' 'DependOnService')
Check 'smb undo removes the policy key it created' False (Test-NgKey 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation')

# Without the SMB1 client installed (a clean Windows 11), the driver part is skipped.
Reset-Fake
$script:Reg.Remove('HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10')
Run apply win-smb-legacy-off
Check 'no smb1 client: applied' applied (Result reason)
Check 'no smb1 client: dependency untouched' 'Bowser,MRxSmb10,MRxSmb20,NSI' (RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation' 'DependOnService')

# Attack surface reduction rules: one blocks, four watch; a stricter rule stays, and undo leaves a later choice alone.
$LSASS = '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2'; $SCRIPTS = '5beb7efe-fd9a-4556-801d-275e5ffc04cc'; $TOOLS = 'c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb'; $RANSOM = 'c1db55ab-c21a-4637-bb3f-a12568109d35'
Reset-Fake
$script:AttackRules[$LSASS] = 2; $script:AttackRules[$SCRIPTS] = 1; $script:AttackRules[$TOOLS] = 6; $script:AttackRules[$RANSOM] = 0
$before = Snapshot
Run apply win-attack-rules
Check 'attack rules applied' applied (Result reason)
Check 'attack rules: LSASS blocks' 1 $script:AttackRules[$LSASS]
Check 'attack rules: a blocking rule is not lowered' 1 $script:AttackRules[$SCRIPTS]
Check 'attack rules: a warning rule is not lowered' 6 $script:AttackRules[$TOOLS]
Check 'attack rules: one that was off watches' 2 $script:AttackRules[$RANSOM]
Check 'attack rules: only one blocks by NixGuard' 1 @($script:ATTACK_RULES.Values | Where-Object { $_ -eq 1 }).Count
Run undo win-attack-rules
Check 'attack rules: undo puts back every value' $before (Snapshot)
Run apply win-attack-rules
$script:AttackRules[$RANSOM] = 1
Run undo win-attack-rules
Check 'attack rules: undo keeps a later choice' 1 $script:AttackRules[$RANSOM]
Reset-Fake
$before = Snapshot
$script:FailNext = $RANSOM
Run apply win-attack-rules
Check 'attack rules refused half way' change-failed (Result reason)
Check 'attack rules refused half way: put back' $before (Snapshot)
# Tamper protection can drop the change without an error.
Reset-Fake
$script:AttackIgnored = $true
Run apply win-attack-rules
Check 'attack rules dropped silently' not-in-effect (Result reason)
# The same when undoing: the saved settings stay, so the undo can be tried again.
Reset-Fake
$script:AttackRules[$LSASS] = 2
$before = Snapshot
Run apply win-attack-rules
$script:AttackIgnored = $true
Run undo win-attack-rules
Check 'attack rules undo dropped silently' change-failed (Result reason)
Check 'attack rules undo dropped: state kept' True (Test-Path (Join-Path $script:StateRoot 'win-attack-rules'))
$script:AttackIgnored = $false
Run undo win-attack-rules
Check 'attack rules undo again finishes' restored (Result reason)
Check 'attack rules undo again: exactly as before' $before (Snapshot)

# --- Refusals leave everything as it was -------------------------------------------------------------------------------
function Refused([string]$Name, [string]$Id, [string]$Reason, [scriptblock]$Setup) {
    Reset-Fake; & $Setup
    $before = Snapshot
    Run apply $Id
    Check "$Name refused" $Reason (Result reason)
    Check "$Name result" failure (Result result)
    Check "$Name exit" 1 $script:Status
    Check "$Name unchanged" $before (Snapshot)
    Check "$Name no state" False (Test-Path (Join-Path $script:StateRoot $Id))
}
Refused 'domain controller' win-account-lockout domain-controller { $script:Computer = @{ PartOfDomain = $true; DomainController = $true } }
Refused 'lockout unreadable' win-account-lockout state-unknown { $script:Lockout = $null }
Refused 'audit unreadable' win-audit-policy state-unknown { $script:FakeAudit = $null }
Refused 'other antivirus' win-defender-scanning other-antivirus { $script:Defender = 'passive' }
Refused 'no defender' win-defender-scanning defender-unavailable { $script:Defender = 'unavailable' }
Refused 'smb1 in use' win-smb-legacy-off legacy-smb-in-use { $script:Smb1InUse = $true }
Refused 'attack rules, other antivirus' win-attack-rules other-antivirus { $script:Defender = 'passive' }
Refused 'attack rules, no defender' win-attack-rules defender-unavailable { $script:Defender = 'unavailable' }
Refused 'attack rules, real-time off' win-attack-rules real-time-off { $script:DefenderNeeds.RealTime = $false }
Refused 'attack rules, cloud off' win-attack-rules cloud-protection-off { $script:DefenderNeeds.Cloud = $false }
Refused 'attack rules, needs unread' win-attack-rules state-unknown { $script:DefenderNeeds = $null }
Refused 'attack rules unread' win-attack-rules state-unknown { $script:AttackRules = $null }
Refused 'attack rules, group policy' win-attack-rules managed-by-policy {
    $script:AttackRules[$LSASS] = 2
    Set-FakeReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules' $LSASS 'String' '2' }
Refused 'group policy screen lock' win-screen-lock managed-by-policy {
    $script:Computer = @{ PartOfDomain = $true; DomainController = $false }
    Set-FakeReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs' 'DWord' 3600 }
Refused 'group policy autoplay' win-autoplay-off managed-by-policy {
    $script:Computer = @{ PartOfDomain = $true; DomainController = $false }
    Set-FakeReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 'DWord' 145 }

# Not on a domain: a looser local value is NixGuard's to change, and undo puts it back.
Reset-Fake
Set-FakeReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs' 'DWord' 3600
Run apply win-screen-lock
Check 'local looser value changed' 900 (RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs')
Run undo win-screen-lock
Check 'local looser value back' 3600 (RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs')

# A write Windows refuses half way: what this run changed is put back.
Reset-Fake
$before = Snapshot
$script:FailNext = 'NoDriveTypeAutoRun'
Run apply win-autoplay-off
Check 'write refused' change-failed (Result reason)
Check 'write refused: put back' $before (Snapshot)
Check 'write refused: no state' False (Test-Path (Join-Path $script:StateRoot 'win-autoplay-off'))

# The change does not read back.
Reset-Fake
# One subcategory Windows refuses: everything set before it goes back, the registry value too, and no state is left.
Reset-Fake
$before = Snapshot
$script:FailNext = '{0CCE9212-69AE-11D9-BED3-505054503030}'
Run apply win-audit-policy
Check 'audit refused half way' change-failed (Result reason)
Check 'audit refused half way puts everything back' $before (Snapshot)
Check 'audit refused half way leaves no state' $false (Test-Path (Join-Path $script:StateRoot 'win-audit-policy'))
# A record that cannot be put back does not stop the others, and the saved state is kept for another undo.
Reset-Fake
Run apply win-audit-policy
$script:FailNext = '{0CCE9210-69AE-11D9-BED3-505054503030}'
Run undo win-audit-policy
Check 'undo with one refusal fails' change-failed (Result reason)
Check 'undo with one refusal still restores the rest' '(absent)' (RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'SCENoApplyLegacyAuditPolicy')
$script:FailNext = ''
Run undo win-audit-policy
Check 'undo again finishes' restored (Result reason)
Reset-Fake
$script:AuditIgnored = $true
Run apply win-audit-policy
Check 'not in effect' not-in-effect (Result reason)
$script:AuditIgnored = $false
Run undo win-audit-policy
Check 'not in effect: undo still possible' restored (Result reason)

# --- Input ------------------------------------------------------------------------------------------------------------
Reset-Fake
Run remove win-screen-lock
Check 'bad operation' invalid-operation (Result reason)
Check 'bad operation exit' 1 $script:Status
Run apply 'net-redirects'
Check 'linux fix refused' unknown-fix (Result reason)
Check 'unknown fix target not echoed' '' (Result target)
Run apply 'win-screen-lock; Remove-Item C:\'
Check 'injection refused' unknown-fix (Result reason)
Run apply 'WIN-SCREEN-LOCK'
Check 'case matters' unknown-fix (Result reason)
Run apply win-autoplay-off 'ngr-XYZ"},"x":{"'
Check 'bad run id dropped' '' (Result run)
Check 'bad run id still runs' applied (Result reason)

# Wazuh's ar_log_json decoder reads only "yyyy/MM/dd HH:mm:ss" with slashes and a Gregorian year. A date format's "/" follows
# the computer's language, so an English (Canada) Windows wrote 2026-12-21 (found on a real PC, 2026-12-21).
$culture = [Threading.Thread]::CurrentThread.CurrentCulture
try {
    foreach ($name in @('dashes', 'dots', 'thai')) {
        Reset-Fake
        $c = [Globalization.CultureInfo]::InvariantCulture.Clone()
        if ($name -eq 'dashes') { $c.DateTimeFormat.DateSeparator = '-' }
        if ($name -eq 'dots') { $c.DateTimeFormat.DateSeparator = '.'; $c.DateTimeFormat.TimeSeparator = '.' }
        if ($name -eq 'thai') { $c = New-Object Globalization.CultureInfo 'th-TH' }
        [Threading.Thread]::CurrentThread.CurrentCulture = $c
        Run apply win-autoplay-off
        $year = [DateTime]::Now.ToString('yyyy', [Globalization.CultureInfo]::InvariantCulture)
        Check "log lines readable with $name" 0 (@(Get-Content $script:LogFile | Where-Object { $_ -notmatch "^$year/\d\d/\d\d \d\d:\d\d:\d\d (active-response/bin/)?nixguard-harden: " }).Count)
        Check "result found with $name" applied (Result reason)
    }
} finally { [Threading.Thread]::CurrentThread.CurrentCulture = $culture }

foreach ($name in $script:LockoutReads.Keys) { Check "lockout read: $name" $script:LockoutReads[$name][0] $script:LockoutReads[$name][1] }

# Every reason the script can write is a plain word the app knows how to read.
$reasons = [regex]::Matches((Get-Content (Join-Path $root 'windows/active-response/nixguard-harden.ps1') -Raw), "(?:Write-NgResult '(?:success|failure)' '|return ')([A-Za-z0-9-]+)'") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
foreach ($r in $reasons) { Check "reason $r is a plain word" True ($r -cmatch '^[a-z][a-z-]{0,40}$') }

Remove-Item $work -Recurse -Force
Write-Host "windows-harden: $($script:Passes) passed, $($script:Fails) failed"
if ($script:Fails -gt 0) { exit 1 }
