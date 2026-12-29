# Wazuh Active Response script: applies or undoes one NixGuard endpoint hardening fix on Windows 10 and 11.
# NixGuard runs it as "!nixguard-harden.exe" with extra_args [apply|undo, <fix id>, <run id>]. That .exe is
# nixguard-harden.py, built by the setup and update scripts: it checks the three words and starts this file, which sits
# next to it in active-response\bin, as powershell.exe -File nixguard-harden.ps1 -Op <op> -Fix <id> -Run <run id>.
#
# Same contract as the Linux script (linux/active-response/nixguard-harden.sh). Nothing from the request reaches a
# command: the fix id selects a function here, and anything else is refused. Every fix:
#   - checks first: when the setting is already in place and NixGuard did not put it there, it changes nothing and
#     reports "already-compliant";
#   - changes only the values its CIS checks read, and only those that fail (it never lowers a stricter value);
#   - saves what it changes, the first time it runs, under $StateRoot\<fix id>\saved.json (each registry value or its
#     absence, the lockout policy, each audit subcategory's setting), so "undo" puts back exactly what was there;
#   - reads the change back, so "success" means the setting is in place, not only that a command returned;
#   - never turns a security feature off and never touches user files;
#   - refuses, with a fixed reason word, when the change could break something or would not stick: a domain controller
#     (account-lockout would change the domain's policy), a group policy that keeps another value (managed-by-policy),
#     Defender not being the active antivirus (or its real-time or cloud protection being off), an SMB1 connection in use right now;
#   - writes one result line to active-responses.log (same shape as the Linux script), which the NixGuard manager rules
#     (manager/nixguard_ar_rules.xml, 100914-100917) store and the NixGuard app reads back.
# The SCA score changes at the agent's next scan; NixGuard can restart the agent to scan right away.
#
# Windows PowerShell 5.1 syntax only (no ternary, no ??, no &&): it runs under powershell.exe.
# Tests: tests/windows-harden.test.ps1 dot-sources this file with -Library and replaces the Get-Ng*/Set-Ng* functions,
# the only ones that read or change the system, with fakes (PowerShell 7 on Linux).
param([string]$Op = '', [string]$Fix = '', [string]$Run = '', [switch]$Library)

$script:LogFile = 'C:\Program Files (x86)\ossec-agent\active-response\active-responses.log'
$script:StateRoot = 'C:\Program Files (x86)\ossec-agent\nixguard-harden'
$script:FIXES = @('win-screen-lock', 'win-account-lockout', 'win-audit-policy', 'win-defender-scanning', 'win-autoplay-off', 'win-smb-legacy-off', 'win-attack-rules')
$script:RUN_RE = '^ngr-[a-f0-9]{16,32}$'

# --- What the fixes read and change: the only functions that touch the system ------------------------------------
# A registry value as @{ Type = 'DWord'|'String'|'MultiString'|...; Value = ... }, or $null when it does not exist.
function Get-NgReg([string]$Path, [string]$Name) {
    $key = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if ($null -eq $key) { return $null }
    if (-not ($key.GetValueNames() -contains $Name)) { return $null }
    return @{ Type = $key.GetValueKind($Name).ToString(); Value = $key.GetValue($Name, $null, 'DoNotExpandEnvironmentNames') }
}
function Test-NgKey([string]$Path) { return [bool](Test-Path -LiteralPath $Path) }
function Set-NgReg([string]$Path, [string]$Name, [string]$Type, $Value) {
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -LiteralPath $Path -Name $Name -PropertyType $Type -Value $Value -Force | Out-Null
}
function Remove-NgReg([string]$Path, [string]$Name) { Remove-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue }
# Removes a key NixGuard created, only while it is still empty (someone may have added values since).
function Remove-NgKeyIfEmpty([string]$Path) {
    $key = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if ($null -ne $key -and $key.ValueCount -eq 0 -and $key.SubKeyCount -eq 0) { Remove-Item -LiteralPath $Path -ErrorAction SilentlyContinue }
}

# The local account lockout policy: @{ Threshold; Duration; Window } in attempts and minutes (Threshold 0: never locks), or
# $null when it cannot be read. As numbers from Windows itself, so it works in every display language ("net accounts"
# prints translated words; until 2026-12-26 this read the English ones and refused every other Windows). WinNT:// of this
# computer asks no domain. A lockout with no end (-1) or a time that is not whole minutes is refused rather than guessed:
# "net accounts" could not put it back.
function Get-NgLockoutRaw {
    # Windows shows the computer's policy on every local account, so any one will do.
    $u = ([ADSI]('WinNT://' + $env:COMPUTERNAME + ',computer')).Children | Where-Object { $_.SchemaClassName -eq 'User' } | Select-Object -First 1
    return @{ Threshold = $u.MaxBadPasswordsAllowed.Value; DurationSeconds = $u.AutoUnlockInterval.Value; WindowSeconds = $u.LockoutObservationInterval.Value }
}
function Get-NgLockout {
    try { $raw = Get-NgLockoutRaw } catch { return $null }
    foreach ($v in $raw.Threshold, $raw.DurationSeconds, $raw.WindowSeconds) { if ($null -eq $v -or [string]$v -notmatch '^\d+$') { return $null } }
    if ([int64]$raw.DurationSeconds % 60 -ne 0 -or [int64]$raw.WindowSeconds % 60 -ne 0) { return $null }
    return @{ Threshold = [int]$raw.Threshold; Duration = [int]($raw.DurationSeconds / 60); Window = [int]($raw.WindowSeconds / 60) }
}
function Set-NgLockoutValue([string]$Setting, [int]$Value) {
    & net.exe accounts "/$($Setting):$Value" 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "net accounts /$Setting failed" }
}
# 2: domain controller (primary or backup). There "net accounts" changes the domain's policy, not this computer's.
function Get-NgComputer {
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    return @{ PartOfDomain = [bool]$cs.PartOfDomain; DomainController = ([int]$cs.DomainRole -ge 4) }
}

# Audit subcategories by GUID (the names auditpol prints are translated; GUIDs are not). The setting as a number:
# 0 none, 1 success, 2 failure, 3 both, read from "auditpol /backup" (its Setting Value column is a number in every
# language). $null when it cannot be read.
function Get-NgAuditSettings {
    $file = Join-Path -Path $env:TEMP -ChildPath ('nixguard-audit-' + [guid]::NewGuid().ToString('N') + '.csv')
    try {
        & auditpol.exe /backup "/file:$file" 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $file)) { return $null }
        $r = @{}
        foreach ($row in (Import-Csv -LiteralPath $file)) {
            $guid = [string]$row.'Subcategory GUID'
            if ($guid -match '^\{[0-9A-Fa-f-]{36}\}$' -and [string]$row.'Setting Value' -match '^[0-3]$') { $r[$guid.ToUpper()] = [int]$row.'Setting Value' }
        }
        return $r
    } finally { Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue }
}
function Set-NgAudit([string]$Guid, [int]$Value) {
    $s = 'disable'; if ($Value -band 1) { $s = 'enable' }
    $f = 'disable'; if ($Value -band 2) { $f = 'enable' }
    & auditpol.exe /set "/subcategory:$Guid" "/success:$s" "/failure:$f" 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "auditpol /set failed" }
}

# 'active' when Microsoft Defender Antivirus is the running antivirus, 'passive' when another one is in charge,
# 'unavailable' when it is not installed or not running.
function Get-NgDefenderMode {
    try { $s = Get-MpComputerStatus -ErrorAction Stop } catch { return 'unavailable' }
    if ([string]$s.AMRunningMode -eq 'Normal' -and [bool]$s.AntivirusEnabled) { return 'active' }
    if ([string]$s.AMRunningMode -eq 'Not running') { return 'unavailable' }
    return 'passive'
}

# What Defender's attack surface reduction rules need besides Defender itself: @{ RealTime; Cloud }, or $null when unread.
function Get-NgDefenderNeeds {
    try { $s = Get-MpComputerStatus -ErrorAction Stop; $p = Get-MpPreference -ErrorAction Stop } catch { return $null }
    return @{ RealTime = [bool]$s.RealTimeProtectionEnabled; Cloud = ([int]$p.MAPSReporting -ne 0) }
}
# The attack surface reduction rules in effect, whoever set them: lower-case rule GUID -> 0 off, 1 block, 2 audit (only
# watch), 5 not configured, 6 warn. $null when they cannot be read, or the two lists do not line up.
function Get-NgAttackRules {
    try { $p = Get-MpPreference -ErrorAction Stop } catch { return $null }
    $ids = @($p.AttackSurfaceReductionRules_Ids | Where-Object { $_ }); $actions = @($p.AttackSurfaceReductionRules_Actions | Where-Object { $null -ne $_ })
    if ($ids.Count -ne $actions.Count) { return $null }
    $r = @{}
    for ($i = 0; $i -lt $ids.Count; $i++) { $r[([string]$ids[$i]).ToLowerInvariant()] = [int]$actions[$i] }
    return $r
}
# Add-, not Set-: Set-MpPreference would replace every rule someone else set.
function Set-NgAttackRule([string]$Guid, [int]$Action) {
    $word = @{ 0 = 'Disabled'; 1 = 'Enabled'; 2 = 'AuditMode'; 5 = 'NotConfigured'; 6 = 'Warn' }[$Action]
    if (-not $word) { throw 'unknown rule action' }
    Add-MpPreference -AttackSurfaceReductionRules_Ids $Guid -AttackSurfaceReductionRules_Actions $word -ErrorAction Stop
}
function Remove-NgAttackRule([string]$Guid) { Remove-MpPreference -AttackSurfaceReductionRules_Ids $Guid -ErrorAction Stop }

# Whether an SMB1 connection is open right now, to or from this computer.
function Test-NgSmb1InUse {
    $inUse = $false
    try { if (@(Get-SmbConnection -ErrorAction Stop | Where-Object { [string]$_.Dialect -like '1*' }).Count -gt 0) { $inUse = $true } } catch { }
    try { if (@(Get-SmbSession -ErrorAction Stop | Where-Object { [string]$_.Dialect -like '1*' }).Count -gt 0) { $inUse = $true } } catch { }
    return $inUse
}

# --- Result line, state ---------------------------------------------------------------------------------------------
# The time every line starts with. The invariant culture, because "/" in a date format means "this computer's date
# separator": an English (Canada) Windows writes 2026-12-21, which Wazuh's decoder (ar_log_json) does not read, so
# NixGuard would never see the result.
function Get-NgStamp { return [DateTime]::Now.ToString('yyyy/MM/dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) }
function Write-NgLog([string]$Message) {
    try { [IO.File]::AppendAllText($script:LogFile, ((Get-NgStamp) + " nixguard-harden: $Message`r`n")) } catch { }
}
# $script:OpWord, FixWord and RunWord are validated (or empty) before this is called; the reason is a fixed word here.
function Write-NgResult([string]$Result, [string]$Reason) {
    $action = 'harden'; $command = 'add'
    if ($script:OpWord -eq 'undo') { $action = 'unharden'; $command = 'delete' }
    $line = '{"version":1,"command":"' + $command + '","parameters":{"program":"nixguard-harden"},"nixguard":{"action":"' + $action +
        '","target":"' + $script:FixWord + '","run":"' + $script:RunWord + '","result":"' + $Result + '","reason":"' + $Reason + '"}}'
    try { [IO.File]::AppendAllText($script:LogFile, ((Get-NgStamp) + " active-response/bin/nixguard-harden: $line`r`n")) } catch { }
}

function Get-NgStateDir([string]$Id) { return (Join-Path -Path $script:StateRoot -ChildPath $Id) }
function Read-NgSaved([string]$Id) {
    $file = Join-Path -Path (Get-NgStateDir $Id) -ChildPath 'saved.json'
    if (-not (Test-Path -LiteralPath $file)) { return @() }
    # Windows PowerShell 5.1 hands a JSON array on as one object: the pipeline below unrolls it.
    $parsed = Get-Content -LiteralPath $file -Raw | ConvertFrom-Json
    return @($parsed | ForEach-Object { $_ })
}
function Write-NgSaved([string]$Id, $Records) {
    $dir = Get-NgStateDir $Id
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $json = ConvertTo-Json -InputObject @($Records) -Depth 5
    [IO.File]::WriteAllText((Join-Path -Path $dir -ChildPath 'saved.json'), $json)
}
# Saves a record once: a second apply keeps what was there before NixGuard first changed it.
function Save-NgRecord([string]$Id, [string]$Key, [hashtable]$Record) {
    $records = @(Read-NgSaved $Id)
    foreach ($r in $records) { if ($r.Key -eq $Key) { return } }
    $Record.Key = $Key
    Write-NgSaved $Id (@($records) + @([pscustomobject]$Record))
}
function Test-NgApplied([string]$Id) { return (Test-Path -LiteralPath (Join-Path -Path (Get-NgStateDir $Id) -ChildPath 'applied')) }
function Set-NgApplied([string]$Id) {
    $dir = Get-NgStateDir $Id
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    [IO.File]::WriteAllText((Join-Path -Path $dir -ChildPath 'applied'), '')
}
function Clear-NgState([string]$Id) { Remove-Item -LiteralPath (Get-NgStateDir $Id) -Recurse -Force -ErrorAction SilentlyContinue }
function Test-NgState([string]$Id) { return (Test-Path -LiteralPath (Get-NgStateDir $Id)) }

# Sets one registry value after saving what was there (the value, or that it and its key did not exist).
function Set-NgSavedReg([string]$Id, [string]$Path, [string]$Name, [string]$Type, $Value) {
    $old = Get-NgReg $Path $Name
    $rec = @{ Kind = 'reg'; Path = $Path; Name = $Name; Existed = ($null -ne $old); KeyExisted = (Test-NgKey $Path) }
    if ($null -ne $old) { $rec.Type = $old.Type; $rec.Value = $old.Value }
    Save-NgRecord $Id ("reg|$Path|$Name") $rec
    Set-NgReg $Path $Name $Type $Value
}

# Puts back one saved record.
function Restore-NgRecord($r) {
    switch ([string]$r.Kind) {
        'reg' {
            if ($r.Existed) {
                $value = $r.Value
                if ($r.Type -eq 'DWord') { $value = [int]$value } elseif ($r.Type -eq 'QWord') { $value = [long]$value } elseif ($r.Type -eq 'MultiString') { $value = [string[]]@($value) }
                Set-NgReg $r.Path $r.Name $r.Type $value
            } else {
                Remove-NgReg $r.Path $r.Name
                if (-not $r.KeyExisted) { Remove-NgKeyIfEmpty $r.Path }
            }
        }
        'lockout' { Set-NgLockout @{ Threshold = [int]$r.Threshold; Duration = [int]$r.Duration; Window = [int]$r.Window } }
        'audit' {
            # Already as it was (the change that was saved for never took): nothing to put back.
            $now = Get-NgAuditSettings
            $current = 0; if ($null -ne $now -and $now.ContainsKey([string]$r.Guid)) { $current = $now[[string]$r.Guid] }
            if ($null -eq $now -or $current -ne [int]$r.Value) { Set-NgAudit ([string]$r.Guid) ([int]$r.Value) }
        }
        'attack-rule' {
            $now = Get-NgAttackRules
            if ($null -eq $now) { throw 'attack rules unreadable' }
            $guid = [string]$r.Guid
            # Someone changed the rule after NixGuard did: their choice stays.
            if (-not $now.ContainsKey($guid) -or $now[$guid] -ne [int]$r.Set) { return }
            if ($r.Existed) { Set-NgAttackRule $guid ([int]$r.Value) } else { Remove-NgAttackRule $guid }
            # Read back: Defender can drop a change without an error, and then the saved value is still needed. A group
            # policy that sets the rule since is the one exception: its value shows whatever NixGuard puts back.
            if ($null -ne (Get-NgReg $script:ATTACK_POLICY $guid)) { return }
            $now = Get-NgAttackRules
            if ($null -eq $now) { throw 'attack rules unreadable' }
            if ($r.Existed) { if ($now[$guid] -ne [int]$r.Value) { throw 'attack rule not put back' } } elseif ($now.ContainsKey($guid)) { throw 'attack rule not removed' }
        }
    }
}
# Puts back everything a fix saved, newest first. One record Windows refuses does not stop the others; it throws at the
# end, so the caller keeps the saved state and the undo can be tried again.
function Restore-NgSaved([string]$Id) {
    $records = @(Read-NgSaved $Id)
    [array]::Reverse($records)
    $failed = 0
    foreach ($r in $records) { try { Restore-NgRecord $r } catch { $failed++ } }
    if ($failed -gt 0) { throw "$failed saved setting(s) could not be put back" }
}

function Test-NgRegIs([string]$Path, [string]$Name, $Value) {
    $v = Get-NgReg $Path $Name
    return ($null -ne $v -and [string]$v.Value -eq [string]$Value)
}
# "Not there, or exactly this": the CIS checks that pass while Windows' default is in effect.
function Test-NgRegAbsentOr([string]$Path, [string]$Name, $Value) {
    $v = Get-NgReg $Path $Name
    return ($null -eq $v -or [string]$v.Value -eq [string]$Value)
}

# A policy value that a domain's group policy may own: on a domain member where the value is already set to something
# else, writing it locally would only last until the next policy refresh, so the fix is refused instead.
function Test-NgPolicyOwned([string]$Path, [string]$Name, $Wanted) {
    $v = Get-NgReg $Path $Name
    if ($null -eq $v -or [string]$v.Value -eq [string]$Wanted) { return $false }
    return (Get-NgComputer).PartOfDomain
}

# --- Fixes ------------------------------------------------------------------------------------------------------------
# Each Invoke-Fix<Name> takes apply|undo|check. apply returns $null when done, or a refusal reason word; check returns
# $true when the setting is in place.

# CIS 2.3.7.3 (26025): the computer locks after 15 minutes without input.
$script:SYS_POLICY = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
function Invoke-FixWinScreenLock([string]$Mode) {
    $check = { $v = Get-NgReg $script:SYS_POLICY 'InactivityTimeoutSecs'; ($null -ne $v -and [int64]$v.Value -gt 0 -and [int64]$v.Value -le 900) }
    switch ($Mode) {
        'check' { return (& $check) }
        'apply' {
            if (Test-NgPolicyOwned $script:SYS_POLICY 'InactivityTimeoutSecs' 900) { return 'managed-by-policy' }
            Set-NgSavedReg 'win-screen-lock' $script:SYS_POLICY 'InactivityTimeoutSecs' 'DWord' 900
            return $null
        }
        'undo' { Restore-NgSaved 'win-screen-lock' }
    }
}

# CIS 1.2.1-1.2.3 and NixGuard SOC 2 3004: lock a local account for 15 minutes after 5 wrong passwords in 15 minutes.
# Only the values that fail change (a stricter threshold or a longer duration stays). Refused on a domain controller.
function Get-NgLockoutTarget($Now) {
    $t = @{ Threshold = $Now.Threshold; Duration = $Now.Duration; Window = $Now.Window }
    if ($t.Threshold -lt 1 -or $t.Threshold -gt 5) { $t.Threshold = 5 }
    if ($t.Duration -lt 15) { $t.Duration = 15 }
    if ($t.Window -lt 15) { $t.Window = 15 }
    if ($t.Window -gt $t.Duration) { $t.Duration = $t.Window }
    return $t
}
# net accounts refuses an observation window longer than the lockout duration, so the order of the two depends on
# whether the duration grows or shrinks. The threshold goes last when turning lockout on and first when turning it off.
function Set-NgLockout($Target) {
    $now = Get-NgLockout
    if ($null -eq $now) { throw 'lockout policy unreadable' }
    if ($Target.Threshold -eq 0 -and $now.Threshold -ne 0) { Set-NgLockoutValue 'lockoutthreshold' 0 }
    if ($Target.Duration -ge $now.Duration) {
        if ($Target.Duration -ne $now.Duration) { Set-NgLockoutValue 'lockoutduration' $Target.Duration }
        if ($Target.Window -ne $now.Window) { Set-NgLockoutValue 'lockoutwindow' $Target.Window }
    } else {
        if ($Target.Window -ne $now.Window) { Set-NgLockoutValue 'lockoutwindow' $Target.Window }
        Set-NgLockoutValue 'lockoutduration' $Target.Duration
    }
    if ($Target.Threshold -ne 0 -and $Target.Threshold -ne $now.Threshold) { Set-NgLockoutValue 'lockoutthreshold' $Target.Threshold }
}
function Invoke-FixWinAccountLockout([string]$Mode) {
    switch ($Mode) {
        'check' {
            $now = Get-NgLockout
            return ($null -ne $now -and $now.Threshold -ge 1 -and $now.Threshold -le 5 -and $now.Duration -ge 15 -and $now.Window -ge 15)
        }
        'apply' {
            if ((Get-NgComputer).DomainController) { return 'domain-controller' }
            $now = Get-NgLockout
            if ($null -eq $now) { return 'state-unknown' }
            Save-NgRecord 'win-account-lockout' 'lockout' @{ Kind = 'lockout'; Threshold = $now.Threshold; Duration = $now.Duration; Window = $now.Window }
            Set-NgLockout (Get-NgLockoutTarget $now)
            return $null
        }
        'undo' { Restore-NgSaved 'win-account-lockout' }
    }
}

# CIS 17.x (15 checks) and NixGuard SOC 2 3005: audit sign-ins, account and group changes, policy changes and system
# integrity, plus CIS 2.3.2.1 (26013) so these subcategory settings are the ones Windows uses. Only adds success or failure
# auditing where a check asks for it; never removes any. Not the noisy ones (process creation, file shares, object
# access, privilege use).
$script:AUDIT = [ordered]@{
    '{0CCE923F-69AE-11D9-BED3-505054503030}' = 3  # Credential Validation
    '{0CCE9237-69AE-11D9-BED3-505054503030}' = 1  # Security Group Management
    '{0CCE9235-69AE-11D9-BED3-505054503030}' = 3  # User Account Management
    '{0CCE9217-69AE-11D9-BED3-505054503030}' = 2  # Account Lockout
    '{0CCE9249-69AE-11D9-BED3-505054503030}' = 1  # Group Membership
    '{0CCE9216-69AE-11D9-BED3-505054503030}' = 1  # Logoff
    '{0CCE9215-69AE-11D9-BED3-505054503030}' = 3  # Logon
    '{0CCE921C-69AE-11D9-BED3-505054503030}' = 3  # Other Logon/Logoff Events
    '{0CCE921B-69AE-11D9-BED3-505054503030}' = 1  # Special Logon
    '{0CCE922F-69AE-11D9-BED3-505054503030}' = 1  # Audit Policy Change
    '{0CCE9230-69AE-11D9-BED3-505054503030}' = 1  # Authentication Policy Change
    '{0CCE9231-69AE-11D9-BED3-505054503030}' = 1  # Authorization Policy Change
    '{0CCE9210-69AE-11D9-BED3-505054503030}' = 1  # Security State Change
    '{0CCE9211-69AE-11D9-BED3-505054503030}' = 1  # Security System Extension
    '{0CCE9212-69AE-11D9-BED3-505054503030}' = 3  # System Integrity
}
$script:LSA = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
function Invoke-FixWinAuditPolicy([string]$Mode) {
    switch ($Mode) {
        'check' {
            if (-not (Test-NgRegIs $script:LSA 'SCENoApplyLegacyAuditPolicy' 1)) { return $false }
            $now = Get-NgAuditSettings
            if ($null -eq $now) { return $false }
            foreach ($g in $script:AUDIT.Keys) { if (-not $now.ContainsKey($g) -or (($now[$g] -band $script:AUDIT[$g]) -ne $script:AUDIT[$g])) { return $false } }
            return $true
        }
        'apply' {
            $now = Get-NgAuditSettings
            if ($null -eq $now) { return 'state-unknown' }
            if (Test-NgPolicyOwned $script:LSA 'SCENoApplyLegacyAuditPolicy' 1) { return 'managed-by-policy' }
            if (-not (Test-NgRegIs $script:LSA 'SCENoApplyLegacyAuditPolicy' 1)) { Set-NgSavedReg 'win-audit-policy' $script:LSA 'SCENoApplyLegacyAuditPolicy' 'DWord' 1 }
            foreach ($g in $script:AUDIT.Keys) {
                $old = 0; if ($now.ContainsKey($g)) { $old = $now[$g] }
                $want = $old -bor $script:AUDIT[$g]
                if ($want -eq $old) { continue }
                Save-NgRecord 'win-audit-policy' ("audit|$g") @{ Kind = 'audit'; Guid = $g; Value = $old }
                Set-NgAudit $g $want
            }
            return $null
        }
        'undo' { Restore-NgSaved 'win-audit-policy' }
    }
}

# CIS 18.10.43.x (4 checks): Microsoft Defender Antivirus blocks potentially unwanted apps, scans removable drives and
# e-mail, and computes file hashes. Only while Defender is the active antivirus: with another one in charge these
# settings would make the checks pass without protecting anything, so the fix is refused.
$script:DEF = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
$script:DEF_VALUES = @(
    @{ Path = $script:DEF; Name = 'PUAProtection'; Value = 1 },
    @{ Path = "$($script:DEF)\Scan"; Name = 'DisableRemovableDriveScanning'; Value = 0 },
    @{ Path = "$($script:DEF)\Scan"; Name = 'DisableEmailScanning'; Value = 0 },
    @{ Path = "$($script:DEF)\MpEngine"; Name = 'EnableFileHashComputation'; Value = 1 }
)
function Invoke-FixWinDefenderScanning([string]$Mode) {
    switch ($Mode) {
        'check' { foreach ($v in $script:DEF_VALUES) { if (-not (Test-NgRegIs $v.Path $v.Name $v.Value)) { return $false } }; return $true }
        'apply' {
            $mode = Get-NgDefenderMode
            if ($mode -eq 'passive') { return 'other-antivirus' }
            if ($mode -ne 'active') { return 'defender-unavailable' }
            foreach ($v in $script:DEF_VALUES) { if (Test-NgPolicyOwned $v.Path $v.Name $v.Value) { return 'managed-by-policy' } }
            foreach ($v in $script:DEF_VALUES) { if (-not (Test-NgRegIs $v.Path $v.Name $v.Value)) { Set-NgSavedReg 'win-defender-scanning' $v.Path $v.Name 'DWord' $v.Value } }
            return $null
        }
        'undo' { Restore-NgSaved 'win-defender-scanning' }
    }
}

# CIS 18.10.8.1-18.10.8.3 (3 checks): no AutoPlay and no AutoRun, so a USB stick or disc never starts anything by
# itself. Opening its files by hand still works.
$script:EXPLORER_POLICY = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer'
$script:EXPLORER_CV = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
$script:AUTOPLAY_VALUES = @(
    @{ Path = $script:EXPLORER_POLICY; Name = 'NoAutoplayfornonVolume'; Value = 1 },
    @{ Path = $script:EXPLORER_CV; Name = 'NoAutorun'; Value = 1 },
    @{ Path = $script:EXPLORER_CV; Name = 'NoDriveTypeAutoRun'; Value = 255 }
)
function Invoke-FixWinAutoplayOff([string]$Mode) {
    switch ($Mode) {
        'check' { foreach ($v in $script:AUTOPLAY_VALUES) { if (-not (Test-NgRegIs $v.Path $v.Name $v.Value)) { return $false } }; return $true }
        'apply' {
            foreach ($v in $script:AUTOPLAY_VALUES) { if (Test-NgPolicyOwned $v.Path $v.Name $v.Value) { return 'managed-by-policy' } }
            foreach ($v in $script:AUTOPLAY_VALUES) { if (-not (Test-NgRegIs $v.Path $v.Name $v.Value)) { Set-NgSavedReg 'win-autoplay-off' $v.Path $v.Name 'DWord' $v.Value } }
            return $null
        }
        'undo' { Restore-NgSaved 'win-autoplay-off' }
    }
}

# CIS 18.4.2, 18.4.3 and 18.6.8.1 (3 checks): no SMB1 (the protocol WannaCry spread over) and no unauthenticated guest
# access to other computers' shares. The SMB1 client driver is turned off the way Microsoft documents it: the
# Workstation service stops depending on it (otherwise it would not start), then the driver is disabled. That part
# takes effect at the next restart; the SMB1 server and guest logons stop at once. Refused while an SMB1 connection is
# open, because something on the network still needs it.
$script:SMB_SERVER = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
$script:SMB1_CLIENT = 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10'
$script:WORKSTATION = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation'
$script:LANMAN_POLICY = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation'
function Invoke-FixWinSmbLegacyOff([string]$Mode) {
    switch ($Mode) {
        'check' {
            $client = (-not (Test-NgKey $script:SMB1_CLIENT)) -or (Test-NgRegAbsentOr $script:SMB1_CLIENT 'Start' 4)
            return ($client -and (Test-NgRegAbsentOr $script:SMB_SERVER 'SMB1' 0) -and (Test-NgRegIs $script:LANMAN_POLICY 'AllowInsecureGuestAuth' 0))
        }
        'apply' {
            if (Test-NgSmb1InUse) { return 'legacy-smb-in-use' }
            if (Test-NgPolicyOwned $script:LANMAN_POLICY 'AllowInsecureGuestAuth' 0) { return 'managed-by-policy' }
            if (-not (Test-NgRegAbsentOr $script:SMB_SERVER 'SMB1' 0)) { Set-NgSavedReg 'win-smb-legacy-off' $script:SMB_SERVER 'SMB1' 'DWord' 0 }
            if ((Test-NgKey $script:SMB1_CLIENT) -and -not (Test-NgRegAbsentOr $script:SMB1_CLIENT 'Start' 4)) {
                $dep = Get-NgReg $script:WORKSTATION 'DependOnService'
                if ($null -ne $dep -and @($dep.Value | Where-Object { $_ -ieq 'MRxSmb10' }).Count -gt 0) {
                    Set-NgSavedReg 'win-smb-legacy-off' $script:WORKSTATION 'DependOnService' 'MultiString' ([string[]]@($dep.Value | Where-Object { $_ -ine 'MRxSmb10' }))
                }
                Set-NgSavedReg 'win-smb-legacy-off' $script:SMB1_CLIENT 'Start' 'DWord' 4
            }
            if (-not (Test-NgRegIs $script:LANMAN_POLICY 'AllowInsecureGuestAuth' 0)) { Set-NgSavedReg 'win-smb-legacy-off' $script:LANMAN_POLICY 'AllowInsecureGuestAuth' 'DWord' 0 }
            return $null
        }
        'undo' { Restore-NgSaved 'win-smb-legacy-off' }
    }
}

# Microsoft Defender's attack surface reduction rules (no CIS or SOC 2 check reads them the way this sets them): one
# blocks, four only watch, which Defender writes to its own log (event 1121 for a block, 1122 for a watch). Blocking starts
# with the one Microsoft suggests blocking at once, because its watch mode is mostly noise. GUIDs:
# https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
# A rule that is already stricter stays (block or warn where this only watches). Refused while Defender is not the active
# antivirus, or its real-time or cloud protection is off: the rules would look on and do nothing.
$script:ATTACK_RULES = [ordered]@{
    '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2' = 1  # Block credential stealing from LSASS
    '5beb7efe-fd9a-4556-801d-275e5ffc04cc' = 2  # Potentially obfuscated scripts
    'd3e037e1-3eb8-44c8-a917-57927947596d' = 2  # JavaScript or VBScript launching downloaded programs
    'c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb' = 2  # Copied or impersonated system tools
    'c1db55ab-c21a-4637-bb3f-a12568109d35' = 2  # Advanced protection against ransomware
}
$script:ATTACK_POLICY = "$($script:DEF)\Windows Defender Exploit Guard\ASR\Rules"
function Test-NgAttackRule($Now, [string]$Guid) {
    if (-not $Now.ContainsKey($Guid)) { return $false }
    if ($script:ATTACK_RULES[$Guid] -eq 1) { return ($Now[$Guid] -eq 1) }
    return (@(1, 2, 6) -contains $Now[$Guid])
}
function Invoke-FixWinAttackRules([string]$Mode) {
    switch ($Mode) {
        'check' {
            if ((Get-NgDefenderMode) -ne 'active') { return $false }
            $needs = Get-NgDefenderNeeds
            if ($null -eq $needs -or -not $needs.RealTime -or -not $needs.Cloud) { return $false }
            $now = Get-NgAttackRules
            if ($null -eq $now) { return $false }
            foreach ($g in $script:ATTACK_RULES.Keys) { if (-not (Test-NgAttackRule $now $g)) { return $false } }
            return $true
        }
        'apply' {
            $mode = Get-NgDefenderMode
            if ($mode -eq 'passive') { return 'other-antivirus' }
            if ($mode -ne 'active') { return 'defender-unavailable' }
            $needs = Get-NgDefenderNeeds
            if ($null -eq $needs) { return 'state-unknown' }
            if (-not $needs.RealTime) { return 'real-time-off' }
            if (-not $needs.Cloud) { return 'cloud-protection-off' }
            $now = Get-NgAttackRules
            if ($null -eq $now) { return 'state-unknown' }
            # A group policy's value always wins over this one, on a domain or not.
            foreach ($g in $script:ATTACK_RULES.Keys) { if (-not (Test-NgAttackRule $now $g) -and $null -ne (Get-NgReg $script:ATTACK_POLICY $g)) { return 'managed-by-policy' } }
            foreach ($g in $script:ATTACK_RULES.Keys) {
                if (Test-NgAttackRule $now $g) { continue }
                $rec = @{ Kind = 'attack-rule'; Guid = $g; Existed = $now.ContainsKey($g); Set = $script:ATTACK_RULES[$g] }
                if ($rec.Existed) { $rec.Value = $now[$g] }
                Save-NgRecord 'win-attack-rules' ("attack-rule|$g") $rec
                Set-NgAttackRule $g $script:ATTACK_RULES[$g]
            }
            return $null
        }
        'undo' { Restore-NgSaved 'win-attack-rules' }
    }
}

# --- Main -------------------------------------------------------------------------------------------------------------
function Invoke-NgHarden([string]$RawOp, [string]$RawFix, [string]$RawRun) {
    $script:OpWord = ''; $script:FixWord = ''; $script:RunWord = ''
    if ($RawRun -cmatch $script:RUN_RE) { $script:RunWord = $RawRun }
    if ($RawOp -cne 'apply' -and $RawOp -cne 'undo') { Write-NgLog 'Error: refused operation.'; Write-NgResult 'failure' 'invalid-operation'; return 1 }
    $script:OpWord = $RawOp
    if (-not ($script:FIXES -ccontains $RawFix)) { Write-NgLog 'Error: refused fix (not one NixGuard knows).'; Write-NgResult 'failure' 'unknown-fix'; return 1 }
    $script:FixWord = $RawFix
    $fn = 'Invoke-Fix' + (($RawFix -split '-' | ForEach-Object { $_.Substring(0, 1).ToUpper() + $_.Substring(1) }) -join '')

    if ($RawOp -eq 'apply') {
        try {
            if (-not (Test-NgApplied $RawFix) -and (& $fn 'check')) { Write-NgLog "$RawFix is already in place; nothing was changed."; Write-NgResult 'success' 'already-compliant'; return 0 }
            Write-NgLog "Applying $RawFix."
            $refused = & $fn 'apply'
        } catch {
            # Whatever this run had changed is put back before reporting (the saved state is kept if it was applied before,
            # or if something could not be put back, so it can still be undone).
            $kind = $_.Exception.GetType().Name
            $back = 'it was taken back'
            try { if (-not (Test-NgApplied $RawFix)) { Restore-NgSaved $RawFix; Clear-NgState $RawFix } else { $back = 'an earlier apply can still be undone' } } catch { $back = 'part of it could not be taken back; undo tries again' }
            Write-NgLog "Not applied: Windows did not accept the change ($kind); $back."
            Write-NgResult 'failure' 'change-failed'; return 1
        }
        if ($refused) {
            if (-not (Test-NgApplied $RawFix)) { Clear-NgState $RawFix }
            Write-NgLog "Not applied: $refused. Nothing was changed."
            Write-NgResult 'failure' ([string]$refused); return 1
        }
        Set-NgApplied $RawFix
        if (& $fn 'check') { Write-NgLog "Applied $RawFix and read it back."; Write-NgResult 'success' 'applied'; return 0 }
        Write-NgLog "Applied $RawFix, but the setting did not read back as expected."; Write-NgResult 'failure' 'not-in-effect'; return 1
    }
    if (-not (Test-NgState $RawFix)) { Write-NgLog "Nothing to undo for $RawFix."; Write-NgResult 'success' 'not-applied'; return 0 }
    Write-NgLog "Undoing $RawFix."
    try { & $fn 'undo' } catch { Write-NgLog "Undo of $RawFix failed ($($_.Exception.GetType().Name)); the saved state is kept, so it can be tried again."; Write-NgResult 'failure' 'change-failed'; return 1 }
    Clear-NgState $RawFix
    Write-NgLog "Undid ${RawFix}: what NixGuard changed is back as it was."; Write-NgResult 'success' 'restored'; return 0
}

if (-not $Library) {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $rc = @(Invoke-NgHarden $Op $Fix $Run)
    exit ([int]$rc[-1])
}
