# NixGuard endpoint telemetry (Windows). Turns on the Windows events NixGuard's manager rules need to see:
#   - which program read a browser's saved passwords, cookies or card data, an SSH private key, or an AI coding agent's
#     MCP config (an audit entry, "ReadData, Success, Everyone", on those files only: event 4663 with the file path and
#     the program's path, never what the file holds);
#   - which program ran schtasks.exe (process creation, event 4688, forwarded only for schtasks.exe; command lines are
#     not turned on, so a password given to schtasks /rp is never recorded);
#   - the scheduled task that was created and the command it runs (event 4698; stock rule 60228).
# It changes the agent's Security channel query so the agent forwards those events and nothing else new, and only when
# that query is still Wazuh's stock one (or one this script wrote). Windows checks the new query before it is saved.
#
#   nixguard-telemetry.ps1 -Action apply [-RestartIfChanged]   idempotent; run by setup, by update-active-response.ps1,
#                                                              and by the scheduled task NixGuard-Telemetry-Refresh
#                                                              (at startup, at every sign-in and daily) for new profiles
#   nixguard-telemetry.ps1 -Action remove                      undoes the audit entries, the audit policy this script
#                                                              turned on, and the scheduled task
# Limits: a .env file can be anywhere, so it is not covered; Chrome's "Local State" and Firefox's logins.json are
# rewritten by replacing the file, which drops the audit entry until the next refresh (Login Data, Cookies, Web Data and
# key4.db keep it). A domain group policy that sets advanced audit policy can turn these subcategories back off.
param(
    [ValidateSet('apply', 'remove')][string]$Action = 'apply',
    [switch]$RestartIfChanged
)

$TaskName = 'NixGuard-Telemetry-Refresh'
$StateKey = 'HKLM:\SOFTWARE\NixGuard\Telemetry'
$EveryoneSid = 'S-1-1-0'
# Advanced audit policy subcategories, by GUID so the script works in any Windows language.
$FileSystemGuid = '{0CCE921D-69AE-11D9-BED3-505054503030}'
$OtherObjectAccessGuid = '{0CCE9227-69AE-11D9-BED3-505054503030}'
$ProcessCreationGuid = '{0CCE922B-69AE-11D9-BED3-505054503030}'
# Wazuh's stock Security query (agent 4.x ossec.conf): everything except these noisy events.
$StockExcluded = @(5145, 5156, 5447, 4656, 4658, 4663, 4660, 4670, 4690, 4703, 4907, 5152, 5157)
# CIS Windows benchmark (Security log size, Level 1): 196,608 KB. Process creation auditing fills a 20 MB log in days.
$SecurityLogMinBytes = 196608KB

# Join-Path for a relative path written with backslashes, one part at a time (so the tests also run on Linux).
function Join-Rel([string]$Base, [string]$Rel) {
    foreach ($part in $Rel.Split('\')) { $Base = Join-Path $Base $part }
    return $Base
}

function Get-TelemetryTargets([string]$UsersRoot) {
    $skip = @('Public', 'Default', 'Default User', 'All Users')
    $chromium = @('Google\Chrome\User Data', 'Google\Chrome Beta\User Data', 'Microsoft\Edge\User Data',
        'BraveSoftware\Brave-Browser\User Data', 'Vivaldi\User Data', 'Chromium\User Data')
    $chromiumFiles = @('Login Data', 'Network\Cookies', 'Web Data')
    $aiConfigs = @('.cursor\mcp.json', '.codeium\windsurf\mcp_config.json', 'AppData\Roaming\Code\User\mcp.json',
        'AppData\Roaming\Claude\claude_desktop_config.json', '.gemini\settings.json', '.codex\config.toml')
    $targets = New-Object System.Collections.Generic.List[string]
    foreach ($user in Get-ChildItem -LiteralPath $UsersRoot -Directory -Force -ErrorAction SilentlyContinue) {
        if ($skip -contains $user.Name -or ($user.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
        $u = $user.FullName
        foreach ($root in $chromium) {
            $base = Join-Rel $u ('AppData\Local\' + $root)
            if (-not (Test-Path -LiteralPath $base -PathType Container)) { continue }
            foreach ($p in Get-ChildItem -LiteralPath $base -Directory -Force -ErrorAction SilentlyContinue) {
                if ($p.Name -ne 'Default' -and $p.Name -notlike 'Profile *') { continue }
                foreach ($f in $chromiumFiles) { $targets.Add((Join-Rel $p.FullName $f)) }
            }
        }
        $ffBase = Join-Rel $u 'AppData\Roaming\Mozilla\Firefox\Profiles'
        if (Test-Path -LiteralPath $ffBase -PathType Container) {
            foreach ($p in Get-ChildItem -LiteralPath $ffBase -Directory -Force -ErrorAction SilentlyContinue) {
                foreach ($f in @('logins.json', 'key4.db', 'cookies.sqlite')) { $targets.Add((Join-Path $p.FullName $f)) }
            }
        }
        $ssh = Join-Path $u '.ssh'
        if (Test-Path -LiteralPath $ssh -PathType Container) {
            foreach ($k in Get-ChildItem -LiteralPath $ssh -File -Force -Filter 'id_*' -ErrorAction SilentlyContinue) {
                if ($k.Name -notlike '*.pub') { $targets.Add($k.FullName) }
            }
        }
        foreach ($f in $aiConfigs) { $targets.Add((Join-Rel $u $f)) }
    }
    # Only files that exist, at most 300.
    return @($targets | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 300)
}

# The Security channel query: the stock exclusions, plus read audits (4663 with ReadData) and, when this script turned
# process creation auditing on, every 4688 dropped except schtasks.exe. 22 comparisons; Windows checks it before it is
# saved, and a refused query falls back to the read audits alone.
function Get-SecurityQuery([bool]$FilterProcessCreation) {
    $excluded = $StockExcluded
    if ($FilterProcessCreation) { $excluded = $excluded + 4688 }
    $stock = ($excluded | ForEach-Object { "EventID != $_" }) -join ' and '
    $q = "*[System[$stock] or (System[EventID=4663] and EventData[Data[@Name='AccessMask']='0x1'])"
    if ($FilterProcessCreation) {
        $q += " or (System[EventID=4688] and EventData[Data[@Name='NewProcessName']='C:\Windows\System32\schtasks.exe' or Data[@Name='NewProcessName']='C:\Windows\SysWOW64\schtasks.exe'])"
    }
    return $q + ']'
}

function Test-OursOrStockQuery([string]$Query) {
    $n = ($Query -replace '\s+', ' ').Trim()
    $stock = 'Event/System[' + (($StockExcluded | ForEach-Object { "EventID != $_" }) -join ' and ') + ']'
    return ($n -eq $stock) -or ($n -eq (Get-SecurityQuery $true)) -or ($n -eq (Get-SecurityQuery $false))
}

# Sets the agent's Security channel query. Returns 'changed', 'unchanged', 'custom' (left alone) or 'missing'.
function Set-SecurityQuery([string]$ConfigPath, [string]$NewQuery) {
    [xml]$conf = Get-Content -LiteralPath $ConfigPath -Raw
    $node = @($conf.ossec_config.localfile | Where-Object { $_.location -eq 'Security' -and $_.log_format -eq 'eventchannel' })
    if ($node.Count -ne 1) { return 'missing' }
    $queryNode = $node[0].SelectSingleNode('query')
    if (-not $queryNode) { return 'custom' }
    if ($queryNode.InnerText -eq $NewQuery) { return 'unchanged' }
    if (-not (Test-OursOrStockQuery $queryNode.InnerText)) { return 'custom' }
    $queryNode.InnerText = $NewQuery
    $conf.Save($ConfigPath)
    return 'changed'
}

function Test-QueryAccepted([string]$Query) {
    try {
        $eq = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery('Security', [System.Diagnostics.Eventing.Reader.PathType]::LogName, $Query)
        $reader = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($eq)
        $reader.Dispose()
        return $true
    } catch { return $false }
}

# 0 no auditing, 1 success, 2 failure, 3 both: read from auditpol /backup, which is not translated.
function Get-AuditSetting([string]$Guid) {
    $file = Join-Path $env:TEMP ("nixguard-audit-" + [guid]::NewGuid().ToString('N') + '.csv')
    try {
        & auditpol.exe /backup /file:"$file" | Out-Null
        $row = Import-Csv -LiteralPath $file | Where-Object { $_.'Subcategory GUID' -eq $Guid } | Select-Object -First 1
        if ($row) { return [int]$row.'Setting Value' } else { return 0 }
    } finally { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
}

function Get-State {
    if (-not (Test-Path $StateKey)) { New-Item -Path $StateKey -Force | Out-Null }
    return Get-ItemProperty -Path $StateKey
}

# Turns on success auditing for a subcategory and remembers that this script did, so remove turns off only that.
function Enable-AuditSuccess([string]$Guid, [string]$Name) {
    $state = Get-State
    if ((Get-AuditSetting $Guid) -band 1) {
        if ($null -eq $state.$Name) { Set-ItemProperty -Path $StateKey -Name $Name -Value 'preexisting' }
        return
    }
    & auditpol.exe /set /subcategory:"$Guid" /success:enable | Out-Null
    Set-ItemProperty -Path $StateKey -Name $Name -Value 'nixguard'
}

function New-ReadAuditRule {
    $sid = New-Object System.Security.Principal.SecurityIdentifier($EveryoneSid)
    return New-Object System.Security.AccessControl.FileSystemAuditRule($sid, 'ReadData', 'None', 'None', 'Success')
}

# Adds (or removes) the read audit entry on one file. Only the file's audit list (SACL) is written.
function Set-ReadAudit([string]$Path, [bool]$Present) {
    $item = Get-Item -LiteralPath $Path -Force
    $sec = $item.GetAccessControl([System.Security.AccessControl.AccessControlSections]::Audit)
    $has = @($sec.GetAuditRules($true, $false, [System.Security.Principal.SecurityIdentifier]) | Where-Object {
            $_.IdentityReference.Value -eq $EveryoneSid -and ($_.AuditFlags -band 'Success') -and
            ($_.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::ReadData) }).Count -gt 0
    if ($Present -and -not $has) { $sec.AddAuditRule((New-ReadAuditRule)) }
    elseif (-not $Present -and $has) { $sec.RemoveAuditRuleSpecific((New-ReadAuditRule)) }
    else { return $false }
    $item.SetAccessControl($sec)
    return $true
}

function Get-AgentPath {
    if ([IntPtr]::Size -eq 8) { return 'C:\Program Files (x86)\ossec-agent' } else { return 'C:\Program Files\ossec-agent' }
}

function Invoke-Apply {
    $agent = Get-AgentPath
    $config = Join-Path $agent 'ossec.conf'
    $usersRoot = Join-Path $env:SystemDrive 'Users'
    $state = Get-State

    # 1. The agent's query first: process creation auditing is only turned on once the agent will forward schtasks
    #    alone, never every process. If process creation was already on before NixGuard, the stock query already
    #    forwards every 4688 and is left that way.
    if ($null -eq $state.ProcessCreation) {
        $wasOn = ((Get-AuditSetting $ProcessCreationGuid) -band 1) -ne 0
        Set-ItemProperty -Path $StateKey -Name ProcessCreation -Value $(if ($wasOn) { 'preexisting' } else { 'pending' })
        $state = Get-State
    }
    $filter = $state.ProcessCreation -ne 'preexisting'
    $query = Get-SecurityQuery $filter
    $queryResult = 'rejected'
    if (Test-QueryAccepted $query) { $queryResult = Set-SecurityQuery $config $query }
    elseif ($filter -and (Test-QueryAccepted (Get-SecurityQuery $false))) {
        # Windows refused the longer query: forward the read audits alone and leave process creation auditing off.
        $filter = $false
        $queryResult = Set-SecurityQuery $config (Get-SecurityQuery $false)
    }
    $forwarding = $queryResult -in @('changed', 'unchanged')

    # 2. Audit policy and the Security log size.
    Enable-AuditSuccess $FileSystemGuid 'FileSystem'
    Enable-AuditSuccess $OtherObjectAccessGuid 'OtherObjectAccess'
    if ($forwarding -and $filter) {
        & auditpol.exe /set /subcategory:"$ProcessCreationGuid" /success:enable | Out-Null
        Set-ItemProperty -Path $StateKey -Name ProcessCreation -Value 'nixguard'
    }
    $log = Get-WinEvent -ListLog Security
    if ($log.MaximumSizeInBytes -lt $SecurityLogMinBytes) { & wevtutil.exe sl Security /ms:$SecurityLogMinBytes | Out-Null }

    # 3. The read audit entries.
    $added = 0; $failed = 0
    $targets = Get-TelemetryTargets $usersRoot
    foreach ($t in $targets) {
        try { if (Set-ReadAudit $t $true) { $added++ } } catch { $failed++ }
    }

    # 4. The refresh task: at startup, at every sign-in (new profiles) and daily.
    $self = Join-Path $agent 'nixguard-telemetry.ps1'
    if ((Test-Path -LiteralPath $self) -and -not (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue)) {
        $taskAction = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$self`" -Action apply -RestartIfChanged"
        $triggers = @((New-ScheduledTaskTrigger -AtStartup), (New-ScheduledTaskTrigger -AtLogOn), (New-ScheduledTaskTrigger -Daily -At '04:41'))
        $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
        Register-ScheduledTask -TaskName $TaskName -Action $taskAction -Trigger $triggers -Principal $principal -Settings $settings -Description 'NixGuard: keeps read auditing on browser credential stores, SSH keys and AI agent configs for new profiles.' -Force | Out-Null
    }

    if ($queryResult -eq 'changed' -and $RestartIfChanged) { Restart-Service -Name WazuhSvc -ErrorAction SilentlyContinue }
    $note = switch ($queryResult) {
        'changed' { 'agent query updated (restart the agent)' }
        'unchanged' { 'agent query up to date' }
        'custom' { 'WARNING: the Security channel query was customised, so it was left alone; read and schtasks events are not forwarded' }
        'missing' { 'WARNING: no Security channel entry in ossec.conf; nothing is forwarded' }
        default { 'WARNING: Windows rejected the new query; the agent query is unchanged' }
    }
    Write-Output ("telemetry: {0} files watched ({1} new, {2} failed); {3}" -f $targets.Count, $added, $failed, $note)
}

function Invoke-Remove {
    foreach ($t in Get-TelemetryTargets (Join-Path $env:SystemDrive 'Users')) {
        try { Set-ReadAudit $t $false | Out-Null } catch { }
    }
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    if (Test-Path $StateKey) {
        $state = Get-ItemProperty -Path $StateKey
        foreach ($pair in @(@('FileSystem', $FileSystemGuid), @('OtherObjectAccess', $OtherObjectAccessGuid), @('ProcessCreation', $ProcessCreationGuid))) {
            if ($state.($pair[0]) -eq 'nixguard') { & auditpol.exe /set /subcategory:"$($pair[1])" /success:disable | Out-Null }
        }
        Remove-Item -Path $StateKey -Recurse -Force
    }
    Write-Output 'telemetry: removed'
}

# Tests dot-source this file with NIXGUARD_TELEMETRY_LIB=1 to get the functions without running anything.
if ($env:NIXGUARD_TELEMETRY_LIB -ne '1') {
    if ($Action -eq 'apply') { Invoke-Apply } else { Invoke-Remove }
}
