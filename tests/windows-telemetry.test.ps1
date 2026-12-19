# Checks for windows/nixguard-telemetry.ps1 that need no Windows: which files get a read audit entry, the Security
# channel query (its size, that the stock exclusions stay, what it adds), and that ossec.conf is changed only when its
# query is Wazuh's stock one or one this script wrote. Audit policy, audit entries and the scheduled task need Windows
# and are not run here. Run with PowerShell 7 on any OS: pwsh -NoProfile -File tests/windows-telemetry.test.ps1
$ErrorActionPreference = 'Stop'
$script:Fails = 0; $script:Passes = 0
function Check([string]$Name, [bool]$Ok) {
    if ($Ok) { $script:Passes++ } else { $script:Fails++; Write-Output "FAIL: $Name" }
}

$env:NIXGUARD_TELEMETRY_LIB = '1'
. (Join-Path $PSScriptRoot '..' 'windows' 'nixguard-telemetry.ps1')

$work = Join-Path ([IO.Path]::GetTempPath()) ("ngtel-" + [guid]::NewGuid().ToString('N'))
function Touch([string]$Rel) {
    $p = Join-Rel $work $Rel
    New-Item -ItemType Directory -Force -Path (Split-Path $p) | Out-Null
    New-Item -ItemType File -Force -Path $p | Out-Null
}
try {
    Touch 'Users\alice\AppData\Local\Google\Chrome\User Data\Default\Login Data'
    Touch 'Users\alice\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies'
    Touch 'Users\alice\AppData\Local\Google\Chrome\User Data\Profile 2\Web Data'
    Touch 'Users\alice\AppData\Local\Google\Chrome\User Data\Default\History'
    Touch 'Users\alice\AppData\Local\Google\Chrome\User Data\System Profile\Login Data'
    Touch 'Users\alice\AppData\Local\Microsoft\Edge\User Data\Default\Login Data'
    Touch 'Users\alice\AppData\Roaming\Mozilla\Firefox\Profiles\x1.default-release\key4.db'
    Touch 'Users\alice\AppData\Roaming\Mozilla\Firefox\Profiles\x1.default-release\places.sqlite'
    Touch 'Users\alice\.ssh\id_rsa'
    Touch 'Users\alice\.ssh\id_rsa.pub'
    Touch 'Users\alice\.cursor\mcp.json'
    Touch 'Users\alice\AppData\Roaming\Claude\claude_desktop_config.json'
    Touch 'Users\alice\code\app\.env'
    Touch 'Users\Public\.cursor\mcp.json'
    Touch 'Users\Default\AppData\Local\Google\Chrome\User Data\Default\Login Data'

    $targets = @(Get-TelemetryTargets (Join-Rel $work 'Users') | ForEach-Object { $_.Substring($work.Length + 1).Replace([IO.Path]::DirectorySeparatorChar, '\') })
    $expected = @(
        'Users\alice\AppData\Local\Google\Chrome\User Data\Default\Login Data',
        'Users\alice\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies',
        'Users\alice\AppData\Local\Google\Chrome\User Data\Profile 2\Web Data',
        'Users\alice\AppData\Local\Microsoft\Edge\User Data\Default\Login Data',
        'Users\alice\AppData\Roaming\Mozilla\Firefox\Profiles\x1.default-release\key4.db',
        'Users\alice\.ssh\id_rsa',
        'Users\alice\.cursor\mcp.json',
        'Users\alice\AppData\Roaming\Claude\claude_desktop_config.json')
    foreach ($e in $expected) { Check "target: $e" ($targets -contains $e) }
    Check "exactly the expected targets (got: $($targets -join '; '))" ($targets.Count -eq $expected.Count)

    # The query.
    $q = Get-SecurityQuery $true
    $comparisons = ([regex]::Matches($q, '!=|(?<!!)=')).Count
    Check "query has 22 comparisons (got $comparisons)" ($comparisons -eq 22)
    foreach ($id in $StockExcluded) { if ($id -ne 4663) { Check "query keeps stock exclusion $id" ($q -match "EventID != $id\b") } }
    Check 'query drops other 4688 when filtering' ($q -match 'EventID != 4688')
    Check 'query admits read audits only (AccessMask 0x1)' ($q -match "System\[EventID=4663\] and EventData\[Data\[@Name='AccessMask'\]='0x1'\]")
    Check 'query admits schtasks.exe 4688' ($q -match "NewProcessName'\]='C:\\Windows\\System32\\schtasks.exe'")
    $q2 = Get-SecurityQuery $false
    Check 'no 4688 changes when process auditing was on before NixGuard' (($q2 -notmatch '4688'))
    Check 'brackets balance' ((($q.ToCharArray() | Where-Object { $_ -eq '[' }).Count) -eq (($q.ToCharArray() | Where-Object { $_ -eq ']' }).Count))

    # ossec.conf: the stock agent query (Wazuh 4.9.1 src/win32/ossec.conf, as installed).
    $stockConf = @'
<ossec_config>
  <localfile>
    <location>Application</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>Security</location>
    <log_format>eventchannel</log_format>
    <query>Event/System[EventID != 5145 and EventID != 5156 and EventID != 5447 and
      EventID != 4656 and EventID != 4658 and EventID != 4663 and EventID != 4660 and
      EventID != 4670 and EventID != 4690 and EventID != 4703 and EventID != 4907 and
      EventID != 5152 and EventID != 5157]</query>
  </localfile>
</ossec_config>
'@
    $conf = Join-Path $work 'ossec.conf'
    Set-Content -LiteralPath $conf -Value $stockConf
    Check 'stock query is changed' ((Set-SecurityQuery $conf $q) -eq 'changed')
    [xml]$x = Get-Content -LiteralPath $conf -Raw
    $saved = @($x.ossec_config.localfile | Where-Object { $_.location -eq 'Security' })[0].query
    Check 'saved query is the new one' ($saved -eq $q)
    Check 'Application channel untouched' (@($x.ossec_config.localfile).Count -eq 2)
    Check 'second run: unchanged' ((Set-SecurityQuery $conf $q) -eq 'unchanged')
    Check 'own query can switch mode' ((Set-SecurityQuery $conf $q2) -eq 'changed')
    Set-Content -LiteralPath $conf -Value ($stockConf -replace 'EventID != 5157\]', 'EventID != 5157 and EventID != 4624]')
    Check 'customised query left alone' ((Set-SecurityQuery $conf $q) -eq 'custom')
    Check 'customised file not rewritten' ((Get-Content -LiteralPath $conf -Raw) -match 'EventID != 4624')
    Set-Content -LiteralPath $conf -Value '<ossec_config><localfile><location>System</location><log_format>eventchannel</log_format></localfile></ossec_config>'
    Check 'no Security entry reported' ((Set-SecurityQuery $conf $q) -eq 'missing')
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Output "windows-telemetry: $($script:Passes) passed, $($script:Fails) failed"
if ($script:Fails -ne 0) { exit 1 }
