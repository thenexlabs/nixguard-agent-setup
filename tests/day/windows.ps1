# TEST ONLY, never merge: an ordinary day on a Windows computer, then what its event logs hold (the channels our agent sends).
$ErrorActionPreference = 'Continue'
$t0 = Get-Date
Get-ScheduledTask | Out-Null
$chrome = 'C:\Program Files\Google\Chrome\Application\chrome.exe', 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
foreach ($b in $chrome) { if (Test-Path $b) { Start-Process $b '--no-first-run', '--no-default-browser-check', 'https://example.com', 'https://www.wikipedia.org' } }
auditpol /get /category:* | Select-String 'Success|Failure' | ForEach-Object { "AUDIT $_" }
choco install 7zip notepadplusplus vlc -y --no-progress 2>&1 | Select-Object -Last 3
Update-MpSignature -EA 0; Start-MpScan -ScanType QuickScan -AsJob -EA 0 | Out-Null
$p = ConvertTo-SecureString ('Aa1!' + [guid]::NewGuid()) -AsPlainText -Force
New-LocalUser dayuser -Password $p | Out-Null; Add-LocalGroupMember Users dayuser -EA 0
$c = [pscredential]::new('dayuser', $p); Start-Process cmd '/c exit' -Credential $c -WorkingDirectory C:\ -EA 0
$bad = [pscredential]::new('dayuser', (ConvertTo-SecureString 'mistyped' -AsPlainText -Force)); 1..2 | ForEach-Object { try { Start-Process cmd '/c exit' -Credential $bad -WorkingDirectory C:\ } catch {} }
schtasks /create /tn DayTask /tr 'C:\Windows\System32\notepad.exe' /sc daily /f | Out-Null
Restart-Service Spooler, WSearch, BITS, wuauserv -Force -EA 0; gpupdate /force | Out-Null; w32tm /resync | Out-Null
Set-Date (Get-Date).AddSeconds(2) | Out-Null
Add-AppxPackage -Path x -EA 0; winget list 2>$null | Out-Null
New-NetFirewallRule -DisplayName DayApp -Direction Inbound -Program C:\x.exe -Action Allow | Out-Null
(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher().Search('IsInstalled=0').Updates | ForEach-Object { "UPDATE $($_.Title)" }
Start-Sleep 60
Stop-Process -Name chrome, msedge -Force -EA 0
$skip = 5145,5156,5447,4656,4658,4663,4660,4670,4690,4703,4907,5152,5157
$first = $null
foreach ($ch in 'Security', 'System', 'Application', 'Microsoft-Windows-Windows Defender/Operational', 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall') {
  $ev = Get-WinEvent -LogName $ch -EA 0 | Where-Object { $ch -ne 'Security' -or $skip -notcontains $_.Id }
  "CHANNEL $ch $($ev.Count) events since $(($ev | Select-Object -Last 1).TimeCreated), $(($ev | Where-Object TimeCreated -gt $t0).Count) during the day"
  $ev | Group-Object ProviderName, Id, Level, { $_.Keywords -band 0x10000000000000 } | Sort-Object Count -Descending | ForEach-Object {
    $g = $_; $today = ($g.Group | Where-Object TimeCreated -gt $t0).Count
    # A few different ones of each kind: by who did it or what it is about.
    $s = $g.Group | Group-Object { ($_.Properties | Select-Object -First 12 | ForEach-Object { "$($_.Value)" -replace '[0-9a-f-]{6,}|\d+', '#' }) -join '|' } | Sort-Object Count -Descending | Select-Object -First 4
    foreach ($x in $s) {
      $e = $x.Group[0]; $m = "$($e.Message)"; if ($m.Length -gt 700) { $m = $m.Substring(0, 700) }
      'EVENT ' + (@{ ch = $ch; id = $e.Id; n = $x.Count; all = $g.Count; day = $today; Message = $m; Event = $e.ToXml() } | ConvertTo-Json -Compress)
    }
  }
}
exit 0
