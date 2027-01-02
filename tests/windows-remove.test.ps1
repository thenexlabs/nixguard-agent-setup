# Run: pwsh -NoProfile -File tests/windows-remove.test.ps1
# agent-automatic-remove.ps1 with the Windows commands replaced: the scheduled task goes with the agent, and a task that
# is not there or cannot be deleted never stops the rest. Nothing on this machine is changed.
$ErrorActionPreference = 'Stop'
$script = Join-Path $PSScriptRoot '../windows/agent-automatic-remove.ps1'
$failures = 0
function Check($name, $ok) { if ($ok) { Write-Host "ok - $name" } else { Write-Host "not ok - $name"; $global:failures++ } }
function Invoke-Remove([bool]$Task, [bool]$Refuse, [bool]$Agent) {
    $global:calls = [System.Collections.Generic.List[string]]::new()
    function Get-ScheduledTask { param($TaskName) if ($Task) { [pscustomobject]@{ TaskName = $TaskName } } }
    function Unregister-ScheduledTask { [CmdletBinding(SupportsShouldProcess)] param($TaskName) $global:calls.Add("unregister $TaskName"); if ($Refuse) { throw 'Access is denied.' } }
    # Every path reads as missing, so no installed release program runs and no real folder is reached.
    function Test-Path { $false }
    function Remove-Item { $global:calls.Add('remove-item') }
    function Stop-Service { $global:calls.Add('stop-service') }
    function Start-Sleep { }
    function Get-Service { [pscustomobject]@{ Status = 'Stopped' } }
    function Get-ItemProperty { if ($Agent) { [pscustomobject]@{ DisplayName = 'Wazuh Agent'; UninstallString = 'MsiExec.exe /I{A}'; PSChildName = '{A}' } } }
    function Start-Process { param($FilePath, $ArgumentList, [switch]$Wait, [switch]$NoNewWindow) $global:calls.Add("$FilePath $ArgumentList") }
    $global:said = (& $script *>&1 | Out-String)
    $global:calls -join '; '
}
Check 'the task goes before the agent' ((Invoke-Remove $true $false $true) -eq 'unregister Wazuh-BitLocker-Check; msiexec.exe /x {A} /q')
Check 'no task: only the agent goes' ((Invoke-Remove $false $false $true) -eq 'msiexec.exe /x {A} /q')
Check 'the agent is already gone: the task still goes' ((Invoke-Remove $true $false $false) -eq 'unregister Wazuh-BitLocker-Check')
Check 'a refused task is said, and the agent still goes' (((Invoke-Remove $true $true $true) -eq 'unregister Wazuh-BitLocker-Check; msiexec.exe /x {A} /q') -and $said -match 'could not be removed')
if ($failures) { exit 1 }
