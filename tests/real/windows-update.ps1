# On a real Windows with a real agent (GitHub's own throwaway machine, .github/workflows/isolate-real-test.yml, after the
# setup): update-active-response.ps1 replaces an old copy of the SOC 2 checks, never adds them where setup did not, keeps
# the installed copy when something else is downloaded, and leaves nothing that an ordinary program can change: the agent
# runs these files as SYSTEM.
# Run: powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests/real/windows-update.ps1 -Head <commit to download from>
param ([Parameter(Mandatory)][string]$Head)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'This changes the agent on the computer it runs on. It is for a throwaway machine only.' }
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$agent = 'C:\Program Files (x86)\ossec-agent'
$bin = Join-Path $agent 'active-response\bin'
$policy = Join-Path $agent 'ruleset\sca\sca_soc2_windows.yml'
$script:Fails = 0
function Check([string]$Name, $Want, $Got) {
    if ([string]$Want -ceq [string]$Got) { Write-Host "ok $Name" } else { $script:Fails++; Write-Host "not ok $Name - wanted [$Want], got [$Got]" }
}
# Everyone but Windows itself and administrators who may change this file, by SID so that the language does not matter.
function Get-Strangers([string]$Path) {
    $write = [Security.AccessControl.FileSystemRights]'WriteData, AppendData, WriteAttributes, WriteExtendedAttributes, Delete, ChangePermissions, TakeOwnership'
    $trusted = 'S-1-5-18', 'S-1-5-32-544', 'S-1-3-0', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    $acl = Get-Acl -LiteralPath $Path
    $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
    $who = @($rules | Where-Object { $_.AccessControlType -eq 'Allow' -and ($_.FileSystemRights -band $write) } | ForEach-Object { $_.IdentityReference.Value })
    $who += $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value # an owner may always change the permissions
    (@($who | Where-Object { $_ -notin $trusted }) | Sort-Object -Unique) -join ','
}
function Test-Locked([string]$When) {
    foreach ($f in @(Get-ChildItem -LiteralPath $bin -File | Where-Object { $_.Name -match '^(nixguard-|remove-threat)' }) + @(Get-Item -LiteralPath $policy)) {
        Check "${When}: only administrators can change $($f.Name)" '' (Get-Strangers $f.FullName)
    }
}
# The script as a customer runs it, with this branch's files. $Only: build one program instead of seven, to save time.
function Update([switch]$Only, [string]$PolicyFile = 'sca/sca_soc2_windows.yml') {
    $text = (Get-Content (Join-Path $root 'windows/update-active-response.ps1') -Raw).Replace('/nixguard-agent-setup/main/sca/sca_soc2_windows.yml', "/nixguard-agent-setup/$Head/$PolicyFile").Replace('/nixguard-agent-setup/main/', "/nixguard-agent-setup/$Head/")
    if ($Only) { $text = $text -replace "foreach \(\`$name in @\([^)]*\)\)", "foreach (`$name in @('nixguard-unblock-ip'))" }
    $copy = Join-Path $env:RUNNER_TEMP 'update-active-response.ps1'
    Set-Content -LiteralPath $copy -Value $text
    # PyInstaller talks on the error stream; that is not a failure.
    $ErrorActionPreference = 'Continue'
    $said = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $copy *>&1 | Out-String -Width 300
    $script:Code = $LASTEXITCODE
    $said -split "`r?`n" | Where-Object { $_ -match 'Updated|WARNING|up to date|SOC 2|threw|failed' } | ForEach-Object { Write-Host "   $_" }
    return $said
}
function Get-Text([string]$Path) { (Get-Content -LiteralPath $Path -Raw).Replace("`r`n", "`n") }
$current = Get-Text (Join-Path $root 'sca/sca_soc2_windows.yml')

Test-Locked 'after the setup'
Check 'the setup leaves nothing behind' 0 @(Get-ChildItem -LiteralPath $agent -Filter 'nixguard-build-*').Count

# As setups from before 2026-12-27 left them: the person who ran the setup may change the programs without being asked.
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
foreach ($f in @(Get-ChildItem -LiteralPath $bin -Filter '*.exe' | Where-Object { $_.Name -match '^(nixguard-|remove-threat)' })) { icacls.exe $f.FullName /grant "*${me}:F" /q | Out-Null; icacls.exe $f.FullName /setowner "*$me" /q | Out-Null }
Check 'an old setup is imitated' $me (Get-Strangers (Join-Path $bin 'remove-threat.exe'))

# A copy as an older setup left it: other text in every rule, so the sign-in checks cannot pass.
$outdated = $current -replace "- 'c:.+'", "- 'c:cmd.exe /c echo old -> r:^never'"
function Set-OldPolicy {
    Stop-Service WazuhSvc # it keeps the file open while it scans
    Set-Content -LiteralPath $policy -Value $outdated -NoNewline
    Start-Service WazuhSvc # and scans now, during the update
}
Set-OldPolicy
$said = Update
Check 'the update ends well' 0 $script:Code
Check 'the old checks are replaced' $true ((Get-Text $policy) -ceq $current)
Check 'it says so' $true ($said -match 'sca_soc2_windows\.yml')
Test-Locked 'after the update'
Check 'nothing is left behind' 0 @(Get-ChildItem -LiteralPath $agent -Filter 'nixguard-update-*').Count

# Another program that lets nobody move the file for a while: the update waits for it.
Set-OldPolicy
Stop-Service WazuhSvc
$hold = Start-Process powershell.exe -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile', '-Command', "`$f = [IO.File]::Open('$policy', 'Open', 'Read', 'Read'); Start-Sleep 45; `$f.Close()"
Start-Sleep -Seconds 3
Check 'the file is held' $false $hold.HasExited
$said = Update -Only
Start-Service WazuhSvc
Check 'the update waits for a file in use' $true ((Get-Text $policy) -ceq $current)

# Something else at that address: the installed copy stays, and the person is told at the end.
$said = Update -Only -PolicyFile 'LICENSE'
Check 'the programs are still updated' 0 $script:Code
Check 'the installed checks stay' $true ((Get-Text $policy) -ceq $current)
Check 'it says the checks were not updated' $true ($said -match 'The SOC 2 checks are not')

# A computer without the SOC 2 checks gets none.
Move-Item -LiteralPath $policy -Destination "$policy.kept"
$null = Update -Only
Check 'the update without the checks ends well' 0 $script:Code
Check 'none are added' $false (Test-Path -LiteralPath $policy)
Move-Item -LiteralPath "$policy.kept" -Destination $policy

if ($script:Fails) { Write-Host "windows-update: $($script:Fails) failed"; exit 1 }
Write-Host 'windows-update: all passed'
