# Updates only NixGuard's active-response programs on a Windows endpoint that already runs the NixGuard Wazuh agent.
# The setup script builds these once, at install, and re-running it reinstalls (and re-enrolls) the agent; this rebuilds
# just remove-threat.exe, nixguard-remediate.exe, nixguard-unblock-ip.exe, nixguard-encryption.exe, nixguard-protection.exe,
# nixguard-harden.exe, nixguard-release-host.exe and nixguard-isolate-host.exe with the Python and PyInstaller the setup
# script installed, and replaces nixguard-harden.ps1 (the script nixguard-harden.exe starts). Where setup installed the
# SOC 2 checks (-soc2) it refreshes those too.
# Run in PowerShell as Administrator:
#   Invoke-WebRequest -Uri https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/windows/update-active-response.ps1 -OutFile update-active-response.ps1
#   powershell -ExecutionPolicy Bypass -File .\update-active-response.ps1
$ErrorActionPreference = 'Stop'
$policyProblem = ''

$destDir = "C:\Program Files (x86)\ossec-agent\active-response\bin"
$agentDir = Split-Path -Parent (Split-Path -Parent $destDir)
$baseUrl = "https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/windows/active-response"
$policyUrl = "https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/sca/sca_soc2_windows.yml"
if (-not (Test-Path $destDir)) { throw "$destDir not found: install the NixGuard agent first (agent-automatic-setup.ps1)." }
# The Python that the setup installs for everyone, before one in a person's own folder; and no packages from there either.
$python = 'C:\Program Files\Python312\python.exe'
if (-not (Test-Path -LiteralPath $python)) { $python = 'py' }
$env:PYTHONNOUSERSITE = '1'
if (-not (Get-Command $python -ErrorAction SilentlyContinue)) { throw "Python (py) not found: re-run agent-automatic-setup.ps1." }

# A busy server (GitHub answers "too many requests" to a whole office at once) mostly answers again within a minute or two.
function Get-File([string]$url, [string]$path) {
    foreach ($wait in 3, 6, 12, 24, 48, 0) {
        try { Invoke-WebRequest -Uri $url -OutFile $path -UseBasicParsing -ErrorAction Stop; return } catch { if (-not $wait) { throw } }
        Write-Host "The download server did not answer. Trying again in $wait seconds..."
        Start-Sleep -Seconds $wait
    }
}

# Built inside the agent's own folder, which only administrators can change. A file moved on one disk keeps the permissions
# it was made with, so one built in a person's temporary folder stays theirs to change, and the agent runs these as SYSTEM.
$work = Join-Path -Path $agentDir -ChildPath ("nixguard-update-" + [guid]::NewGuid().ToString('N'))
Get-ChildItem -LiteralPath $agentDir -Directory -Filter 'nixguard-update-*' | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue # of a run that was stopped
New-Item -ItemType Directory -Path $work | Out-Null
try {
    Set-Location -Path $work
    & $python -m pip install --quiet pyinstaller
    # nixguard-harden.ps1 first, through a temp file, so a failed download never leaves a half-written script.
    $ps1 = Join-Path -Path $work -ChildPath 'nixguard-harden.ps1'
    Get-File "$baseUrl/nixguard-harden.ps1" $ps1
    $parseErrors = $null
    [System.Management.Automation.Language.Parser]::ParseFile($ps1, [ref]$null, [ref]$parseErrors) | Out-Null
    if ($parseErrors.Count -gt 0) { throw "nixguard-harden.ps1 did not parse; the installed copy (if any) is unchanged." }
    Move-Item -Path $ps1 -Destination $destDir -Force
    Write-Host "Updated $destDir\nixguard-harden.ps1"
    # The SOC 2 checks, only where they were installed (setup with -soc2): copies from before 2026-12-26 fail computers that
    # are set up well. They come before the programs, which take minutes to build and may fail.
    $policy = Join-Path -Path $agentDir -ChildPath 'ruleset\sca\sca_soc2_windows.yml'
    if (Test-Path -LiteralPath $policy) {
        $new = Join-Path -Path $work -ChildPath 'sca_soc2_windows.yml'
        try {
            Get-File $policyUrl $new
            # A web page in its place (a sign-in page of a guest network, say) would leave the computer without checks.
            if (-not (Select-String -LiteralPath $new -Pattern '^policy:' -Quiet) -or -not (Select-String -LiteralPath $new -Pattern '^checks:' -Quiet)) { throw 'what was downloaded is not the list of checks' }
            # The agent keeps the file open while it scans, which it does at every start. So the old copy steps aside, and
            # comes back if the new one cannot take its place.
            $old = Join-Path -Path $work -ChildPath 'old_sca_soc2_windows.yml'
            for ($try = 1; ; $try++) {
                try { Move-Item -LiteralPath $policy -Destination $old -Force; break } catch { if ($try -ge 30) { throw }; Start-Sleep -Seconds 3 }
            }
            try { Move-Item -LiteralPath $new -Destination $policy } catch { Move-Item -LiteralPath $old -Destination $policy -Force; throw }
            Write-Host "Updated $policy (loads at the agent's next restart)"
        } catch {
            $policyProblem = $_.Exception.Message
            Write-Warning "Could not update the SOC 2 checks; the installed copy is unchanged. $policyProblem"
        }
    }
    # Setups from before 2026-12-27 left the programs changeable by the person who ran them. All are replaced below, but a
    # build can fail, so they get the folder's own permissions first.
    foreach ($program in @(Get-ChildItem -LiteralPath $destDir -File | Where-Object { $_.Name -match '^(nixguard-.+|remove-threat)\.exe$' })) {
        icacls.exe $program.FullName /setowner '*S-1-5-32-544' /q | Out-Null
        if ($LASTEXITCODE -eq 0) { icacls.exe $program.FullName /reset /q | Out-Null }
        if ($LASTEXITCODE -ne 0) { throw "Could not set the permissions of $($program.FullName)." }
    }
    foreach ($name in @('remove-threat', 'nixguard-remediate', 'nixguard-unblock-ip', 'nixguard-encryption', 'nixguard-protection', 'nixguard-harden', 'nixguard-release-host', 'nixguard-isolate-host')) {
        $source = Join-Path -Path $work -ChildPath "$name.py"
        Get-File "$baseUrl/$name.py" $source
        & $python -m PyInstaller -F $source | Out-Null
        $exe = Join-Path -Path $work -ChildPath "dist\$name.exe"
        if (-not (Test-Path $exe)) { throw "Building $name.exe failed; the installed copy (if any) is unchanged." }
        Move-Item -Path $exe -Destination $destDir -Force
        Write-Host "Updated $destDir\$name.exe"
    }
} finally {
    Set-Location -Path $env:TEMP
    Remove-Item -Path $work -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host "NixGuard active-response programs are up to date."
if ($policyProblem) { Write-Warning "The SOC 2 checks are not: $policyProblem Run this again later." }
