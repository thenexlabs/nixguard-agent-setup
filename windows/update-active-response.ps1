# Updates only NixGuard's active-response programs on a Windows endpoint that already runs the NixGuard Wazuh agent.
# The setup script builds these once, at install, and re-running it reinstalls (and re-enrolls) the agent; this rebuilds
# just nixguard-remediate.exe, nixguard-unblock-ip.exe, nixguard-encryption.exe, nixguard-protection.exe,
# nixguard-harden.exe, nixguard-release-host.exe and nixguard-isolate-host.exe with the Python and PyInstaller the setup
# script installed, and replaces nixguard-harden.ps1 (the script nixguard-harden.exe starts).
# Run in PowerShell as Administrator:
#   Invoke-WebRequest -Uri https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/windows/update-active-response.ps1 -OutFile update-active-response.ps1
#   powershell -ExecutionPolicy Bypass -File .\update-active-response.ps1
$ErrorActionPreference = 'Stop'

$destDir = "C:\Program Files (x86)\ossec-agent\active-response\bin"
$baseUrl = "https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/windows/active-response"
if (-not (Test-Path $destDir)) { throw "$destDir not found: install the NixGuard agent first (agent-automatic-setup.ps1)." }
if (-not (Get-Command py -ErrorAction SilentlyContinue)) { throw "Python (py) not found: re-run agent-automatic-setup.ps1." }
py -m pip install --quiet pyinstaller

# A busy server (GitHub answers "too many requests" to a whole office at once) mostly answers again within a minute or two.
function Get-File([string]$url, [string]$path) {
    foreach ($wait in 3, 6, 12, 24, 48, 0) {
        try { Invoke-WebRequest -Uri $url -OutFile $path -UseBasicParsing -ErrorAction Stop; return } catch { if (-not $wait) { throw } }
        Write-Host "The download server did not answer. Trying again in $wait seconds..."
        Start-Sleep -Seconds $wait
    }
}

$work = Join-Path -Path $env:TEMP -ChildPath ("nixguard-ar-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    Set-Location -Path $work
    # nixguard-harden.ps1 first, through a temp file, so a failed download never leaves a half-written script.
    $ps1 = Join-Path -Path $work -ChildPath 'nixguard-harden.ps1'
    Get-File "$baseUrl/nixguard-harden.ps1" $ps1
    $parseErrors = $null
    [System.Management.Automation.Language.Parser]::ParseFile($ps1, [ref]$null, [ref]$parseErrors) | Out-Null
    if ($parseErrors.Count -gt 0) { throw "nixguard-harden.ps1 did not parse; the installed copy (if any) is unchanged." }
    Move-Item -Path $ps1 -Destination $destDir -Force
    Write-Host "Updated $destDir\nixguard-harden.ps1"
    foreach ($name in @('nixguard-remediate', 'nixguard-unblock-ip', 'nixguard-encryption', 'nixguard-protection', 'nixguard-harden', 'nixguard-release-host', 'nixguard-isolate-host')) {
        $source = Join-Path -Path $work -ChildPath "$name.py"
        Get-File "$baseUrl/$name.py" $source
        py -m PyInstaller -F $source | Out-Null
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
