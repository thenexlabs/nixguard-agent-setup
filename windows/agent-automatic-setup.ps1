param (
  [string]$agentName,
  [string]$ipAddress,
  # Accepted so older install commands keep working; no longer used.
  [string]$apiKey,
  # Set by the NixGuard app when the account's compliance standards require endpoint encryption.
  [switch]$requiresEncryption,
  # Set by the NixGuard app when the account's compliance standards include SOC 2.
  [switch]$soc2
)

# Check if the system is 64-bit or 32-bit
if ([IntPtr]::Size -eq 8) {
    # For 64-bit Windows
    $ossecAgentPath = "C:\\Program Files (x86)\\ossec-agent"
} else {
    # For 32-bit Windows
    $ossecAgentPath = "C:\\Program Files\\ossec-agent"
}

$configPath = $ossecAgentPath + "\\ossec.conf"

# Open PowerShell as an Administrator to run this script

# An isolated machine (nixguard-isolate-host.exe) must be released before its agent goes: afterwards nobody could tell it
# to. Its own scheduled task would still release it at the end of its time. Says nothing if it is not isolated.
function Invoke-ReleaseIfIsolated {
    foreach ($program in @("C:\Program Files\NixGuard\isolate\nixguard-release-host.exe", "C:\Program Files (x86)\ossec-agent\active-response\bin\nixguard-release-host.exe")) {
        if (-not (Test-Path -LiteralPath $program)) { continue }
        & $program --if-isolated
        if ($LASTEXITCODE -ne 0) {
            throw "This machine is isolated by NixGuard and could not be released; the agent was not removed. Try: & `"$program`" --local"
        }
        # A copy that released itself from the scheduled task could not delete its own file.
        Remove-Item -LiteralPath "C:\Program Files\NixGuard\isolate" -Recurse -Force -ErrorAction SilentlyContinue
        return
    }
}

function Uninstall-WazuhAgent {

    Write-Host "--- Starting Wazuh Agent Uninstall Process ---" -ForegroundColor Yellow

    # Step 1: Attempt to stop the service first to release file locks.
    Write-Host "Attempting to stop the Wazuh Agent service (WazuhSvc)..."
    $service = Get-Service -Name "WazuhSvc" -ErrorAction SilentlyContinue
    if ($service.Status -ne 'Stopped') {
        Stop-Service -Name "WazuhSvc" -Force -ErrorAction SilentlyContinue
        # Give the service a few seconds to fully terminate its processes
        Write-Host "Waiting 5 seconds for processes to terminate..."
        Start-Sleep -Seconds 5
    }

    # Step 2: Find the Wazuh Agent installation by checking the registry
    Write-Host "Searching for Wazuh Agent in the list of installed programs..."
    $uninstallPaths = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )
    $wazuhApp = Get-ItemProperty -Path $uninstallPaths -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like "Wazuh Agent" }

    # Step 3: Check if the agent was found and act accordingly.
    if (-not $wazuhApp) {
        # --- AGENT NOT FOUND ---
        Write-Host "SUCCESS: Wazuh Agent was not found in the list of installed programs. No action needed." -ForegroundColor Green
        return
    }

    # --- AGENT WAS FOUND ---
    Write-Host "Found Wazuh Agent. Running the official uninstaller silently..."
    
    $uninstallCommand = $wazuhApp.UninstallString
    if ($uninstallCommand -like "MsiExec.exe*") {
        $productCode = $wazuhApp.PSChildName
        $command = "msiexec.exe"
        $arguments = "/x $productCode /q"
        Write-Host "Executing: $command $arguments"
        Start-Process -FilePath $command -ArgumentList $arguments -Wait -NoNewWindow
    } else {
        Write-Host "Executing non-MSI uninstaller: $uninstallCommand"
        Start-Process -FilePath $uninstallCommand -ArgumentList "/S" -Wait -NoNewWindow
    }
    
    Write-Host "Uninstaller process has finished."

    # --- Final Cleanup ---
    $agentDir = "C:\Program Files (x86)\ossec-agent"
    if (Test-Path $agentDir) {
        Write-Host "Performing post-uninstall cleanup of the installation directory..."
        Remove-Item -Recurse -Force $agentDir -ErrorAction SilentlyContinue
        
        # Final check
        if (!(Test-Path $agentDir)) {
            Write-Host "Directory successfully removed." -ForegroundColor Green
        } else {
            Write-Error "FAILED to remove directory: $agentDir. A process may still be locking it. Please remove it manually or reboot."
        }
    } else {
        Write-Host "Wazuh Agent uninstall complete." -ForegroundColor Green
    }
}

# --- Run the function ---
Invoke-ReleaseIfIsolated
Uninstall-WazuhAgent

# Kill the cached file
Remove-Item -Path (Join-Path -Path $env:TEMP -ChildPath "agent-automatic-setup.ps1") -ErrorAction SilentlyContinue

# Install the Wazuh agent
$fileExists = $true
while ($fileExists) {
    if (Test-Path -Path $configPath) {
        Write-Host ".."
        Start-Sleep -Seconds 3
    } else {
        $fileExists = $false
        Write-Host "."
    }
}

$maxRetries = 4
$retryCount = 0

do {
    Invoke-WebRequest -Uri https://packages.wazuh.com/4.x/windows/wazuh-agent-4.9.1-1.msi -OutFile "${env:tmp}\wazuh-agent"

    $workingCommand = "msiexec.exe /i `"`${env:tmp}\wazuh-agent`" /q WAZUH_MANAGER='$ipAddress' WAZUH_REGISTRATION_SERVER='$ipAddress' WAZUH_AGENT_NAME='$agentName'"

    $wazuhInstaller = Start-Process powershell.exe -ArgumentList "-ExecutionPolicy Bypass -NoProfile -Command `"$workingCommand`"" -PassThru -Wait

    if ($wazuhInstaller.ExitCode -ne 0) {
        Write-Host "Installer process exited with code $($wazuhInstaller.ExitCode)"
        $retryCount++
        if ($retryCount -le $maxRetries) {
            Write-Host "Retrying installation ($retryCount of $maxRetries)..."
            Start-Sleep -Seconds 10
        } else {
            Write-Host "Installation failed after $maxRetries attempts."
            exit $wazuhInstaller.ExitCode
        }
    } else {
        break
    }
} while ($true)

$counter = 0
$fileExists = $false
while (-not $fileExists) {
    if (Test-Path -Path $configPath) {
        $fileExists = $true
        Write-Host "."
    } else {
        Write-Host ".."
        Start-Sleep -Seconds 3
    }
    $counter++
}

# This acts as a final safeguard to ensure the IP is correct.
$config = Get-Content -Path $configPath
$config = $config -replace '<address>0.0.0.0</address>', "<address>$ipAddress</address>"
Set-Content -Path $configPath -Value $config

# //////////////////////////////////////////////////////////////////////////////////////////////////////////

# Compliance-driven encryption monitoring. The NixGuard app passes -requiresEncryption when the account's
# standards require it, so the installer never needs an account token.
    if ($requiresEncryption) {
        Write-Host "Compliance standards require endpoint encryption. Configuring BitLocker monitoring for Wazuh." -ForegroundColor Green

        # --- Define Paths and URL ---
        # FIXED: Added /active-response/ subfolder to the direct raw URL
        $bitlockerScriptUrl = "https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/windows/active-response/bitlocker_check.ps1"
        $wazuhAgentPath = "C:\Program Files (x86)\ossec-agent"
        $destinationScriptPath = Join-Path $wazuhAgentPath "bitlocker_check.ps1"
        
        # Download the PowerShell check script from GitHub ---
        Write-Host "Downloading BitLocker check script from $bitlockerScriptUrl..."
        try {
            if (-not (Test-Path $wazuhAgentPath)) {
                New-Item -Path $wazuhAgentPath -ItemType Directory -Force | Out-Null
            }
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -Uri $bitlockerScriptUrl -OutFile $destinationScriptPath -UseBasicParsing
            Write-Host "Successfully downloaded BitLocker check script to '$destinationScriptPath'."
        }
        catch {
            Write-Error "CRITICAL: Failed to download the BitLocker script from GitHub. Error: $($_.Exception.Message)"
            exit 1 
        }

        # --- CREATE A RELIABLE, REPEATING SCHEDULED TASK ---
        Write-Host "Creating a reliable, repeating Scheduled Task for BitLocker monitoring..."
        try {
            $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-ExecutionPolicy Bypass -File `"$destinationScriptPath`""
            $trigger = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddMinutes(1)) -RepetitionInterval (New-TimeSpan -Minutes 5)
            $principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
            $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable

            Register-ScheduledTask -TaskName "Wazuh-BitLocker-Check" -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description "Periodically checks BitLocker status for Wazuh monitoring." -Force
            
            Write-Host "Successfully created 'Wazuh-BitLocker-Check' scheduled task." -ForegroundColor Green
            Start-ScheduledTask -TaskName "Wazuh-BitLocker-Check"
        }
        catch {
            Write-Error "CRITICAL: Failed to create or run the scheduled task. Error: $($_.Exception.Message)"
            exit 1
        }

        # Modify ossec.conf to monitor the log file created by the Scheduled Task ---
        try {
            Write-Host "Modifying '$configPath' to monitor the BitLocker status log file..."
            [xml]$ossecConf = Get-Content -Path $configPath

            $logFileToMonitor = 'C:\ProgramData\Wazuh\logs\bitlocker_status.log'
            $existingLocalfile = $ossecConf.ossec_config.localfile | Where-Object { $_.location -eq $logFileToMonitor }
            if (-not $existingLocalfile) {
                $localfileNode = $ossecConf.CreateElement('localfile')
                $localfileNode.AppendChild($ossecConf.CreateElement('location')).InnerText = $logFileToMonitor
                $localfileNode.AppendChild($ossecConf.CreateElement('log_format')).InnerText = 'json'
                $ossecConf.ossec_config.AppendChild($localfileNode) | Out-Null
                Write-Host "Configured Wazuh to monitor the BitLocker status log file."
            } else {
                Write-Host "BitLocker log file monitoring is already configured. Skipping."
            }

            # Add File Integrity Monitoring (FIM) for the agent's own script
            $syscheckNode = $ossecConf.ossec_config.syscheck
            if ($syscheckNode) {
                $pathsToMonitor = @(
                    "C:\Program Files (x86)\ossec-agent",
                    "C:\ProgramData\Wazuh\logs"
                )
                foreach ($fimPath in $pathsToMonitor) {
                    $existingFimDir = $syscheckNode.directories | Where-Object { $_.'#text' -eq $fimPath }
                    if (-not $existingFimDir) {
                        $dirNode = $ossecConf.CreateElement('directories')
                        $dirNode.SetAttribute('check_all', 'yes')
                        $dirNode.SetAttribute('report_changes', 'yes')
                        $dirNode.InnerText = $fimPath
                        $syscheckNode.AppendChild($dirNode) | Out-Null
                        Write-Host "Added FIM rule to monitor '$fimPath' for tampering."
                    }
                }
            } else {
                Write-Warning "Could not find '<syscheck>' node in ossec.conf to add FIM rule."
            }
            
            $ossecConf.Save($configPath)
            Write-Host "Successfully saved updated configuration to '$configPath'."
        }
        catch {
            Write-Error "An error occurred while modifying '$configPath'. Error: $($_.Exception.Message)"
        }
    } else {
        Write-Host "Compliance standards do not require endpoint encryption. Skipping BitLocker configuration." -ForegroundColor Yellow
    }

# SOC 2: install the NixGuard SOC 2 SCA policy locally, so it checks this endpoint only.
if ($soc2) {
    try {
        $scaDir = Join-Path $ossecAgentPath "ruleset\sca"
        if (-not (Test-Path $scaDir)) { New-Item -Path $scaDir -ItemType Directory -Force | Out-Null }
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri "https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/sca/sca_soc2_windows.yml" -OutFile (Join-Path $scaDir "sca_soc2_windows.yml") -UseBasicParsing
        Write-Host "Installed the NixGuard SOC 2 policy." -ForegroundColor Green
    }
    catch {
        Write-Warning "Could not install the SOC 2 policy: $($_.Exception.Message)"
    }
}

# //////////////////////////////////////////////////////////////////////////////////////////////////////////

# Define the enrollment section
$enrollmentSection = @"
<enrollment>
    <enabled>yes</enabled>
    <manager_address>${ipAddress}</manager_address>
    <agent_name>${agentName}</agent_name>
</enrollment>
"@

# Read the ossec.conf file
$content = Get-Content -Path $configPath -Raw

# Check if the enrollment section already exists
if ($content -notmatch '<enrollment>') {
    $content = $content -replace '(?s)(<client>.*?)(</client>)', "`$1`n$enrollmentSection`n`$2"
}

# Write the modified content back to the ossec.conf
$content | Set-Content -Path $configPath

# File Integrity Monitoring Configuration
$newDirectory = @"
<directories check_all="yes" whodata="yes" realtime="yes">$env:USERPROFILE\Downloads</directories>
"@
[xml]$ossecConf = Get-Content -Path $configPath

# Wait until the file is found
while (-not $ossecConf) {
    Start-Sleep -Seconds 1
}

$syscheckNode = $ossecConf.ossec_config.syscheck

if (-not $syscheckNode) {
    $syscheckNode = $ossecConf.CreateElement("syscheck")
    $ossecConf.ossec_config.AppendChild($syscheckNode) | Out-Null
}

# Find the comment and add the new directory after it
$commentNode = $ossecConf.ossec_config.syscheck.SelectSingleNode("comment()[contains(.,'<!-- Default files to be monitored. -->')]")
if ($commentNode) {
    $directories = @(
        "$env:WINDIR\System32",
        "$env:ProgramFiles",
        "$env:ProgramFiles(x86)",
        "HKEY_LOCAL_MACHINE\SYSTEM",
        "$env:USERPROFILE",
        "$env:ProgramData",
        "$env:ProgramFiles\Common Files",
        "$env:ProgramFiles(x86)\Common Files",
        "$env:USERPROFILE\Downloads"
    )

    foreach ($directory in $directories) {
        $newDirectoryNode = $ossecConf.CreateElement("directories")
        $newDirectoryNode.SetAttribute("check_all", "yes")
        
        # OPTIMIZATION: Only apply realtime and whodata to specific, low-noise directories.
        # High-noise system directories (System32, ProgramData, etc.) will fall back to scheduled scans.
        if ($directory -eq "$env:USERPROFILE\Downloads") {
            $newDirectoryNode.SetAttribute("whodata", "yes")
            $newDirectoryNode.SetAttribute("realtime", "yes")
        }
        
        $newDirectoryNode.InnerText = $directory
        $syscheckNode.InsertAfter($newDirectoryNode, $commentNode) | Out-Null
    }
} else {
    $fragment = $ossecConf.CreateDocumentFragment()
    $fragment.InnerXml = $newDirectory
    $syscheckNode.AppendChild($fragment) | Out-Null
}

# Web roots, watched in real time so a dropped web shell raises an alert at once (manager rules 100933/100934,
# nixguard_ar_rules.xml). Only folders that exist on this machine are added, once.
foreach ($webRoot in @("$env:SystemDrive\inetpub\wwwroot")) {
    if ((Test-Path -LiteralPath $webRoot) -and -not ($syscheckNode.directories | Where-Object { $_.'#text' -eq $webRoot })) {
        $webNode = $ossecConf.CreateElement("directories")
        $webNode.SetAttribute("check_all", "yes")
        $webNode.SetAttribute("realtime", "yes")
        $webNode.InnerText = $webRoot
        $syscheckNode.AppendChild($webNode) | Out-Null
        Write-Host "Added file integrity monitoring for the web root '$webRoot'."
    }
}

# ====================================================================================
# --- FIX #1: OPTIMIZE SYSCHECK CPU/IO PERFORMANCE (WINDOWS) ---
# ====================================================================================
Write-Host "Optimizing Syscheck (FIM) performance to prevent high CPU/IO usage..."
if ($syscheckNode) {
    # Add max_eps (Limit events per second to prevent CPU spikes)
    if (-not $syscheckNode.max_eps) {
        $maxEpsNode = $ossecConf.CreateElement("max_eps")
        $maxEpsNode.InnerText = "50"
        $syscheckNode.AppendChild($maxEpsNode) | Out-Null
    }
    # Add frequency (Run baseline scan every 12 hours instead of constantly)
    if (-not $syscheckNode.frequency) {
        $freqNode = $ossecConf.CreateElement("frequency")
        $freqNode.InnerText = "43200"
        $syscheckNode.AppendChild($freqNode) | Out-Null
    }
    # Add process_priority (Lower process priority so user apps get CPU first)
    if (-not $syscheckNode.process_priority) {
        $priorityNode = $ossecConf.CreateElement("process_priority")
        $priorityNode.InnerText = "10"
        $syscheckNode.AppendChild($priorityNode) | Out-Null
    }
    # Add sleep (Sleep for 20ms between reading files to save Disk I/O)
    if (-not $syscheckNode.sleep) {
        $sleepNode = $ossecConf.CreateElement("sleep")
        $sleepNode.InnerText = "20"
        $syscheckNode.AppendChild($sleepNode) | Out-Null
    }
    # Add nodiff for system directories to prevent memory spikes on large binaries
    $nodiffPaths = @(
        "$env:WINDIR\System32",
        "$env:ProgramFiles",
        "$env:ProgramFiles(x86)"
    )
    foreach ($nodiffPath in $nodiffPaths) {
        $existingNodiff = $syscheckNode.nodiff | Where-Object { $_ -eq $nodiffPath }
        if (-not $existingNodiff) {
            $nodiffNode = $ossecConf.CreateElement("nodiff")
            $nodiffNode.InnerText = $nodiffPath
            $syscheckNode.AppendChild($nodiffNode) | Out-Null
        }
    }

    # Add scan_on_start (Prevent 100% CPU brute-force scanning on startup/wake)
    if (-not $syscheckNode.scan_on_start) {
        $scanOnStartNode = $ossecConf.CreateElement("scan_on_start")
        $scanOnStartNode.InnerText = "no"
        $syscheckNode.AppendChild($scanOnStartNode) | Out-Null
    }

    # Add ignore directories for heavy developer environments
    $ignorePaths = @(
        "node_modules",
        "\.git",
        "C:\\ProgramData\\Docker",
        "C:\\ProgramData\\containerd"
    )
    foreach ($ignorePath in $ignorePaths) {
        $existingIgnore = $syscheckNode.ignore | Where-Object { $_.'#text' -eq $ignorePath }
        if (-not $existingIgnore) {
            $ignoreNode = $ossecConf.CreateElement("ignore")
            $ignoreNode.SetAttribute("type", "sregex")
            $ignoreNode.InnerText = $ignorePath
            $syscheckNode.AppendChild($ignoreNode) | Out-Null
        }
    }
}
# ====================================================================================

$ossecConf.Save($configPath)
Write-Host "Directory monitoring configuration added successfully."

###########################################################################################

# Define the URL of the Python installer
$pythonUrl = "https://www.python.org/ftp/python/3.12.4/python-3.12.4-amd64.exe"

# Define the path to save the Python installer
$pythonInstallerPath = Join-Path -Path $env:TEMP -ChildPath "python-installer.exe"

# Download the Python installer
Invoke-WebRequest -Uri $pythonUrl -OutFile $pythonInstallerPath

# Run the Python installer
Start-Process -FilePath $pythonInstallerPath -ArgumentList "/quiet InstallAllUsers=1 PrependPath=1 Include_test=0" -Wait

# Start a new PowerShell session to install PyInstaller
py -m pip install pyinstaller

# Define the destination directory
$destDir = "C:\Program Files (x86)\ossec-agent\active-response\bin"

# 1. Download and Compile the remove-threat.py script
# FIXED: Added /active-response/ subfolder to the direct raw URL
$removeThreatUrl = "https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/windows/active-response/remove-threat.py"
$removeThreatPath = Join-Path -Path $env:TEMP -ChildPath "remove-threat.py"
Invoke-WebRequest -Uri $removeThreatUrl -OutFile $removeThreatPath

Set-Location -Path $env:TEMP
Invoke-Expression -Command "py -m PyInstaller -F $removeThreatPath"

$exePath = Join-Path -Path $env:TEMP -ChildPath "dist\remove-threat.exe"
Move-Item -Path $exePath -Destination $destDir

$specPath = Join-Path -Path $env:TEMP -ChildPath "remove-threat.spec"
Remove-Item -Path $specPath -ErrorAction SilentlyContinue

# --- FIX #2: Download and Compile the nixguard-remediate.py Active Response Script ---
Write-Host "Downloading and compiling NixGuard Active Response remediation script..."
# FIXED: Added /active-response/ subfolder to the direct raw URL
$remediateUrl = "https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/windows/active-response/nixguard-remediate.py"
$remediatePath = Join-Path -Path $env:TEMP -ChildPath "nixguard-remediate.py"
Invoke-WebRequest -Uri $remediateUrl -OutFile $remediatePath

Invoke-Expression -Command "py -m PyInstaller -F $remediatePath"

$remediateExePath = Join-Path -Path $env:TEMP -ChildPath "dist\nixguard-remediate.exe"
Move-Item -Path $remediateExePath -Destination $destDir -Force

$remediateSpecPath = Join-Path -Path $env:TEMP -ChildPath "nixguard-remediate.spec"
Remove-Item -Path $remediateSpecPath -ErrorAction SilentlyContinue

# nixguard-unblock-ip.exe removes a NixGuard IP block (run from the NixGuard app's Unblock)
$unblockUrl = "https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/windows/active-response/nixguard-unblock-ip.py"
$unblockPath = Join-Path -Path $env:TEMP -ChildPath "nixguard-unblock-ip.py"
Invoke-WebRequest -Uri $unblockUrl -OutFile $unblockPath -UseBasicParsing
Invoke-Expression -Command "py -m PyInstaller -F $unblockPath"
Move-Item -Path (Join-Path -Path $env:TEMP -ChildPath "dist\nixguard-unblock-ip.exe") -Destination $destDir -Force
Remove-Item -Path (Join-Path -Path $env:TEMP -ChildPath "nixguard-unblock-ip.spec") -ErrorAction SilentlyContinue

# nixguard-encryption.exe checks, or turns back on, BitLocker protection of the system drive (run from a NixGuard fix plan)
$encryptionUrl = "https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/windows/active-response/nixguard-encryption.py"
$encryptionPath = Join-Path -Path $env:TEMP -ChildPath "nixguard-encryption.py"
Invoke-WebRequest -Uri $encryptionUrl -OutFile $encryptionPath -UseBasicParsing
Invoke-Expression -Command "py -m PyInstaller -F $encryptionPath"
Move-Item -Path (Join-Path -Path $env:TEMP -ChildPath "dist\nixguard-encryption.exe") -Destination $destDir -Force
Remove-Item -Path (Join-Path -Path $env:TEMP -ChildPath "nixguard-encryption.spec") -ErrorAction SilentlyContinue

# nixguard-protection.exe checks, or turns back on, Defender real-time protection and Windows Firewall (run from a NixGuard fix plan)
$protectionUrl = "https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/windows/active-response/nixguard-protection.py"
$protectionPath = Join-Path -Path $env:TEMP -ChildPath "nixguard-protection.py"
Invoke-WebRequest -Uri $protectionUrl -OutFile $protectionPath -UseBasicParsing
Invoke-Expression -Command "py -m PyInstaller -F $protectionPath"
Move-Item -Path (Join-Path -Path $env:TEMP -ChildPath "dist\nixguard-protection.exe") -Destination $destDir -Force
Remove-Item -Path (Join-Path -Path $env:TEMP -ChildPath "nixguard-protection.spec") -ErrorAction SilentlyContinue

# nixguard-harden.exe applies or undoes one NixGuard hardening fix (run from the NixGuard app's Hardening view). The .exe
# only checks its input and starts nixguard-harden.ps1, which sits next to it and does the work.
$hardenUrl = "https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/windows/active-response/nixguard-harden"
$hardenPath = Join-Path -Path $env:TEMP -ChildPath "nixguard-harden.py"
Invoke-WebRequest -Uri "$hardenUrl.py" -OutFile $hardenPath -UseBasicParsing
Invoke-WebRequest -Uri "$hardenUrl.ps1" -OutFile (Join-Path -Path $destDir -ChildPath "nixguard-harden.ps1") -UseBasicParsing
Invoke-Expression -Command "py -m PyInstaller -F $hardenPath"
Move-Item -Path (Join-Path -Path $env:TEMP -ChildPath "dist\nixguard-harden.exe") -Destination $destDir -Force
Remove-Item -Path (Join-Path -Path $env:TEMP -ChildPath "nixguard-harden.spec") -ErrorAction SilentlyContinue

# nixguard-isolate-host.exe cuts this machine off the network except for its manager, nixguard-release-host.exe ends it (both run from the NixGuard app)
foreach ($name in @('nixguard-release-host', 'nixguard-isolate-host')) {
    $source = Join-Path -Path $env:TEMP -ChildPath "$name.py"
    Invoke-WebRequest -Uri "https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/windows/active-response/$name.py" -OutFile $source -UseBasicParsing
    py -m PyInstaller -F $source
    Move-Item -Path (Join-Path -Path $env:TEMP -ChildPath "dist\$name.exe") -Destination $destDir -Force
    Remove-Item -Path (Join-Path -Path $env:TEMP -ChildPath "$name.spec") -ErrorAction SilentlyContinue
}

# Clean up PyInstaller build directories
$distDir = Join-Path -Path $env:TEMP -ChildPath "dist"
$buildDir = Join-Path -Path $env:TEMP -ChildPath "build"
Remove-Item -Path $distDir -Recurse -ErrorAction SilentlyContinue
Remove-Item -Path $buildDir -Recurse -ErrorAction SilentlyContinue

Write-Host "Virus threat response and remediation configurations added successfully."

###########################################################################################

Write-Host "NixGuard agent setup successfully."

# Start Wazuh agent
Start-Process -FilePath "NET" -ArgumentList "START WazuhSvc"

Write-Host "NixGuard agent started successfully."
