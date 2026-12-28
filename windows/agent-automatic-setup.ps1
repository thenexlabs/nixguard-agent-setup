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

# What could not be downloaded or built; said at the end instead of a plain success.
$script:missed = @()

# How long the setup has spent on downloads that failed, waits included. Up to 4 minutes for the whole setup: a server that
# is busy (GitHub answers "too many requests" to a whole office at once) mostly answers again within one or two.
$script:waited = 0

# Downloads one file, again until it works or that time is up. $false, and nothing left behind, when it could not.
function Get-NixGuardFile([string]$url, [string]$path) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $wait = 3
    while ($true) {
        $since = Get-Date
        try {
            Invoke-WebRequest -Uri $url -OutFile $path -UseBasicParsing -ErrorAction Stop
            if ((Get-Item -LiteralPath $path).Length -gt 0) { return $true }
            $problem = 'the file is empty'
        } catch { $problem = $_.Exception.Message }
        $lost = ((Get-Date) - $since).TotalSeconds
        if ($script:waited + $lost + $wait -gt 240) { $script:waited += $lost; break }
        Write-Host "The download server did not answer. Trying again in $wait seconds..."
        Start-Sleep -Seconds $wait
        $script:waited += $lost + $wait; $wait = [Math]::Min($wait * 2, 60)
    }
    Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    Write-Warning "Could not download ${url}: $problem"
    return $false
}

# Downloads one of NixGuard's programs and builds its .exe into the agent's folder. $what is what is missing without it.
function Install-NixGuardProgram([string]$name, [string]$what) {
    $source = Join-Path $buildDir "$name.py"
    $built = Join-Path $buildDir "dist\$name.exe"
    $target = Join-Path $destDir "$name.exe"
    Remove-Item -LiteralPath $built -Force -ErrorAction SilentlyContinue
    if (Get-NixGuardFile "https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/windows/active-response/$name.py" $source) {
        & $python -m PyInstaller -F $source | Out-Host
        if (Test-Path -LiteralPath $built) { Move-Item -LiteralPath $built -Destination $target -Force }
    }
    if (-not (Test-Path -LiteralPath $target)) { $script:missed += "$name.exe: $what" }
}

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
# The installer comes first, so a machine without a connection keeps the agent it has.
if (-not (Get-NixGuardFile "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.9.1-1.msi" "${env:tmp}\wazuh-agent")) {
    Write-Host "ERROR: could not download the agent from packages.wazuh.com. The agent that was here, if any, is untouched." -ForegroundColor Red
    Write-Host "Check the internet connection, then run the same command again."
    exit 1
}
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
        if ($counter -ge 60) {
            Write-Host "ERROR: the agent did not install: $configPath is not there after 3 minutes. Run the same command again." -ForegroundColor Red
            exit 1
        }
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
        if (-not (Get-NixGuardFile $bitlockerScriptUrl $destinationScriptPath)) {
            $script:missed += "bitlocker_check.ps1: the disk encryption check your compliance standards ask for"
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
        if (Get-NixGuardFile "https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/sca/sca_soc2_windows.yml" (Join-Path $scaDir "sca_soc2_windows.yml")) {
            Write-Host "Installed the NixGuard SOC 2 policy." -ForegroundColor Green
        } else { $script:missed += "sca_soc2_windows.yml: the SOC 2 checks" }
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

# Run by a management tool (as SYSTEM), the profile above is Windows' own: nobody downloads anything there. Then the
# Downloads folder of each person who has signed in to this computer is watched, as it is for a person who runs this.
if ([Security.Principal.WindowsIdentity]::GetCurrent().IsSystem) {
    $profileList = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    foreach ($key in @(Get-ChildItem -LiteralPath $profileList -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-(5-21|12-1)-' })) {
        $personFolder = [string]$key.GetValue('ProfileImagePath')
        if (-not $personFolder) { continue }
        $downloads = Join-Path $personFolder 'Downloads'
        if ((Test-Path -LiteralPath $downloads) -and -not ($syscheckNode.directories | Where-Object { $_.'#text' -eq $downloads })) {
            $downloadsNode = $ossecConf.CreateElement("directories")
            foreach ($attribute in 'check_all', 'whodata', 'realtime') { $downloadsNode.SetAttribute($attribute, 'yes') }
            $downloadsNode.InnerText = $downloads
            $syscheckNode.AppendChild($downloadsNode) | Out-Null
            Write-Host "Added file integrity monitoring for '$downloads'."
        }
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
        "\node_modules\|\node_modules$",
        # "sregex" knows only ^ $ and |: a backslash is a plain letter, so "\.git" and "C:\\ProgramData" never matched.
        # Never end one with a backslash: the agent reads "\<" as a plain "<", so it finds no end tag and does not start.
        "\.git\objects\|\.git\objects$",
        # What the agent itself writes all day in its own folder, which is watched for tampering. Its programs, settings,
        # keys and logs stay watched.
        "\ossec-agent\queue\|\ossec-agent\rids\|\ossec-agent\tmp\|\ossec-agent\wazuh-agent.state$|\ossec-agent\wazuh-logcollector.state$"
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
if (-not (Get-NixGuardFile $pythonUrl $pythonInstallerPath)) {
    $script:missed += "Python: Windows needs it to build the programs below (python.org could not be reached)"
}

# Run the Python installer
if (Test-Path -LiteralPath $pythonInstallerPath) {
    Start-Process -FilePath $pythonInstallerPath -ArgumentList "/quiet InstallAllUsers=1 PrependPath=1 Include_test=0" -Wait
}

# Define the destination directory
$destDir = "C:\Program Files (x86)\ossec-agent\active-response\bin"

# Built inside the agent's own folder, which only administrators can change. A file moved on one disk keeps the permissions
# it was made with, so one built in a person's temporary folder stays theirs to change, and the agent runs these as SYSTEM.
$buildDir = Join-Path "C:\Program Files (x86)\ossec-agent" ("nixguard-build-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $buildDir -Force | Out-Null
Set-Location -LiteralPath $buildDir
# The Python that the setup installs for everyone, before one in a person's own folder; and no packages from there either.
$python = 'C:\Program Files\Python312\python.exe'
if (-not (Test-Path -LiteralPath $python)) { $python = 'py' }
$env:PYTHONNOUSERSITE = '1'
& $python -m pip install pyinstaller
Write-Host "Downloading and building NixGuard's programs..."
Install-NixGuardProgram 'remove-threat' 'removing malware NixGuard finds'
Install-NixGuardProgram 'nixguard-remediate' "blocking an attacker's address"
Install-NixGuardProgram 'nixguard-unblock-ip' 'unblocking an address'
# Checks, or turns back on, BitLocker, Defender and Windows Firewall (run from a NixGuard fix plan)
Install-NixGuardProgram 'nixguard-encryption' 'turning BitLocker back on'
Install-NixGuardProgram 'nixguard-protection' 'turning Defender and Windows Firewall back on'
# The .exe only checks its input and starts nixguard-harden.ps1, which sits next to it and does the work.
if (Get-NixGuardFile "https://raw.githubusercontent.com/thenexlabs/nixguard-agent-setup/main/windows/active-response/nixguard-harden.ps1" (Join-Path $destDir "nixguard-harden.ps1")) {
    Install-NixGuardProgram 'nixguard-harden' "the fixes in the NixGuard app's Hardening view"
} else { $script:missed += "nixguard-harden: the fixes in the NixGuard app's Hardening view" }
# Cuts this machine off the network except for its manager, and ends it (both run from the NixGuard app)
Install-NixGuardProgram 'nixguard-release-host' 'ending the isolation of this machine'
Install-NixGuardProgram 'nixguard-isolate-host' 'isolating this machine when it is hacked'

# Clean up what the builds left
Set-Location -Path $env:TEMP
Remove-Item -LiteralPath $buildDir -Recurse -Force -ErrorAction SilentlyContinue

###########################################################################################

# Start Wazuh agent
Start-Process -FilePath "NET" -ArgumentList "START WazuhSvc" -Wait

# An agent that cannot read its settings stops again within a second or two, so look twice before saying that it runs.
function Test-NixGuardAgentRunning { (Get-Service -Name WazuhSvc -ErrorAction SilentlyContinue).Status -eq 'Running' }
for ($i = 0; $i -lt 30 -and -not (Test-NixGuardAgentRunning); $i++) { Start-Sleep -Seconds 1 }
Start-Sleep -Seconds 5

if (-not (Test-NixGuardAgentRunning)) {
    Write-Host "ERROR: the NixGuard agent is installed, but it did not start, so this machine is not protected yet." -ForegroundColor Red
    Get-Content (Join-Path $ossecAgentPath "ossec.log") -Tail 50 -ErrorAction SilentlyContinue |
        Where-Object { $_ -match 'ERROR|CRITICAL' } | Select-Object -Last 3 | ForEach-Object { Write-Host "   $_" }
    Write-Host "Run the same command again. If it still does not start, send the lines above to support@nixguard.com."
}
if ($script:missed.Count -gt 0) {
    Write-Host "WARNING: the NixGuard agent is installed, but the setup is not complete. Missing:" -ForegroundColor Yellow
    $script:missed | ForEach-Object { Write-Host "   - $_" }
    Write-Host "Check that this machine can reach raw.githubusercontent.com, python.org and pypi.org, then run the same command again."
}
if ($script:missed.Count -eq 0 -and (Test-NixGuardAgentRunning)) {
    Write-Host "NixGuard agent set up and started successfully." -ForegroundColor Green
}
