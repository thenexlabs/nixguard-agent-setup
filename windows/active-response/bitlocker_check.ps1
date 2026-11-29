# bitlocker_check.ps1
# Reports whether the fixed drives of this Windows endpoint are encrypted, as one JSON line in
# C:\ProgramData\Wazuh\logs\bitlocker_status.log, which the Wazuh agent forwards. The manager rules
# (100104-100108) match "bitlocker_status.state" and the "protection_status" / "volume_status" values,
# so those keys and values must not change.
#
# Windows Home has no BitLocker settings page, but its "Device encryption" is BitLocker underneath. Home
# often lacks the BitLocker PowerShell module, so when the module is missing or returns nothing this falls
# back to the Win32_EncryptableVolume WMI class, which every edition with BitLocker or Device encryption has.
#
# The scheduled task runs every 5 minutes. A line is written only when the result changes, or once a day
# when it does not, so an unencrypted drive raises one alert a day instead of one every 5 minutes.

$logDir = "C:\ProgramData\Wazuh\logs"
$finalLogFile = Join-Path -Path $logDir -ChildPath "bitlocker_status.log"
$stateFile = Join-Path -Path $logDir -ChildPath "bitlocker_status.last"
$repeatAfter = New-TimeSpan -Hours 24

try {
    if (-not (Test-Path -Path $logDir)) {
        New-Item -Path $logDir -ItemType Directory -Force -ErrorAction Stop | Out-Null
    }
}
catch {
    Write-Error "FATAL: Could not create log directory at '$logDir'. Error: $($_.Exception.Message)"
    exit 1
}

# WMI ConversionStatus and ProtectionStatus codes, named as Get-BitLockerVolume names them.
$conversionNames = @{ 0 = 'FullyDecrypted'; 1 = 'FullyEncrypted'; 2 = 'EncryptionInProgress'; 3 = 'DecryptionInProgress'; 4 = 'EncryptionPaused'; 5 = 'DecryptionPaused' }
$protectionNames = @{ 0 = 'Off'; 1 = 'On'; 2 = 'Unknown' }
$methodNames = @{ 0 = 'None'; 1 = 'Aes128Diffuser'; 2 = 'Aes256Diffuser'; 3 = 'Aes128'; 4 = 'Aes256'; 5 = 'Hardware'; 6 = 'XtsAes128'; 7 = 'XtsAes256' }

# One plain-language state per drive, for the app to explain and suggest a fix.
function Get-DriveState([string]$protection, [string]$volumeStatus) {
    if ($protection -eq 'On') { return 'protected' }
    if ($volumeStatus -eq 'FullyEncrypted') { return 'encrypted_not_protected' }  # e.g. Device encryption waiting for a Microsoft account, or BitLocker suspended
    if ($volumeStatus -like 'Encryption*') { return 'encrypting' }
    return 'not_encrypted'
}

function New-VolumeReport([string]$mount, [string]$protection, [string]$volumeStatus, [string]$method, [string]$protectors) {
    [ordered]@{
        "mount_point"       = $mount
        "protection_status" = $protection
        "volume_status"     = $volumeStatus
        "encryption_method" = $method
        "key_protectors"    = $protectors
        "drive_state"       = (Get-DriveState $protection $volumeStatus)
    }
}

$output = try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $systemDrive = $os.SystemDrive
    $source = 'none'
    $reports = @()

    if (Get-Module -ListAvailable -Name BitLocker) {
        $volumes = Get-BitLockerVolume -ErrorAction SilentlyContinue | Where-Object { $_.VolumeType -eq 'Fixed' }
        if ($volumes) {
            $source = 'bitlocker_module'
            $reports = @(foreach ($v in $volumes) {
                New-VolumeReport $v.MountPoint $v.ProtectionStatus.ToString() $v.VolumeStatus.ToString() $v.EncryptionMethod.ToString() (($v.KeyProtector | ForEach-Object { $_.KeyProtectorType.ToString() }) -join ',')
            })
        }
    }

    if ($reports.Count -eq 0) {
        # Windows Home (Device encryption) and any machine without the module.
        $wmiVolumes = Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -ErrorAction SilentlyContinue |
            Where-Object { $_.DriveLetter -and $_.VolumeType -in @(0, 1) }  # 0 = OS drive, 1 = fixed data drive
        if ($wmiVolumes) {
            $source = 'wmi'
            $reports = @(foreach ($v in $wmiVolumes) {
                $conversion = Invoke-CimMethod -InputObject $v -MethodName GetConversionStatus -ErrorAction SilentlyContinue
                $status = if ($conversion -and $conversionNames.ContainsKey([int]$conversion.ConversionStatus)) { $conversionNames[[int]$conversion.ConversionStatus] } else { 'Unknown' }
                $protection = if ($protectionNames.ContainsKey([int]$v.ProtectionStatus)) { $protectionNames[[int]$v.ProtectionStatus] } else { 'Unknown' }
                $methodCode = (Invoke-CimMethod -InputObject $v -MethodName GetEncryptionMethod -ErrorAction SilentlyContinue).EncryptionMethod
                $method = if ($null -eq $methodCode) { 'Unknown' } elseif ($methodNames.ContainsKey([int]$methodCode)) { $methodNames[[int]$methodCode] } else { "Code$methodCode" }
                New-VolumeReport $v.DriveLetter $protection $status $method ''
            })
        }
    }

    if ($reports.Count -eq 0) {
        # No BitLocker or Device encryption on this machine at all: the system drive is not encrypted by Windows.
        $reports = @(New-VolumeReport $systemDrive 'Off' 'FullyDecrypted' 'None' '')
    }

    [ordered]@{ "bitlocker_status" = [ordered]@{
        "state"   = "success"
        "source"  = $source
        "edition" = [string]$os.Caption
        "volumes" = $reports
    } }
}
catch {
    [ordered]@{ "bitlocker_status" = [ordered]@{ "state" = "error"; "message" = "Script failed during execution. Error: $($_.Exception.Message)" } }
}

# Write only on a change, or once a day for an unchanged result. The state file holds the last result
# without its timestamp, and when it was written (UTC ticks, so no date parsing).
try {
    $resultJson = $output | ConvertTo-Json -Compress -Depth 6
    $now = Get-Date
    $last = $null
    if (Test-Path $stateFile) {
        try { $last = Get-Content -Path $stateFile -Raw -ErrorAction Stop | ConvertFrom-Json } catch { $last = $null }
    }
    $nowTicks = $now.ToUniversalTime().Ticks
    $unchanged = $last -and $last.result -eq $resultJson -and $last.written_ticks -and (($nowTicks - [long]$last.written_ticks) -lt $repeatAfter.Ticks) -and (($nowTicks - [long]$last.written_ticks) -ge 0)
    if ($unchanged) { exit 0 }

    $output.bitlocker_status["checked_at"] = $now.ToString("o")
    $finalJson = $output | ConvertTo-Json -Compress -Depth 6

    if ((Test-Path $finalLogFile) -and ((Get-Item $finalLogFile).Length -gt 1MB)) {
        Clear-Content -Path $finalLogFile
    }
    # Append, so the agent's logcollector reads each new line.
    $finalJson | Out-File -FilePath $finalLogFile -Encoding utf8 -Append
    ([ordered]@{ "result" = $resultJson; "written_ticks" = $nowTicks } | ConvertTo-Json -Compress) | Out-File -FilePath $stateFile -Encoding utf8
}
catch {
    Write-Error "FATAL: FAILED to write the log file at '$finalLogFile'. Check disk space or AV logs. Error: $($_.Exception.Message)"
    exit 1
}
