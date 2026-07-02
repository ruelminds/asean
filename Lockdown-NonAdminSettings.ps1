#requires -Version 5.1
#requires -RunAsAdministrator

<#
.SYNOPSIS
Locks down selected Windows 11 Pro settings for existing non-admin user profiles.

.DESCRIPTION
This script writes the policy registry values used by Local Group Policy for
standard-user profiles on this device. By default it targets the requested areas:

    - Regular users cannot view/change Wi-Fi or network Settings pages.
    - Regular users cannot use Quick Settings to toggle Wi-Fi/Bluetooth/audio.
    - Regular users cannot view/change Bluetooth Settings pages.
    - Regular users cannot view/change audio Settings pages.
    - Regular users cannot add printers.

It also enforces machine-wide print driver protections so only Administrators
can install print drivers.

Run from an elevated PowerShell session on the Windows 11 Pro desktop:

    Set-ExecutionPolicy -Scope Process Bypass -Force
    .\Lockdown-NonAdminSettings.ps1

Useful switches:

    -FullSettingsLockdown  Also block the full Settings app and Control Panel
                           for targeted regular users.
    -IncludeDefaultProfile Apply the same user policies to C:\Users\Default so
                           future user profiles inherit them. Future admin
                           profiles can inherit these too, so use deliberately.
    -DisableAudioSystem   Machine-wide hard block: disables Windows audio
                           services. This affects Administrators too until
                           undone.
    -DisableBluetoothSystem
                           Machine-wide hard block: disables Bluetooth services.
                           This affects Administrators too until undone.
    -Undo                 Removes the policy values this script sets.

References:
    Settings Page Visibility:
    https://learn.microsoft.com/windows/configuration/settings/page-visibility

    Settings URI identifiers:
    https://learn.microsoft.com/windows/apps/develop/launch/launch-settings

    Control Panel / Settings blocking policy:
    https://learn.microsoft.com/windows/client-management/mdm/policy-csp-admx-controlpanel

    Quick Settings / taskbar policies:
    https://learn.microsoft.com/windows/client-management/mdm/policy-csp-start
    https://learn.microsoft.com/windows/client-management/mdm/policy-csp-admx-taskbar

    Printer driver restriction:
    https://learn.microsoft.com/windows/client-management/mdm/policy-csp-printers
    https://support.microsoft.com/topic/kb5005010-restricting-installation-of-new-printer-drivers-after-applying-the-july-6-2021-updates-31b91c02-05bc-4ada-a7ea-183b129578a7

    Network Connections policies:
    https://learn.microsoft.com/windows/client-management/mdm/policy-csp-admx-networkconnections

    Bluetooth Settings / policy identifiers:
    https://learn.microsoft.com/windows/client-management/mdm/policy-csp-bluetooth
    https://learn.microsoft.com/windows/client-management/mdm/policy-csp-connectivity
#>

[CmdletBinding()]
param(
    [switch]$Undo,

    # Kept for compatibility with earlier copies. The default behavior is now targeted.
    [switch]$TargetedOnly,
    [switch]$FullSettingsLockdown,
    [switch]$IncludeDefaultProfile,
    [switch]$DisableAudioSystem,
    [switch]$DisableBluetoothSystem,

    # Optional explicit target SIDs. If supplied, the admin-user filter is skipped.
    [string[]]$UserSid
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$settingsPagesToHide = @(
    'network-status',
    'network-advancedsettings',
    'network-airplanemode',
    'network-cellular',
    'network-dialup',
    'network-directaccess',
    'network-ethernet',
    'network-mobilehotspot',
    'network-proxy',
    'network-vpn',
    'network-wifi',
    'network-wifisettings',
    'wifi-provisioning',
    'controlcenter',
    'bluetooth',
    'connecteddevices',
    'printers',
    'sound',
    'sound-devices',
    'sound-defaultinputproperties',
    'sound-defaultoutputproperties',
    'apps-volume',
    'easeofaccess-audio',
    'privacy-radios'
)

$settingsPageVisibility = 'hide:' + ($settingsPagesToHide -join ';')

$userPolicies = @()

if ($FullSettingsLockdown -or $Undo) {
    $userPolicies += [pscustomobject]@{
        SubKey = 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'
        Name   = 'NoControlPanel'
        Type   = 'DWord'
        Value  = 1
    }
}

$userPolicies += @(
    [pscustomobject]@{
        SubKey = 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'
        Name   = 'SettingsPageVisibility'
        Type   = 'String'
        Value  = $settingsPageVisibility
    },
    [pscustomobject]@{
        SubKey = 'Software\Policies\Microsoft\Windows\Explorer'
        Name   = 'DisableControlCenter'
        Type   = 'DWord'
        Value  = 1
    },
    [pscustomobject]@{
        SubKey = 'Software\Policies\Microsoft\Windows\Explorer'
        Name   = 'DisableNotificationCenter'
        Type   = 'DWord'
        Value  = 1
    },
    [pscustomobject]@{
        SubKey = 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'
        Name   = 'HideSCANetwork'
        Type   = 'DWord'
        Value  = 1
    },
    [pscustomobject]@{
        SubKey = 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'
        Name   = 'HideSCAVolume'
        Type   = 'DWord'
        Value  = 1
    },
    [pscustomobject]@{
        SubKey = 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'
        Name   = 'NoAddPrinter'
        Type   = 'DWord'
        Value  = 1
    },
    [pscustomobject]@{
        SubKey = 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'
        Name   = 'NoDeletePrinter'
        Type   = 'DWord'
        Value  = 1
    },
    [pscustomobject]@{
        SubKey = 'Software\Policies\Microsoft\Windows\Network Connections'
        Name   = 'NC_LanProperties'
        Type   = 'DWord'
        Value  = 1
    },
    [pscustomobject]@{
        SubKey = 'Software\Policies\Microsoft\Windows\Network Connections'
        Name   = 'NC_LanConnect'
        Type   = 'DWord'
        Value  = 0
    },
    [pscustomobject]@{
        SubKey = 'Software\Policies\Microsoft\Windows\Network Connections'
        Name   = 'NC_LanChangeProperties'
        Type   = 'DWord'
        Value  = 1
    },
    [pscustomobject]@{
        SubKey = 'Software\Policies\Microsoft\Windows\Network Connections'
        Name   = 'NC_ChangeBindState'
        Type   = 'DWord'
        Value  = 1
    },
    [pscustomobject]@{
        SubKey = 'Software\Policies\Microsoft\Windows\Network Connections'
        Name   = 'NC_NewConnectionWizard'
        Type   = 'DWord'
        Value  = 1
    },
    [pscustomobject]@{
        SubKey = 'Software\Policies\Microsoft\Windows\Network Connections'
        Name   = 'NC_DeleteConnection'
        Type   = 'DWord'
        Value  = 1
    },
    [pscustomobject]@{
        SubKey = 'Software\Policies\Microsoft\Windows\Network Connections'
        Name   = 'NC_RasChangeProperties'
        Type   = 'DWord'
        Value  = 1
    },
    [pscustomobject]@{
        SubKey = 'Software\Policies\Microsoft\Windows\Network Connections'
        Name   = 'NC_RasConnect'
        Type   = 'DWord'
        Value  = 1
    },
    [pscustomobject]@{
        SubKey = 'Software\Policies\Microsoft\Windows\Network Connections'
        Name   = 'NC_RasMyProperties'
        Type   = 'DWord'
        Value  = 1
    },
    [pscustomobject]@{
        SubKey = 'Software\Policies\Microsoft\Windows\Network Connections'
        Name   = 'NC_Statistics'
        Type   = 'DWord'
        Value  = 1
    }
)

$machinePolicies = @(
    [pscustomobject]@{
        Path  = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint'
        Name  = 'RestrictDriverInstallationToAdministrators'
        Type  = 'DWord'
        Value = 1
    },
    [pscustomobject]@{
        Path  = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint'
        Name  = 'NoWarningNoElevationOnInstall'
        Type  = 'DWord'
        Value = 0
    },
    [pscustomobject]@{
        Path  = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint'
        Name  = 'UpdatePromptSettings'
        Type  = 'DWord'
        Value = 0
    },
    [pscustomobject]@{
        Path  = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer'
        Name  = 'DisableEditingQuickSettings'
        Type  = 'DWord'
        Value = 1
    },
    [pscustomobject]@{
        Path  = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy'
        Name  = 'LetAppsAccessRadios'
        Type  = 'DWord'
        Value = 2
    }
)

function Join-RegistryPath {
    param(
        [Parameter(Mandatory)]
        [string]$Root,

        [Parameter(Mandatory)]
        [string]$SubKey
    )

    return "$($Root.TrimEnd('\'))\$($SubKey.TrimStart('\'))"
}

function Set-RegistryPolicyValue {
    param(
        [Parameter(Mandatory)]
        [string]$Path,

        [Parameter(Mandatory)]
        [string]$Name,

        [Parameter(Mandatory)]
        [ValidateSet('DWord', 'String')]
        [string]$Type,

        [Parameter(Mandatory)]
        [object]$Value
    )

    New-Item -Path $Path -Force | Out-Null
    New-ItemProperty -Path $Path -Name $Name -PropertyType $Type -Value $Value -Force | Out-Null
}

function Remove-RegistryPolicyValue {
    param(
        [Parameter(Mandatory)]
        [string]$Path,

        [Parameter(Mandatory)]
        [string]$Name
    )

    if (Test-Path -Path $Path) {
        Remove-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue
    }
}

function Get-LocalAdministratorSids {
    $adminSids = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    try {
        $adminGroup = Get-CimInstance -ClassName Win32_Group -Filter "SID='S-1-5-32-544' AND LocalAccount=True"

        if ($null -ne $adminGroup) {
            $members = Get-CimAssociatedInstance -InputObject $adminGroup -Association Win32_GroupUser

            foreach ($member in $members) {
                if (($member.PSObject.Properties.Name -contains 'SID') -and -not [string]::IsNullOrWhiteSpace($member.SID)) {
                    [void]$adminSids.Add([string]$member.SID)
                }
            }
        }
    }
    catch {
        Write-Warning "Could not enumerate direct members of the local Administrators group. Explicit -UserSid targeting may be safer. $($_.Exception.Message)"
    }

    return ,$adminSids
}

function Get-TargetUserProfiles {
    param(
        [string[]]$ExplicitUserSid,
        [switch]$IncludeDefault
    )

    $profileListPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    $specialSids = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($sid in @('S-1-5-18', 'S-1-5-19', 'S-1-5-20')) {
        [void]$specialSids.Add($sid)
    }

    $adminSids = Get-LocalAdministratorSids
    $profiles = New-Object System.Collections.Generic.List[object]

    foreach ($profileKey in Get-ChildItem -Path $profileListPath) {
        $sid = $profileKey.PSChildName

        if ($ExplicitUserSid -and ($ExplicitUserSid -notcontains $sid)) {
            continue
        }

        if (-not $ExplicitUserSid) {
            if ($specialSids.Contains($sid)) {
                continue
            }

            if ($adminSids.Contains($sid)) {
                Write-Host "Skipping local Administrator profile SID $sid"
                continue
            }
        }

        $profile = Get-ItemProperty -Path $profileKey.PSPath

        if (-not ($profile.PSObject.Properties.Name -contains 'ProfileImagePath')) {
            continue
        }

        $profilePath = [Environment]::ExpandEnvironmentVariables([string]$profile.ProfileImagePath)
        $ntUserDat = Join-Path -Path $profilePath -ChildPath 'NTUSER.DAT'

        if (-not (Test-Path -LiteralPath $ntUserDat)) {
            continue
        }

        $profiles.Add([pscustomobject]@{
                Sid         = $sid
                ProfilePath = $profilePath
                NtUserDat   = $ntUserDat
                IsDefault   = $false
            })
    }

    if ($IncludeDefault) {
        $defaultHive = Join-Path -Path $env:SystemDrive -ChildPath 'Users\Default\NTUSER.DAT'

        if (Test-Path -LiteralPath $defaultHive) {
            $profiles.Add([pscustomobject]@{
                    Sid         = 'DEFAULT_USER_TEMPLATE'
                    ProfilePath = (Split-Path -Path $defaultHive -Parent)
                    NtUserDat   = $defaultHive
                    IsDefault   = $true
                })
        }
        else {
            Write-Warning "Default profile hive was not found at $defaultHive"
        }
    }

    return $profiles
}

function Mount-UserRegistryHive {
    param(
        [Parameter(Mandatory)]
        [pscustomobject]$Profile
    )

    if (-not $Profile.IsDefault) {
        $loadedRoot = "Registry::HKEY_USERS\$($Profile.Sid)"

        if (Test-Path -Path $loadedRoot) {
            return [pscustomobject]@{
                Root   = $loadedRoot
                Loaded = $false
                Name   = $Profile.Sid
            }
        }
    }

    $tempName = 'PolicyLockdown_' + ([guid]::NewGuid().ToString('N'))
    $loadTarget = "HKU\$tempName"
    $loadOutput = & reg.exe load $loadTarget $Profile.NtUserDat 2>&1

    if ($LASTEXITCODE -ne 0) {
        throw "Failed to load registry hive '$($Profile.NtUserDat)' into $loadTarget. $loadOutput"
    }

    return [pscustomobject]@{
        Root   = "Registry::HKEY_USERS\$tempName"
        Loaded = $true
        Name   = $tempName
    }
}

function Dismount-UserRegistryHive {
    param(
        [Parameter(Mandatory)]
        [pscustomobject]$Mount
    )

    if (-not $Mount.Loaded) {
        return
    }

    [gc]::Collect()
    [gc]::WaitForPendingFinalizers()
    Start-Sleep -Milliseconds 500

    $unloadOutput = & reg.exe unload "HKU\$($Mount.Name)" 2>&1

    if ($LASTEXITCODE -ne 0) {
        Write-Warning "Failed to unload temporary hive HKU\$($Mount.Name). Close Registry Editor/PowerShell handles and run: reg unload HKU\$($Mount.Name). $unloadOutput"
    }
}

function Apply-UserPolicies {
    param(
        [Parameter(Mandatory)]
        [pscustomobject]$Profile,

        [Parameter(Mandatory)]
        [object[]]$Policies,

        [switch]$RemoveOnly
    )

    Write-Host "Processing $($Profile.Sid) at $($Profile.ProfilePath)"
    $mount = Mount-UserRegistryHive -Profile $Profile

    try {
        foreach ($policy in $Policies) {
            $path = Join-RegistryPath -Root $mount.Root -SubKey $policy.SubKey

            if ($RemoveOnly) {
                Remove-RegistryPolicyValue -Path $path -Name $policy.Name
            }
            else {
                Set-RegistryPolicyValue -Path $path -Name $policy.Name -Type $policy.Type -Value $policy.Value
            }
        }
    }
    finally {
        Dismount-UserRegistryHive -Mount $mount
    }
}

function Apply-MachinePolicies {
    param(
        [Parameter(Mandatory)]
        [object[]]$Policies,

        [switch]$RemoveOnly
    )

    foreach ($policy in $Policies) {
        if ($RemoveOnly) {
            Remove-RegistryPolicyValue -Path $policy.Path -Name $policy.Name
        }
        else {
            Set-RegistryPolicyValue -Path $policy.Path -Name $policy.Name -Type $policy.Type -Value $policy.Value
        }
    }
}

function Set-AudioSystemLock {
    param(
        [switch]$RemoveLock
    )

    $disableOrder = @('Audiosrv', 'AudioEndpointBuilder')
    $enableOrder = @('AudioEndpointBuilder', 'Audiosrv')

    if ($RemoveLock) {
        foreach ($serviceName in $enableOrder) {
            try {
                Set-Service -Name $serviceName -StartupType Automatic
                Start-Service -Name $serviceName -ErrorAction SilentlyContinue
            }
            catch {
                Write-Warning "Could not re-enable/start $serviceName. $($_.Exception.Message)"
            }
        }

        return
    }

    foreach ($serviceName in $disableOrder) {
        try {
            Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue
            Set-Service -Name $serviceName -StartupType Disabled
        }
        catch {
            Write-Warning "Could not disable $serviceName. $($_.Exception.Message)"
        }
    }
}

function Set-BluetoothSystemLock {
    param(
        [switch]$RemoveLock
    )

    $services = @('BluetoothUserService', 'BTAGService', 'BthAvctpSvc', 'bthserv')

    foreach ($serviceName in $services) {
        $matchingServices = @(Get-Service -Name "$serviceName*" -ErrorAction SilentlyContinue)

        foreach ($service in $matchingServices) {
            try {
                if ($RemoveLock) {
                    Set-Service -Name $service.Name -StartupType Manual
                    Start-Service -Name $service.Name -ErrorAction SilentlyContinue
                }
                else {
                    Stop-Service -Name $service.Name -Force -ErrorAction SilentlyContinue
                    Set-Service -Name $service.Name -StartupType Disabled
                }
            }
            catch {
                $action = if ($RemoveLock) { 're-enable/start' } else { 'disable' }
                Write-Warning "Could not $action $($service.Name). $($_.Exception.Message)"
            }
        }
    }
}

Write-Host "Applying machine-wide printer and Quick Settings policies..."
Apply-MachinePolicies -Policies $machinePolicies -RemoveOnly:$Undo

$targetProfiles = @(Get-TargetUserProfiles -ExplicitUserSid $UserSid -IncludeDefault:$IncludeDefaultProfile)

if ($targetProfiles.Count -eq 0) {
    Write-Warning "No target user profiles found. Use -UserSid to target a specific SID, or sign in once as the standard user so a profile exists."
}
else {
    foreach ($profile in $targetProfiles) {
        Apply-UserPolicies -Profile $profile -Policies $userPolicies -RemoveOnly:$Undo
    }
}

if ($DisableAudioSystem) {
    if ($Undo) {
        Write-Host "Re-enabling Windows audio services..."
        Set-AudioSystemLock -RemoveLock
    }
    else {
        Write-Warning "Disabling Windows audio services is machine-wide and affects Administrators too."
        Set-AudioSystemLock
    }
}

if ($DisableBluetoothSystem) {
    if ($Undo) {
        Write-Host "Re-enabling Bluetooth services..."
        Set-BluetoothSystemLock -RemoveLock
    }
    else {
        Write-Warning "Disabling Bluetooth services is machine-wide and affects Administrators too."
        Set-BluetoothSystemLock
    }
}

try {
    Write-Host "Refreshing local policy..."
    & gpupdate.exe /force | Out-Null
}
catch {
    Write-Warning "gpupdate.exe did not complete. The registry policies were written; have target users sign out and back in, or restart the PC. $($_.Exception.Message)"
}

if ($Undo) {
    Write-Host "Done. Removed lockdown policy values. Restart or sign out/in for the change to fully appear."
}
elseif ($TargetedOnly) {
    Write-Host "Done. Targeted Wi-Fi/network, Bluetooth, audio, printer-add, Quick Settings, and printer-driver restrictions were applied."
    Write-Host "Restart or have target users sign out/in for all shell policies to take effect."
}
else {
    if ($FullSettingsLockdown) {
        Write-Host "Done. Full Settings/Control Panel lockdown plus targeted Wi-Fi/network, Bluetooth, audio, printer-add, and printer-driver restrictions were applied."
    }
    else {
        Write-Host "Done. Targeted Wi-Fi/network, Bluetooth, audio, printer-add, Quick Settings, and printer-driver restrictions were applied."
    }
    Write-Host "Restart or have target users sign out/in for all shell policies to take effect."
}
