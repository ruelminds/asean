# Windows 11 Pro Non-Admin Settings Lockdown

This folder contains `Lockdown-NonAdminSettings.ps1`, a PowerShell script for locking down selected Windows 11 Pro settings for local standard users.

The script targets these requirements:

- Regular users cannot view or change Wi-Fi and network settings.
- Regular users cannot view or change Bluetooth settings.
- Regular users cannot view or change audio settings or use the volume UI.
- Regular users cannot add printers.
- Print driver installation is restricted to administrators.

## Important Notes

- Run the script from an elevated PowerShell window as an Administrator.
- The default mode targets existing non-admin local user profiles and skips local Administrator profiles.
- The user must have signed in at least once so Windows has created a profile for that account.
- Local administrators can reverse these settings. This is intended for standard users, not admin accounts.
- Some controls, especially audio and Bluetooth services, are machine-wide in Windows. The script keeps hard service disablement optional because it affects administrators too.
- Sign out and back in, or restart the PC, after applying or removing the settings.

## Files

| File | Purpose |
| --- | --- |
| `Lockdown-NonAdminSettings.ps1` | Applies or removes the Windows policy registry values. |
| `README.md` | This guide. |

## Default Setup

Open PowerShell as Administrator on the Windows 11 Pro desktop, then run:

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\Lockdown-NonAdminSettings.ps1
```

This applies the targeted lockdown for existing non-admin profiles:

- Hides network, Wi-Fi, Bluetooth, audio, printer, and related Settings pages.
- Removes Quick Settings access used for Wi-Fi, Bluetooth, and audio toggles.
- Hides the network and volume system tray entry points.
- Blocks adding printers for standard users.
- Restricts printer driver installation to administrators.
- Applies Network Connections policy restrictions.
- Runs `gpupdate /force`.

## Optional Stronger Lockdown

To also block the entire Settings app and Control Panel for regular users:

```powershell
.\Lockdown-NonAdminSettings.ps1 -FullSettingsLockdown
```

## Include Future Users

To apply the same user policy values to the default user profile template:

```powershell
.\Lockdown-NonAdminSettings.ps1 -IncludeDefaultProfile
```

Use this carefully. Future profiles, including future admin profiles, can inherit these settings from `C:\Users\Default`.

## Target One User

To target a specific user SID:

```powershell
Get-LocalUser | Select-Object Name,SID
.\Lockdown-NonAdminSettings.ps1 -UserSid "S-1-5-21-0000000000-0000000000-0000000000-1001"
```

When `-UserSid` is supplied, the script targets that SID directly.

## Hard Disable Audio or Bluetooth

By default, the script blocks regular users from changing audio and Bluetooth settings through policy/UI restrictions.

To also disable the underlying Windows audio and Bluetooth services:

```powershell
.\Lockdown-NonAdminSettings.ps1 -DisableAudioSystem -DisableBluetoothSystem
```

This is machine-wide and affects administrators too until undone.

## Undo

To remove the policy values set by the default run:

```powershell
.\Lockdown-NonAdminSettings.ps1 -Undo
```

If you used the hard service disable switches, include them during undo:

```powershell
.\Lockdown-NonAdminSettings.ps1 -Undo -DisableAudioSystem -DisableBluetoothSystem
```

If you used `-FullSettingsLockdown`, `-Undo` removes that value too.

## Verification Checklist

After running the script, restart the PC or sign out and back in as the regular user. Then check:

- Settings > Network & internet is hidden or unavailable.
- Wi-Fi settings cannot be viewed or changed.
- Quick Settings cannot be used to toggle Wi-Fi, Bluetooth, or audio.
- Bluetooth settings are hidden or unavailable.
- Sound settings and volume UI are hidden or unavailable.
- Printer add options are blocked or unavailable.
- Adding a printer driver requires Administrator approval.

You can also check these registry values while signed in as the regular user:

```powershell
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v SettingsPageVisibility
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v NoAddPrinter
reg query "HKCU\Software\Policies\Microsoft\Windows\Explorer" /v DisableControlCenter
reg query "HKCU\Software\Policies\Microsoft\Windows\Network Connections"
```

Machine-wide printer-driver protection can be checked with:

```powershell
reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint" /v RestrictDriverInstallationToAdministrators
```

## Troubleshooting

### No Target User Profiles Found

Sign in once as the regular user, sign out, then run the script again as Administrator.

### Admin Account Was Affected

If `-IncludeDefaultProfile` was used before creating an admin profile, the admin profile may have inherited the restrictions. Run:

```powershell
.\Lockdown-NonAdminSettings.ps1 -Undo
```

Then sign out and back in.

### Audio or Bluetooth Is Disabled for Everyone

This happens only if the hard service switches were used. Run:

```powershell
.\Lockdown-NonAdminSettings.ps1 -Undo -DisableAudioSystem -DisableBluetoothSystem
```

Then restart the PC.

## Script References

The script uses Microsoft-documented policy areas:

- Settings Page Visibility
- Windows Settings URI identifiers
- Control Panel and Settings blocking policy
- Quick Settings and taskbar policies
- Printer driver restrictions
- Network Connections policies
- Bluetooth and connectivity policy identifiers
