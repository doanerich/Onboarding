# Onboarding

PowerShell scripts used for workstation onboarding.

## Get-Cert.ps1

Reports the smart card certificate in each user's personal (My) certificate store on a workstation.

The script is built to run as the **SYSTEM** account, such as from SCCM, Intune or a scheduled task. Under SYSTEM, `Cert:\CurrentUser\My` is SYSTEM's own store, so the script reads every user profile's store directly instead.

### How it works

1. Finds each user profile in `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`. This covers local and domain accounts (`S-1-5-21-*`) and Entra ID accounts (`S-1-12-1-*`).
2. Reads the user's certificates from two places:
   - `HKU\<SID>\Software\Microsoft\SystemCertificates\My\Certificates`. If the user isn't logged on, their `NTUSER.DAT` is loaded temporarily and unloaded afterwards.
   - `<ProfilePath>\AppData\Roaming\Microsoft\SystemCertificates\My\Certificates`
3. Keeps the certificates whose intended purpose matches `-PurposeFilter`. The default is `smart card logon`.
4. If a user has more than one matching certificate, returns only the most recently issued one. A tie goes to the certificate that expires later.

### Output

One object per user, with these properties:

| Property | Description |
|---|---|
| ComputerName | Workstation name |
| UserName | Account name, or the profile folder name if the SID can't be resolved |
| SID | User's security identifier |
| Thumbprint | Certificate thumbprint |
| IssuedTo | Certificate subject |
| ExpirationDate | Certificate expiration date (NotAfter) |
| FriendlyName | Certificate friendly name |
| IntendedPurpose | Enhanced key usages, separated by semicolons |

### Parameters

| Parameter | Default | Description |
|---|---|---|
| `-PurposeFilter` | `smart card logon` | Regular expression matched against IntendedPurpose. Pass `''` to match every certificate. |

### Examples

```powershell
# Newest smart card logon certificate for each user
.\Get-Cert.ps1

# Newest certificate of any purpose for each user, saved to CSV
.\Get-Cert.ps1 -PurposeFilter '' | Export-Csv C:\Temp\UserCerts.csv -NoTypeInformation
```

To test it interactively as SYSTEM:

```powershell
psexec -s -i powershell.exe -ExecutionPolicy Bypass -File .\Get-Cert.ps1
```

### Requirements and limitations

- Must run as SYSTEM or a local administrator, so that other users' registry hives can be loaded.
- Roaming or FSLogix profiles that aren't cached on the workstation can't be read. The script warns and skips their registry certificates.
- If a hive can't be loaded or unloaded, the script writes a warning and carries on with the next user.
