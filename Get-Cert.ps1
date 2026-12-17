<#
.SYNOPSIS
    Lists smart card certificates in every user's personal (My) certificate store on this workstation.

.DESCRIPTION
    Built to run as SYSTEM (SCCM, Intune, a scheduled task, etc.). Under SYSTEM,
    Cert:\CurrentUser\My is SYSTEM's own store, so this script reads each user
    profile's store directly instead:

      1. HKU\<SID>\Software\Microsoft\SystemCertificates\My\Certificates
         (the user's NTUSER.DAT is loaded temporarily if they are not logged on)
      2. <ProfilePath>\AppData\Roaming\Microsoft\SystemCertificates\My\Certificates

    Each certificate is returned with the same fields as the original script,
    plus ComputerName, UserName and SID. If a user has more than one matching
    certificate, only the most recently issued one (latest NotBefore date) is
    returned for that user.

.PARAMETER PurposeFilter
    Regex matched against IntendedPurpose. Defaults to 'smart card logon'.
    Pass an empty string to match every certificate.

.EXAMPLE
    .\Get-Cert.ps1
.EXAMPLE
    .\Get-Cert.ps1 -PurposeFilter '' | Export-Csv C:\Temp\UserCerts.csv -NoTypeInformation
#>
[CmdletBinding()]
param(
    [string]$PurposeFilter = 'smart card logon'
)

$ErrorActionPreference = 'Stop'
$CertRelPath = 'Software\Microsoft\SystemCertificates\My\Certificates'

# Serialized cert store entries are a series of property records:
#   [UInt32 PropId][UInt32 Reserved][UInt32 Length][Length bytes of data]
# PropId 32 = the encoded certificate, 11 = friendly name, 9 = EKU property override.
function ConvertFrom-CertBlob {
    param([byte[]]$Blob)

    $certBytes = $null; $friendlyName = ''; $ekuBytes = $null
    $i = 0
    while ($i + 12 -le $Blob.Length) {
        $propId = [BitConverter]::ToUInt32($Blob, $i)
        $len    = [int][BitConverter]::ToUInt32($Blob, $i + 8)
        $i += 12
        if ($len -lt 0 -or $i + $len -gt $Blob.Length) { break }

        switch ($propId) {
            32 { $certBytes = New-Object byte[] $len; [Array]::Copy($Blob, $i, $certBytes, 0, $len) }
            11 { $friendlyName = [Text.Encoding]::Unicode.GetString($Blob, $i, $len).TrimEnd([char]0) }
            9  { $ekuBytes = New-Object byte[] $len; [Array]::Copy($Blob, $i, $ekuBytes, 0, $len) }
        }
        $i += $len
    }
    if (-not $certBytes) { return }

    $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($certBytes)

    # Same EKU source Windows uses: the store property if set, otherwise the certificate extension.
    $ekuOids = $null
    if ($ekuBytes) {
        try {
            $asn = [System.Security.Cryptography.AsnEncodedData]::new($ekuBytes)
            $ekuOids = [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($asn, $false).EnhancedKeyUsages
        } catch { $ekuOids = $null }
    }
    if (-not $ekuOids) {
        $ext = $cert.Extensions | Where-Object { $_ -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension] } | Select-Object -First 1
        if ($ext) { $ekuOids = $ext.EnhancedKeyUsages }
    }
    $purposes = @($ekuOids | ForEach-Object { if ($_.FriendlyName) { $_.FriendlyName } else { $_.Value } })

    [pscustomobject]@{
        Thumbprint      = $cert.Thumbprint
        IssuedTo        = $cert.Subject
        IssuedDate      = $cert.NotBefore
        ExpirationDate  = $cert.NotAfter
        FriendlyName    = $friendlyName
        IntendedPurpose = $purposes -join '; '
    }
}

function Get-RegistryCertBlobs {
    param([string]$HiveName)

    $blobs = New-Object System.Collections.Generic.List[byte[]]
    $key = [Microsoft.Win32.Registry]::Users.OpenSubKey("$HiveName\$CertRelPath")
    if (-not $key) { return ,$blobs }
    try {
        foreach ($name in $key.GetSubKeyNames()) {
            $sub = $key.OpenSubKey($name)
            if (-not $sub) { continue }
            try {
                $blob = $sub.GetValue('Blob')
                if ($blob -is [byte[]]) { $blobs.Add($blob) }
            } finally { $sub.Close() }
        }
    } finally { $key.Close() }
    return ,$blobs
}

function Get-FileCertBlobs {
    param([string]$ProfilePath)

    $blobs = New-Object System.Collections.Generic.List[byte[]]
    $dir = Join-Path $ProfilePath 'AppData\Roaming\Microsoft\SystemCertificates\My\Certificates'
    if (Test-Path -LiteralPath $dir) {
        foreach ($file in Get-ChildItem -LiteralPath $dir -File -ErrorAction SilentlyContinue) {
            try { $blobs.Add([IO.File]::ReadAllBytes($file.FullName)) } catch { }
        }
    }
    return ,$blobs
}

# Local and domain accounts (S-1-5-21-*) and Entra ID accounts (S-1-12-1-*); skips system and .bak entries.
$profileListKey = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
$profiles = Get-ChildItem $profileListKey | Where-Object { $_.PSChildName -match '^S-1-(5-21|12-1)-[\d-]+$' } | ForEach-Object {
    [pscustomobject]@{
        SID         = $_.PSChildName
        ProfilePath = (Get-ItemProperty -LiteralPath $_.PSPath).ProfileImagePath
    }
}

$loadedHives = [Microsoft.Win32.Registry]::Users.GetSubKeyNames()
$results = New-Object System.Collections.Generic.List[object]

foreach ($p in $profiles) {
    try {
        $userName = ([Security.Principal.SecurityIdentifier]$p.SID).Translate([Security.Principal.NTAccount]).Value
    } catch {
        $userName = Split-Path $p.ProfilePath -Leaf
    }

    $hiveName = $null
    $weLoadedHive = $false

    if ($loadedHives -contains $p.SID) {
        $hiveName = $p.SID    # User is logged on (or hive already loaded)
    } else {
        $ntuser = Join-Path $p.ProfilePath 'NTUSER.DAT'
        if (Test-Path -LiteralPath $ntuser) {
            $hiveName = "CertScan_$($p.SID)"
            & reg.exe load "HKU\$hiveName" "$ntuser" 2>&1 | Out-Null
            if ($LASTEXITCODE -eq 0) {
                $weLoadedHive = $true
            } else {
                Write-Warning "Could not load registry hive for $userName ($ntuser)"
                $hiveName = $null
            }
        }
    }

    try {
        $blobs = New-Object System.Collections.Generic.List[byte[]]
        if ($hiveName) { $blobs.AddRange((Get-RegistryCertBlobs -HiveName $hiveName)) }
        if ($p.ProfilePath) { $blobs.AddRange((Get-FileCertBlobs -ProfilePath $p.ProfilePath)) }

        $seen = @{}
        foreach ($blob in $blobs) {
            try { $info = ConvertFrom-CertBlob -Blob $blob } catch { continue }
            if (-not $info -or $seen.ContainsKey($info.Thumbprint)) { continue }
            $seen[$info.Thumbprint] = $true

            $results.Add([pscustomobject]@{
                ComputerName    = $env:COMPUTERNAME
                UserName        = $userName
                SID             = $p.SID
                Thumbprint      = $info.Thumbprint
                IssuedTo        = $info.IssuedTo
                ExpirationDate  = $info.ExpirationDate
                FriendlyName    = $info.FriendlyName
                IntendedPurpose = $info.IntendedPurpose
                IssuedDate      = $info.IssuedDate    # used only to pick the newest cert
            })
        }
    } finally {
        if ($weLoadedHive) {
            # Release any lingering handles before unloading the hive.
            [GC]::Collect(); [GC]::WaitForPendingFinalizers()
            $unloaded = $false
            for ($n = 0; $n -lt 5 -and -not $unloaded; $n++) {
                & reg.exe unload "HKU\$hiveName" 2>&1 | Out-Null
                if ($LASTEXITCODE -eq 0) { $unloaded = $true } else { Start-Sleep -Milliseconds 500 }
            }
            if (-not $unloaded) { Write-Warning "Could not unload HKU\$hiveName for $userName" }
        }
    }
}

$matching = if ($PurposeFilter) {
    $results | Where-Object { $_.IntendedPurpose -match $PurposeFilter }
} else {
    $results
}

# Keep only the most recently issued matching cert per user (ties go to the later expiration date).
$matching |
    Group-Object SID |
    ForEach-Object {
        $_.Group |
            Sort-Object -Property @{ Expression = 'IssuedDate'; Descending = $true },
                                  @{ Expression = 'ExpirationDate'; Descending = $true } |
            Select-Object -First 1
    } |
    Select-Object ComputerName, UserName, SID, Thumbprint, IssuedTo, ExpirationDate, FriendlyName, IntendedPurpose
