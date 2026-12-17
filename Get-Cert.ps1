Get-ChildItem Cert:\CurrentUser\My |
Select-Object `
    Thumbprint,
    @{N="IssuedTo";E={$_.Subject}},
    @{N="ExpirationDate";E={$_.NotAfter}},
    FriendlyName,
    @{N="IntendedPurpose";E={
        ($_.EnhancedKeyUsageList |
        Select-Object -ExpandProperty FriendlyName) -join "; "
    }} | where{$_.intendedPurpose -match "smart"}
