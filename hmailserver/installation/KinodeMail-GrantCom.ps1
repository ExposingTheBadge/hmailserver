# Grant the bundled service local activation of hMailServer's COM server.
# Preserve any application-specific launch ACL, or start from this machine's
# default launch ACL. Do not change machine-wide DCOM permissions.
param([string]$ErrorLog, [switch]$SelfTest)
$ErrorActionPreference = 'Stop'
trap {
    if ($ErrorLog) {
        try { [IO.File]::WriteAllText($ErrorLog, ($_ | Out-String)) } catch { }
    }
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}

function Add-LocalLaunchAce([byte[]]$Binary, [Security.Principal.SecurityIdentifier]$ServiceSid) {
    if ($null -eq $Binary) {
        # Documented COM default when there is no machine or AppID override.
        $fallback = 'O:SYG:SYD:(A;;0x1f;;;BA)(A;;0x1f;;;SY)(A;;0x1f;;;IU)'
        $descriptor = New-Object Security.AccessControl.RawSecurityDescriptor($fallback)
    } else {
        $descriptor = New-Object Security.AccessControl.RawSecurityDescriptor($Binary, 0)
    }
    $acl = $descriptor.DiscretionaryAcl
    if ($null -eq $acl) { throw 'hMailServer launch permissions have no DACL; refusing to replace them.' }

    # COM forbids mixing old 0x1-only ACEs with new granular ACEs.
    # Upgrade an old-format ACL without changing its effective rights.
    $old = $false
    for ($i = 0; $i -lt $acl.Count; $i++) {
        $ace = $acl[$i]
        if ($ace -is [Security.AccessControl.QualifiedAce] -and $ace.AccessMask -eq 1) { $old = $true }
    }
    if ($old) {
        for ($i = 0; $i -lt $acl.Count; $i++) {
            $ace = $acl[$i]
            if ($ace -isnot [Security.AccessControl.QualifiedAce] -or $ace.AccessMask -ne 1) {
                throw 'hMailServer launch permissions mix old and new COM access masks.'
            }
            $ace.AccessMask = 31
        }
    }

    $localRights = 1 -bor 2 -bor 8 # execute, local launch, local activation
    $found = $false
    for ($i = 0; $i -lt $acl.Count; $i++) {
        $ace = $acl[$i]
        if ($ace -isnot [Security.AccessControl.QualifiedAce] -or
            $ace.SecurityIdentifier -ne $ServiceSid) { continue }
        if ($ace.AceQualifier -eq [Security.AccessControl.AceQualifier]::AccessDenied) {
            throw 'An existing hMailServer launch rule denies the KinodeMail service.'
        }
        if ($ace.AceQualifier -eq [Security.AccessControl.AceQualifier]::AccessAllowed) {
            $ace.AccessMask = $ace.AccessMask -bor $localRights
            $found = $true
            break
        }
    }
    if (-not $found) {
        $ace = New-Object Security.AccessControl.CommonAce(
            [Security.AccessControl.AceFlags]::None,
            [Security.AccessControl.AceQualifier]::AccessAllowed,
            $localRights, $ServiceSid, $false, $null)
        $acl.InsertAce($acl.Count, $ace)
    }
    $out = New-Object byte[] ($descriptor.BinaryLength)
    $descriptor.GetBinaryForm($out, 0)
    return ,$out
}

$hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
    [Microsoft.Win32.RegistryHive]::LocalMachine,
    [Microsoft.Win32.RegistryView]::Registry64)
if ($SelfTest) {
    try {
        $ole = $hklm.OpenSubKey('SOFTWARE\Microsoft\Ole', $false)
        if ($null -eq $ole) { throw 'Windows DCOM defaults are unavailable.' }
        try { $sample = $ole.GetValue('DefaultLaunchPermission') }
        finally { $ole.Close() }
        if ($null -ne $sample -and $sample -isnot [byte[]]) {
            throw 'The machine DCOM launch default is not a security descriptor.'
        }
        $testSid = New-Object Security.Principal.SecurityIdentifier('S-1-5-80-1-2-3-4-5')
        $first = Add-LocalLaunchAce $sample $testSid
        $second = Add-LocalLaunchAce $first $testSid
        if (-not [Linq.Enumerable]::SequenceEqual([byte[]]$first, [byte[]]$second)) {
            throw 'The COM ACL merge is not idempotent.'
        }
        $descriptor = New-Object Security.AccessControl.RawSecurityDescriptor($first, 0)
        $matches = @($descriptor.DiscretionaryAcl | Where-Object {
            $_ -is [Security.AccessControl.QualifiedAce] -and
            $_.SecurityIdentifier -eq $testSid -and
            $_.AceQualifier -eq [Security.AccessControl.AceQualifier]::AccessAllowed
        })
        if ($matches.Count -ne 1 -or $matches[0].AccessMask -ne 11) {
            throw 'The COM ACL merge did not grant exactly one local-only service ACE.'
        }
        'COM launch ACL merge passed'
        exit 0
    } finally { $hklm.Close() }
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Kinode Mail COM setup requires an elevated administrator.'
}

$appId = '{5EDEC473-39E0-43F6-A234-1947071721C8}'
$classId = '{D6567EF8-0A6C-48E7-9288-A2463123C2F3}'
$sid = (New-Object Security.Principal.NTAccount('NT SERVICE', 'KinodeMail')).Translate([Security.Principal.SecurityIdentifier])
try {
    $class = $hklm.OpenSubKey("SOFTWARE\Classes\CLSID\$classId", $false)
    if ($null -eq $class) { throw 'hMailServer COM class is not registered in the 64-bit registry.' }
    try {
        if ([string]$class.GetValue('AppID') -ine $appId) {
            throw 'The hMailServer COM class has an unexpected AppID.'
        }
    } finally { $class.Close() }

    $app = $hklm.OpenSubKey("SOFTWARE\Classes\AppID\$appId", $true)
    if ($null -eq $app) { throw 'hMailServer COM AppID is not registered.' }
    try {
        $binary = $app.GetValue('LaunchPermission')
        if ($null -eq $binary) {
            $ole = $hklm.OpenSubKey('SOFTWARE\Microsoft\Ole', $false)
            if ($null -eq $ole) { throw 'Windows DCOM defaults are unavailable.' }
            try { $binary = $ole.GetValue('DefaultLaunchPermission') }
            finally { $ole.Close() }
        }
        if ($null -ne $binary -and $binary -isnot [byte[]]) {
            throw 'hMailServer launch permissions are not a security descriptor.'
        }
        $out = Add-LocalLaunchAce $binary $sid
        $app.SetValue('LaunchPermission', $out, [Microsoft.Win32.RegistryValueKind]::Binary)
    } finally { $app.Close() }
} finally { $hklm.Close() }
