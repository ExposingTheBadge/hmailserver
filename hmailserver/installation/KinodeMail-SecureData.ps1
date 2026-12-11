# Set exact access rules without deleting existing Kinode Mail state. A directory
# pre-created with broad permissions must not be trusted for the admin hash/key.
param(
    [Parameter(Mandatory = $true)][string]$PrivateDir,
    [Parameter(Mandatory = $true)][string]$PublicDir,
    [string]$ErrorLog
)
$ErrorActionPreference = 'Stop'
trap {
    if ($ErrorLog) {
        try { [IO.File]::WriteAllText($ErrorLog, ($_ | Out-String)) } catch { }
    }
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Kinode Mail data ACL setup requires an elevated administrator.'
}
$system = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
$administrators = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
$serviceSid = (New-Object System.Security.Principal.NTAccount('NT SERVICE', 'KinodeMail')).Translate([System.Security.Principal.SecurityIdentifier])
$users = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')

function Set-ExactAcl([string]$Path, [bool]$Public) {
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing a reparse point in Kinode Mail state: $Path"
    }
    # Keep the parent traversable while tightening existing children.
    if ($item.PSIsContainer) {
        foreach ($child in Get-ChildItem -LiteralPath $Path -Force) {
            Set-ExactAcl $child.FullName $Public
        }
    }
    $acl = if ($item.PSIsContainer) {
        [IO.Directory]::GetAccessControl($Path)
    } else {
        [IO.File]::GetAccessControl($Path)
    }
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        $null = $acl.RemoveAccessRuleSpecific($rule)
    }
    # An elevated installer may take ownership as its own account. Setting the
    # owner to the Administrators group fails on Windows unless that SID is
    # marked owner-capable in the current token.
    $acl.SetOwner($identity.User)
    if ($item.PSIsContainer) {
        $inheritance = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
        $propagation = [Security.AccessControl.PropagationFlags]::None
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($system, 'FullControl', $inheritance, $propagation, 'Allow')))
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($administrators, 'FullControl', $inheritance, $propagation, 'Allow')))
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($serviceSid, 'Modify', $inheritance, $propagation, 'Allow')))
        if ($Public) {
            $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($users, 'ReadAndExecute', $inheritance, $propagation, 'Allow')))
        }
    } else {
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($system, 'FullControl', 'Allow')))
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($administrators, 'FullControl', 'Allow')))
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($serviceSid, 'Modify', 'Allow')))
        if ($Public) {
            $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($users, 'ReadAndExecute', 'Allow')))
        }
    }
    if ($item.PSIsContainer) {
        [IO.Directory]::SetAccessControl($Path, $acl)
    } else {
        [IO.File]::SetAccessControl($Path, $acl)
    }
}

foreach ($directory in @($PrivateDir, $PublicDir)) {
    if (-not (Test-Path -LiteralPath $directory)) {
        New-Item -ItemType Directory -Path $directory -Force | Out-Null
    }
}
Set-ExactAcl $PrivateDir $false
Set-ExactAcl $PublicDir $true
