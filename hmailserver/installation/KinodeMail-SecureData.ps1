# Set exact access rules without deleting existing Kinode Mail state. A directory
# pre-created with broad permissions must not be trusted for the admin hash/key.
param(
    [Parameter(Mandatory = $true)][string]$PrivateDir,
    [Parameter(Mandatory = $true)][string]$PublicDir
)
$ErrorActionPreference = 'Stop'
$system = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
$administrators = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
$serviceSid = (New-Object System.Security.Principal.NTAccount('NT SERVICE', 'KinodeMail')).Translate([System.Security.Principal.SecurityIdentifier])
$users = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')

function Set-ExactAcl([string]$Path, [bool]$Public) {
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing a reparse point in Kinode Mail state: $Path"
    }
    $acl = Get-Acl -LiteralPath $Path
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @($acl.Access)) { $null = $acl.RemoveAccessRuleSpecific($rule) }
    $acl.SetOwner($administrators)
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
    Set-Acl -LiteralPath $Path -AclObject $acl
    if ($item.PSIsContainer) {
        foreach ($child in Get-ChildItem -LiteralPath $Path -Force) {
            Set-ExactAcl $child.FullName $Public
        }
    }
}

foreach ($directory in @($PrivateDir, $PublicDir)) {
    if (-not (Test-Path -LiteralPath $directory)) {
        New-Item -ItemType Directory -Path $directory -Force | Out-Null
    }
}
Set-ExactAcl $PrivateDir $false
Set-ExactAcl $PublicDir $true
