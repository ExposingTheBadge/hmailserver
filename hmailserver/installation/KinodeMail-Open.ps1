# Start Menu launcher. Reads only a public port hint; secrets stay in KinodeMail\config.json.
$ErrorActionPreference = 'Stop'
$port = 8080
$launchFile = Join-Path $env:ProgramData 'KinodeMailPublic\launch.json'
$configured = Test-Path -LiteralPath $launchFile
if ($configured) {
    try {
        $hint = Get-Content -LiteralPath $launchFile -Raw | ConvertFrom-Json
        $candidate = [int]$hint.port
        if ($candidate -ge 1 -and $candidate -le 65535) { $port = $candidate }
    } catch {
        $configured = $false
    }
}
$path = if ($configured) { '/' } else { '/setup' }
Start-Process "http://127.0.0.1:$port$path"
