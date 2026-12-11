# Installer readiness check. The first-run page is opened only after this succeeds.
$ErrorActionPreference = 'Stop'
$url = 'http://127.0.0.1:8080/health'
$deadline = (Get-Date).AddSeconds(45)
while ((Get-Date) -lt $deadline) {
    try {
        $response = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 2
        if ($response.StatusCode -eq 200) {
            $status = $response.Content | ConvertFrom-Json
            if ($status.ok -eq $true -and $status.phase -eq 'setup') { exit 0 }
        }
    } catch {
        # The service may still be starting; retry until the deadline.
    }
    Start-Sleep -Milliseconds 500
}
Write-Error 'Kinode Mail did not become ready on 127.0.0.1:8080. Check whether another app uses port 8080 and inspect the KinodeMail service log.'
exit 1
