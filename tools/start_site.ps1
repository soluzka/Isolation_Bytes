$ErrorActionPreference = 'Continue'
$root = 'D:\Isolation_Bytes-security-v2'
$logDir = Join-Path $env:LOCALAPPDATA 'IsolationBytes\logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$log = Join-Path $logDir 'startup.log'
$cf = Join-Path $env:LOCALAPPDATA 'IsolationBytes\cloudflared\cloudflared.exe'
$py = Join-Path $root '.venv\Scripts\python.exe'

Add-Content $log "$(Get-Date -Format s) start_site.ps1 starting"

# Start the fixed Cloudflare tunnel first, so the tunnel is ready while Flask starts.
$tunnel = Get-CimInstance Win32_Process -Filter "Name='cloudflared.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -match 'tunnel run isolation-bytes' }
if (-not $tunnel) {
    if (Test-Path $cf) {
        Start-Process -FilePath $cf -ArgumentList 'tunnel', 'run', 'isolation-bytes' -WindowStyle Hidden -RedirectStandardOutput (Join-Path $logDir 'tunnel.log') -RedirectStandardError (Join-Path $logDir 'tunnel.err.log')
        Add-Content $log "$(Get-Date -Format s) started cloudflared tunnel isolation-bytes"
    } else {
        Add-Content $log "$(Get-Date -Format s) ERROR cloudflared not found at $cf"
    }
} else {
    Add-Content $log "$(Get-Date -Format s) tunnel already running"
}

# Wait up to 2 minutes for drive D: and the virtual env.
for ($i = 0; $i -lt 24; $i++) {
    if (Test-Path $py) { break }
    Start-Sleep -Seconds 5
}

# Start the Flask server only when port 8000 is free.
$listening = Get-NetTCPConnection -LocalPort 8000 -State Listen -ErrorAction SilentlyContinue
if (-not $listening) {
    if (Test-Path $py) {
        $env:BEHIND_PROXY = '1'
        $env:PROXY_PORT = '8000'
        Start-Process -FilePath $py -ArgumentList '-m', 'waitress', '--listen=127.0.0.1:8000', '--threads=8', 'wsgi:application' -WorkingDirectory $root -WindowStyle Hidden -RedirectStandardOutput (Join-Path $logDir 'flask.log') -RedirectStandardError (Join-Path $logDir 'flask.err.log')
        Add-Content $log "$(Get-Date -Format s) started Flask on 127.0.0.1:8000"
    } else {
        Add-Content $log "$(Get-Date -Format s) ERROR python not found at $py"
    }
} else {
    Add-Content $log "$(Get-Date -Format s) port 8000 already in use, Flask not started again"
}

