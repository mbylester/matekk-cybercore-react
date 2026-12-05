<#
.SYNOPSIS
    Starts Keycloak (8081), FastAPI backend (8000), and Vite frontend (5173) in separate windows.
#>
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "Starting Keycloak (8081)..." -ForegroundColor Cyan
Start-Process -FilePath "cmd.exe" -ArgumentList "/k", "cd /d `"$root\keycloak\keycloak-26.3.3`" && .\bin\kc.bat start-dev --http-port=8081 --import-realm"

Write-Host "Starting FastAPI backend (0.0.0.0:8000)..." -ForegroundColor Cyan
Start-Process -FilePath "powershell.exe" -ArgumentList "-NoExit", "-Command", "Set-Location `"$root`"; & `".\.venv\Scripts\python.exe`" -m uvicorn app.main:app --app-dir backend --host 0.0.0.0 --port 8000"

Write-Host "Starting Vite frontend (127.0.0.1:5173)..." -ForegroundColor Cyan
Start-Process -FilePath "powershell.exe" -ArgumentList "-NoExit", "-Command", "Set-Location `"$root\frontend`"; npm run dev -- --host 127.0.0.1 --port 5173"

Write-Host "CyberCore stack launching: http://localhost:5173 (API :8000, Keycloak :8081)" -ForegroundColor Green
