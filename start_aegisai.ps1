# AegisAI One-Click Local Launcher (Windows PowerShell)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "=== Starting AegisAI ===" -ForegroundColor Cyan

# 1. Check MongoDB service
$mongoSvc = Get-Service -Name "MongoDB" -ErrorAction SilentlyContinue
if ($mongoSvc -and $mongoSvc.Status -ne "Running") {
    Write-Host "Starting MongoDB service..." -ForegroundColor Yellow
    Start-Service -Name "MongoDB"
} elseif ($mongoSvc) {
    Write-Host "MongoDB service is Running." -ForegroundColor Green
} else {
    Write-Host "MongoDB Windows service not found (assuming Atlas or custom URI in .env)." -ForegroundColor Yellow
}

# 2. Launch FastAPI backend in new PowerShell window
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$root\backend'; .\.venv\Scripts\uvicorn.exe app.main:app --reload --host 127.0.0.1 --port 8000"

# 3. Launch React frontend in new PowerShell window
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$root\frontend'; npm run dev"

Write-Host "Backend API Docs: http://127.0.0.1:8000/docs" -ForegroundColor Green
Write-Host "AegisAI Dashboard: http://127.0.0.1:5173" -ForegroundColor Green
