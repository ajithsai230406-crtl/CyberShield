@echo off
title CyberShield FastAPI Backend
cd /d E:\CyberShield\backend
set PYTHONPATH=E:\CyberShield\.venv\Lib\site-packages;E:\CyberShield\backend

echo ============================================================
echo   CyberShield FastAPI + OpenRouter (Nemotron 3.5 Super VL)
echo ============================================================
for /f "tokens=2 delims=:" %%a in ('ipconfig ^| findstr /i "IPv4"') do (
    echo   PC Wi-Fi / Hotspot LAN URL : http:%%a:8000
)
echo   USB ADB Reverse URL        : http://127.0.0.1:8000
echo ============================================================
echo.

where adb >nul 2>nul
if %errorlevel%==0 (
    adb reverse tcp:8000 tcp:8000 >nul 2>nul
)

"C:\Program Files\Python312\python.exe" -m uvicorn app.main:app --host 0.0.0.0 --port 8000
pause
