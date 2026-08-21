@echo off
title CAN-IDS Phone Bridge Launcher
color 0B
cls
echo.
echo  ================================================================
echo   CyberTruck CAN-IDS - Phone Bridge Launcher
echo  ================================================================
echo.

REM ── Request Admin (needed for Firewall rule) ────────────────────────
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo  [INFO] Requesting administrator privileges for Firewall rule...
    powershell -Command "Start-Process '%~f0' -Verb RunAs"
    exit /b
)

REM ── Check for Node.js ──────────────────────────────────────────────
where node >nul 2>&1
if %errorlevel% neq 0 (
    echo  [ERROR] Node.js is NOT installed!
    echo.
    echo  Please download and install Node.js from:
    echo  https://nodejs.org/en/download
    echo.
    pause
    exit /b 1
)

echo  [OK] Node.js found:
node --version
echo.

REM ── Check for ws dependency ────────────────────────────────────────
if not exist "%~dp0node_modules\ws" (
    echo  [INFO] Installing ws dependency...
    cd /d "%~dp0"
    call npm install ws
    echo.
)

REM ── Open Windows Firewall port 8765 ────────────────────────────────
echo  [INFO] Opening Windows Firewall port 8765 for phone connections...
netsh advfirewall firewall show rule name="CAN-IDS Phone Bridge" >nul 2>&1
if %errorlevel% neq 0 (
    netsh advfirewall firewall add rule name="CAN-IDS Phone Bridge" dir=in action=allow protocol=TCP localport=8765 >nul 2>&1
    if %errorlevel% equ 0 (
        echo  [OK] Firewall rule added - port 8765 is now open!
    ) else (
        echo  [WARN] Could not add firewall rule automatically.
        echo         You may need to allow Node.js through Windows Firewall manually.
    )
) else (
    echo  [OK] Firewall rule already exists.
)
echo.

REM ── Get PC WiFi IP ──────────────────────────────────────────────────
for /f "tokens=2 delims=:" %%a in ('ipconfig ^| findstr /i "IPv4" ^| findstr /v "169.254"') do (
    set WIFI_IP=%%a
    goto :gotip
)
:gotip
set WIFI_IP=%WIFI_IP: =%

REM ── Check for ADB ──────────────────────────────────────────────────
where adb >nul 2>&1
if %errorlevel% neq 0 (
    echo  [WARN] ADB not found in PATH. USB mode not available.
    echo         (WiFi mode will still work without ADB)
    echo.
) else (
    echo  [OK] ADB found. Setting up USB port-forward...
    adb forward tcp:8765 tcp:8765 >nul 2>&1
    if %errorlevel% equ 0 (
        echo  [OK] ADB port-forward active! (USB mode ready)
    ) else (
        echo  [INFO] No phone via USB yet - WiFi mode will be used.
    )
    echo.
)

REM ── Display connection info ─────────────────────────────────────────
echo  ================================================================
echo.
echo   ** OPEN THIS URL ON YOUR PHONE **
echo.
echo     WiFi (EASIEST):   http://%WIFI_IP%:8765
echo     USB (if ADB):     http://localhost:8765
echo.
echo   Make sure your phone is on the SAME WiFi network as this PC!
echo.
echo   Press Ctrl+C to stop the bridge
echo  ================================================================
echo.

cd /d "%~dp0"
node phone-bridge.js

echo.
echo  Bridge stopped. Press any key to exit.
pause >nul
