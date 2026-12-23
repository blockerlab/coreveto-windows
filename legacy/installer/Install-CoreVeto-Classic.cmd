@echo off
REM CoreVeto Classic — Portable XP SP3 / Vista / 7 / 8 / 8.1 Installer
REM Right-click and choose "Run as administrator" on Vista/7/8/8.1 (run as Admin on XP).
setlocal
set "APP_DIR=%~dp0"
echo [1/3] Installing bundled Mozilla Root CAs and enabling TLS 1.2 registry keys (Win 7/8)...
"%APP_DIR%CoreVetoClassic.exe" --install-legacy-prereqs
echo [2/3] Installing and starting CoreVeto Protection Service...
"%APP_DIR%CoreVetoClassic.exe" --install-service
echo [3/3] Launching CoreVeto Classic...
start "" "%APP_DIR%CoreVetoClassic.exe"
echo Done!
endlocal
