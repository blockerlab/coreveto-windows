@echo off
setlocal
rem Local developer VM launcher for CoreVeto Windows test builds.
set "SCRIPT_DIR=%~dp0"
set "PS_SCRIPT=%SCRIPT_DIR%install-local-vm.ps1"

if not exist "%PS_SCRIPT%" (
    echo ERROR: Could not find "%PS_SCRIPT%".
    pause
    exit /b 1
)

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges to install CoreVeto for Windows...
    powershell -NoProfile -Command "$p = Start-Process -FilePath 'powershell.exe' -Verb RunAs -Wait -PassThru -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'RemoteSigned', '-File', $env:PS_SCRIPT); exit $p.ExitCode"
    set "RC=%errorlevel%"
    if %RC% neq 0 (
        echo.
        echo CoreVeto installation exited with code %RC%.
        pause
    )
    exit /b %RC%
)

powershell -NoProfile -ExecutionPolicy RemoteSigned -File "%PS_SCRIPT%"
set "RC=%errorlevel%"
if %RC% neq 0 (
    echo.
    echo CoreVeto installation exited with code %RC%.
    pause
)
exit /b %RC%
