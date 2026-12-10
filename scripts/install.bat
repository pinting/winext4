@echo off
setlocal EnableExtensions

set "SELF_BAT=%~f0"
net session >nul 2>&1
if errorlevel 1 (
    if /I "%~1"=="--elevated" (
        echo Error: Administrator privileges are required.
        exit /b 1
    )
    echo Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath $env:ComSpec -ArgumentList '/c', ('\"' + $env:SELF_BAT + '\" --elevated') -Verb RunAs -Wait"
    exit /b %errorlevel%
)

set "SRC_DIR=%~dp0"
set "INSTALL_DIR=%SystemDrive%\opt\bin"

for %%F in (winext4.sys winext4.inf uninstall.bat) do (
    if not exist "%SRC_DIR%%%F" (
        echo Error: missing "%SRC_DIR%%%F"
        exit /b 1
    )
)

echo Installing WinExt4 files to %INSTALL_DIR%...
if not exist "%INSTALL_DIR%" mkdir "%INSTALL_DIR%"

if /I not "%SRC_DIR%"=="%INSTALL_DIR%\" (
    copy /Y "%SRC_DIR%winext4.sys" "%INSTALL_DIR%\winext4.sys" >nul || exit /b 1
    copy /Y "%SRC_DIR%winext4.inf" "%INSTALL_DIR%\winext4.inf" >nul || exit /b 1
)
copy /Y "%SRC_DIR%uninstall.bat" "%INSTALL_DIR%\uninstall-winext4.bat" >nul || exit /b 1

echo Installing WinExt4 driver via INF...
rem (no quotes around the path: with them InstallHinfSection does nothing, and says so nowhere)
rundll32.exe setupapi.dll,InstallHinfSection DefaultInstall.NTamd64 128 %INSTALL_DIR%\winext4.inf

sc query winext4 >nul 2>&1
if errorlevel 1 (
    echo Error: installing winext4.inf did not register the winext4 service.
    exit /b 1
)
fc /b "%INSTALL_DIR%\winext4.sys" "%SystemRoot%\System32\drivers\winext4.sys" >nul 2>&1
if errorlevel 1 (
    echo Error: installing winext4.inf did not copy winext4.sys.
    exit /b 1
)

echo Checking system PATH...
powershell -NoProfile -Command ^
    "$dir = $env:INSTALL_DIR.TrimEnd('\');" ^
    "$cur = [Environment]::GetEnvironmentVariable('Path', 'Machine');" ^
    "$parts = @(); if ($cur) { $parts = $cur -split ';' | Where-Object { $_ -ne '' } };" ^
    "$exists = $false; foreach ($p in $parts) { if ($p.TrimEnd('\') -ieq $dir) { $exists = $true; break } };" ^
    "if (-not $exists) { [Environment]::SetEnvironmentVariable('Path', (($parts + $dir) -join ';'), 'Machine'); Write-Host ('Added ' + $dir + ' to system PATH.') } else { Write-Host ($dir + ' is already in system PATH.') }"
if errorlevel 1 exit /b 1

echo WinExt4 installation complete. Restart Windows so the boot-start driver initializes cleanly.
echo Uninstaller saved to %INSTALL_DIR%\uninstall-winext4.bat
endlocal
exit /b 0
