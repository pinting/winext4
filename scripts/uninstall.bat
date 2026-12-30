@echo off
setlocal EnableExtensions DisableDelayedExpansion

set "SELF_BAT=%~f0"
set "ELEVATED="
if /I "%~1"=="--elevated" set "ELEVATED=1"

net session >nul 2>&1
if errorlevel 1 (
    if defined ELEVATED (
        echo Error: Administrator privileges are required.
        exit /b 1
    )
    echo Requesting Administrator privileges...
    rem the folder can't be removed while this window is in it
    cd /d "%SystemRoot%"
    powershell -NoProfile -Command "$q = [char]34; $p = Start-Process -FilePath $env:ComSpec -ArgumentList ('/c ' + $q + $q + $env:SELF_BAT + $q + ' --elevated' + $q) -Verb RunAs -Wait -PassThru; exit $p.ExitCode"
    exit /b
)

set "ROOT_DIR=%SystemDrive%\opt\volume-drivers"
set "INSTALL_DIR=%ROOT_DIR%\winext4"
set "BIN_DIR=%INSTALL_DIR%\bin"
rem A prompt that is in the folder ends up in C:\opt, as the folder couldn't be removed otherwise.
set "LEAVE=ver"
call set "REST=%%CD:%INSTALL_DIR%=%%"
if not "%REST%"=="%CD%" set "LEAVE=cd /d %SystemDrive%\opt"
cd /d "%SystemRoot%"

call :uninstall
set "RC=%errorlevel%"
rem otherwise the window opened by UAC would close at the end
if defined ELEVATED pause
if not "%RC%"=="0" exit /b 1
if /I not "%~f0"=="%INSTALL_DIR%\uninstall.bat" (
    if exist "%INSTALL_DIR%\uninstall.bat" del /F /Q "%INSTALL_DIR%\uninstall.bat" >nul 2>&1
    rmdir "%INSTALL_DIR%" >nul 2>&1
    rmdir "%ROOT_DIR%" >nul 2>&1
    exit /b 0
)
rem The installed copy deletes itself. The goto ends the batch file, and the rest of the line has
rem already been read.
(goto) 2>nul & %LEAVE% >nul & del /F /Q "%~f0" & rmdir "%INSTALL_DIR%" >nul 2>&1 & rmdir "%ROOT_DIR%" >nul 2>&1 & ver >nul

:uninstall
echo Uninstalling WinExt4 driver...
if exist "%INSTALL_DIR%\winext4.inf" (
    rem Don't put quotes around the path. InstallHinfSection would then do nothing, without giving
    rem an error.
    rundll32.exe setupapi.dll,InstallHinfSection DefaultUninstall.NTamd64 128 %INSTALL_DIR%\winext4.inf
) else (
    sc delete winext4 >nul 2>&1
)

echo Removing installed WinExt4 files from %INSTALL_DIR%...
del /F /Q "%BIN_DIR%\mkext4.exe" "%INSTALL_DIR%\winext4.sys" "%INSTALL_DIR%\winext4.inf" >nul 2>&1
rem this only removes it if it's empty
rmdir "%BIN_DIR%" >nul 2>&1

echo Checking system PATH...
powershell -NoProfile -Command ^
    "$ErrorActionPreference = 'Stop'; $dir = $env:BIN_DIR;" ^
    "$key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true);" ^
    "$cur = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames'); if (-not $cur) { throw 'the system PATH is empty' };" ^
    "$parts = @($cur -split ';' | Where-Object { $_ -ne '' });" ^
    "$new = @($parts | Where-Object { $_.TrimEnd('\') -ine $dir });" ^
    "if (Compare-Object $parts $new) { $key.SetValue('Path', ($new -join ';'), 'ExpandString'); [Environment]::SetEnvironmentVariable('VolumeDriversPath', $null, 'Machine'); Write-Host 'Changed the system PATH.' }"

echo WinExt4 uninstallation complete. Restart Windows to unload winext4.sys.
exit /b 0
