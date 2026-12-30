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

set "INSTALL_DIR=%SystemDrive%\opt\bin"

echo Uninstalling WinExt4 driver...
if exist "%INSTALL_DIR%\winext4.inf" (
    rem Don't put quotes around the path. InstallHinfSection would then do nothing, without giving
    rem an error.
    rundll32.exe setupapi.dll,InstallHinfSection DefaultUninstall.NTamd64 128 %INSTALL_DIR%\winext4.inf
) else (
    sc delete winext4 >nul 2>&1
)

echo Removing installed WinExt4 files from %INSTALL_DIR%...
for %%F in (winext4.sys winext4.inf mkext4.exe) do (
    if exist "%INSTALL_DIR%\%%F" del /F /Q "%INSTALL_DIR%\%%F" >nul 2>&1
)

echo Checking system PATH cleanup...
powershell -NoProfile -Command ^
    "$dir = $env:INSTALL_DIR.TrimEnd('\');" ^
    "$other = @(Get-ChildItem -Path $dir -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin 'uninstall-winluks.bat', 'uninstall-winext4.bat', 'uninstall-winbtrfs.bat', 'uninstall-volume-drivers.bat' });" ^
    "if ($other.Count -eq 0) {" ^
    "  $cur = [Environment]::GetEnvironmentVariable('Path', 'Machine');" ^
    "  if ($cur) { $parts = $cur -split ';' | Where-Object { $_ -ne '' };" ^
    "    $kept = @($parts | Where-Object { $_.TrimEnd('\') -ine $dir });" ^
    "    if ($kept.Count -ne $parts.Count) { [Environment]::SetEnvironmentVariable('Path', ($kept -join ';'), 'Machine'); Write-Host ('Removed ' + $dir + ' from system PATH.') } }" ^
    "} else { Write-Host ('Kept ' + $dir + ' in PATH (other tools still installed).') }"

echo WinExt4 uninstallation complete. Restart Windows to unload winext4.sys.
if /I not "%~f0"=="%INSTALL_DIR%\uninstall-winext4.bat" (
    if exist "%INSTALL_DIR%\uninstall-winext4.bat" del /F /Q "%INSTALL_DIR%\uninstall-winext4.bat" >nul 2>&1
    exit /b 0
)
rem The installed copy deletes itself. The goto ends the batch file, and the rest of the line has
rem already been read.
(goto) 2>nul & del /F /Q "%~f0" & ver >nul
