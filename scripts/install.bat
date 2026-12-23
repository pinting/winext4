@echo off
setlocal EnableExtensions DisableDelayedExpansion

set "SELF_BAT=%~f0"
set "SELF_ARGS="
set "SRC_DIR=%~dp0"
set "ELEVATED="
set "LINUX_UID="
:next_arg
if "%~1"=="" goto args_done
if /I "%~1"=="--elevated" (
    set "ELEVATED=1"
) else if /I "%~1"=="--uid" (
    set "LINUX_UID=%~2"
    set "SELF_ARGS= --uid %~2"
    shift
) else (
    echo Usage: install.bat [--uid N]
    echo   --uid N   the Linux user and group that own the files created on ext4 ^(asked for if left out^)
    exit /b 1
)
shift
goto next_arg
:args_done

net session >nul 2>&1
if errorlevel 1 (
    if defined ELEVATED (
        echo Error: Administrator privileges are required.
        exit /b 1
    )
    echo Requesting Administrator privileges...
    powershell -NoProfile -Command "$q = [char]34; $p = Start-Process -FilePath $env:ComSpec -ArgumentList ('/c ' + $q + $q + $env:SELF_BAT + $q + ' --elevated' + $env:SELF_ARGS + $q) -Verb RunAs -Wait -PassThru; exit $p.ExitCode"
    exit /b
)

call :install
set "RC=%errorlevel%"
rem the window that UAC opened closes at the end
if defined ELEVATED pause
exit /b %RC%

:install
set "INSTALL_DIR=%SystemDrive%\opt\bin"
set "PARAMS=HKLM\SYSTEM\CurrentControlSet\Services\winext4\Parameters"

for %%F in (winext4.sys winext4.inf uninstall.bat) do (
    if not exist "%SRC_DIR%%%F" (
        echo Error: missing "%SRC_DIR%%%F"
        exit /b 1
    )
)

rem uninstalled, but still running: what is installed now would go with the old service
sc config winext4 start= system >nul 2>&1
if errorlevel 1072 if not errorlevel 1073 (
    echo Error: WinExt4 was uninstalled, but is only removed at the next restart.
    echo Restart Windows, then run install.bat again.
    exit /b 1
)

set "DEFAULT_UID=0"
for /f "tokens=3" %%V in ('reg query "%PARAMS%" /v DefaultUid 2^>nul ^| findstr /C:"DefaultUid"') do set /a "DEFAULT_UID=%%V"
if "%DEFAULT_UID%"=="0" set "DEFAULT_UID=1000"
call :ask_uid %DEFAULT_UID% ext4 || exit /b 1
call :test_signing || exit /b 1

echo Installing WinExt4 files to %INSTALL_DIR%...
if not exist "%INSTALL_DIR%" mkdir "%INSTALL_DIR%"
call :lock_dir "%INSTALL_DIR%" || exit /b 1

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

reg add "%PARAMS%" /v DefaultUid /t REG_DWORD /d %LINUX_UID% /f >nul || exit /b 1
reg add "%PARAMS%" /v DefaultGid /t REG_DWORD /d %LINUX_UID% /f >nul || exit /b 1

echo Checking system PATH...
powershell -NoProfile -Command ^
    "$dir = $env:INSTALL_DIR.TrimEnd('\');" ^
    "$cur = [Environment]::GetEnvironmentVariable('Path', 'Machine');" ^
    "$parts = @(); if ($cur) { $parts = $cur -split ';' | Where-Object { $_ -ne '' } };" ^
    "$exists = $false; foreach ($p in $parts) { if ($p.TrimEnd('\') -ieq $dir) { $exists = $true; break } };" ^
    "if (-not $exists) { [Environment]::SetEnvironmentVariable('Path', (($parts + $dir) -join ';'), 'Machine'); Write-Host ('Added ' + $dir + ' to system PATH.') } else { Write-Host ($dir + ' is already in system PATH.') }"
if errorlevel 1 exit /b 1

call :check_hibernation "ext4 volumes are read-only"
echo WinExt4 installation complete. Restart Windows to start the driver.
echo Uninstaller saved to %INSTALL_DIR%\uninstall-winext4.bat
exit /b 0

rem Asks for LINUX_UID; %1 is what Enter means.
:ask_uid
if not defined LINUX_UID (
    echo Files created on %~2 will belong to a Linux user ^(their permissions are 644, directories' 755^).
    set /p "LINUX_UID=Linux user id [%~1]: "
)
if not defined LINUX_UID set "LINUX_UID=%~1"
set LINUX_UID | findstr /R /X /C:"LINUX_UID=0" /C:"LINUX_UID=[1-9][0-9]*" >nul
if errorlevel 1 (
    echo Error: not a Linux user id.
    exit /b 1
)
exit /b 0

rem Only administrators may change what is in %1, which elevated programs run (the INF,
rem the uninstaller): a folder made in C:\ lets every user write in it, and rename it with its
rem parent. Its parent keeps what it gives its other folders, but not the right to rename them.
:lock_dir
for %%P in ("%~1\..") do set "LOCK_PARENT=%%~fP"
set "LOCK_DIR=%~1"
powershell -NoProfile -Command ^
    "$d = $env:LOCK_DIR; $p = $env:LOCK_PARENT; $sid = [Security.Principal.SecurityIdentifier];" ^
    "$ok = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464');" ^
    "try { $ok += @(Get-LocalGroupMember -SID S-1-5-32-544 -ErrorAction Stop | ForEach-Object { $_.SID.Value }) } catch { };" ^
    "foreach ($f in $p, $d) { if ((Get-Item -LiteralPath $f -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { Write-Host ('Error: ' + $f + ' is a link, not a folder.'); exit 1 } };" ^
    "$bad = @(Get-ChildItem -LiteralPath $d -Recurse -Force | Where-Object { $o = $null; try { $o = (Get-Acl -LiteralPath $_.FullName).GetOwner($sid).Value } catch { }; ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $ok -notcontains $o } | ForEach-Object FullName);" ^
    "if ($bad) { Write-Host 'Error: an administrator did not put these here; programs that run as administrator could load them:'; $bad | ForEach-Object { Write-Host ('  ' + $_) }; Write-Host 'Check and remove them, then run install.bat again.'; exit 1 }"
if errorlevel 1 exit /b 1
icacls "%LOCK_PARENT%" /setowner *S-1-5-32-544 /Q >nul || exit /b 1
icacls "%LOCK_PARENT%" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX *S-1-5-11:(OI)(CI)(IO)M *S-1-3-0:(OI)(CI)(IO)F /Q >nul || exit /b 1
icacls "%LOCK_DIR%" /setowner *S-1-5-32-544 /T /C /Q >nul || exit /b 1
icacls "%LOCK_DIR%" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX /Q >nul || exit /b 1
rem what is in it takes the folder's rights only (an empty folder: nothing to do)
icacls "%LOCK_DIR%\*" /reset /T /C /Q >nul 2>&1
exit /b 0

rem Sets RESTART if Windows isn't running with test signing yet.
:test_signing
set "RESTART="
reg query "HKLM\SYSTEM\CurrentControlSet\Control" /v SystemStartOptions 2>nul | findstr /I /C:"TESTSIGNING" >nul
if errorlevel 1 set "RESTART=1"
if defined RESTART (
    rem (0: protection is on; -1, which "if errorlevel" takes for success, that it is off)
    manage-bde -status %SystemDrive% -protectionaserrorlevel >nul 2>&1 && (
        echo Error: BitLocker protects %SystemDrive% and would ask for its recovery key after this change.
        echo Suspend it until the next restart, then run install.bat again:
        echo   manage-bde -protectors -disable %SystemDrive%
        exit /b 1
    )
)
bcdedit /set testsigning on >nul 2>&1
if errorlevel 1 (
    echo Error: Windows refused to turn on test signing.
    echo Turn off Secure Boot in the firmware settings, then run install.bat again.
    exit /b 1
)
if defined RESTART echo Turned on test signing.
exit /b 0

rem what both WinLUKS and WinExt4 need: no hibernation, and so no fast startup
:check_hibernation
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Power" /v HibernateEnabled 2>nul | findstr /C:"0x1" >nul
if not errorlevel 1 (
    echo Warning: hibernation is on: %~1.
    echo Turn it off, and fast startup with it: powercfg /h off
)
exit /b 0
