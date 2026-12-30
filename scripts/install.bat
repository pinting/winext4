@echo off
setlocal EnableExtensions DisableDelayedExpansion

set "SELF_BAT=%~f0"
set "SELF_ARGS="
set "SRC_DIR=%~dp0"
set "ELEVATED="
set "LINUX_UID="
set "FILE_MODE="
set "DIR_MODE="
set "ALLOW_REMOVABLE="
:next_arg
if "%~1"=="" goto args_done
if /I "%~1"=="--elevated" (
    set "ELEVATED=1"
) else if /I "%~1"=="--uid" (
    set "LINUX_UID=%~2"
    set "SELF_ARGS=%SELF_ARGS% --uid %~2"
    shift
) else if /I "%~1"=="--file-mode" (
    set "FILE_MODE=%~2"
    set "SELF_ARGS=%SELF_ARGS% --file-mode %~2"
    shift
) else if /I "%~1"=="--dir-mode" (
    set "DIR_MODE=%~2"
    set "SELF_ARGS=%SELF_ARGS% --dir-mode %~2"
    shift
) else if /I "%~1"=="--allow-removable" (
    set "ALLOW_REMOVABLE=1"
    set "SELF_ARGS=%SELF_ARGS% --allow-removable"
) else if /I "%~1"=="--no-removable" (
    set "ALLOW_REMOVABLE=0"
    set "SELF_ARGS=%SELF_ARGS% --no-removable"
) else (
    echo Usage: install.bat [--uid N] [--file-mode MODE] [--dir-mode MODE] [--allow-removable ^| --no-removable]
    echo   --uid N             the Linux user and group that own the files you create
    echo   --file-mode MODE    the permissions of new files, as chmod takes them ^(644^)
    echo   --dir-mode MODE     the permissions of new folders ^(755^)
    echo   --allow-removable   mount USB and other removable disks, too
    echo   --no-removable      leave them alone
    echo What is left out is asked for.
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
rem otherwise the window opened by UAC would close at the end
if defined ELEVATED pause
exit /b %RC%

:install
set "ROOT_DIR=%SystemDrive%\opt\volume-drivers"
set "INSTALL_DIR=%ROOT_DIR%\winext4"
set "BIN_DIR=%INSTALL_DIR%\bin"
set "PARAMS=HKLM\SYSTEM\CurrentControlSet\Services\winext4\Parameters"

for %%F in (winext4.sys winext4.inf mkext4.exe uninstall.bat) do (
    if not exist "%SRC_DIR%%%F" (
        echo Error: missing "%SRC_DIR%%%F"
        exit /b 1
    )
)

rem The driver has been uninstalled but is still running. Without this, the new file would be
rem removed along with the old service.
sc config winext4 start= system >nul 2>&1
if errorlevel 1072 if not errorlevel 1073 (
    echo Error: WinExt4 was uninstalled, but is only removed at the next restart.
    echo Restart Windows, then run install.bat again.
    exit /b 1
)

rem defaults, used if the user presses Enter
set "DEFAULT_UID=0"
set "UMASK=18"
set "DEFAULT_REMOVABLE=0"
sc query winext4 >nul 2>&1 && set "DEFAULT_REMOVABLE=1"
call :reg_dword DEFAULT_UID "%PARAMS%" DefaultUid
call :reg_dword UMASK "%PARAMS%" DefaultUmask
set /a "DEFAULT_FILE_MODE=0666&~UMASK, DEFAULT_DIR_MODE=0777&~UMASK"
call :reg_dword DEFAULT_FILE_MODE "%PARAMS%" DefaultFileMode
call :reg_dword DEFAULT_DIR_MODE "%PARAMS%" DefaultDirMode
call :reg_dword DEFAULT_REMOVABLE "%PARAMS%" AllowRemovable
if "%DEFAULT_UID%"=="0" set "DEFAULT_UID=1000"
call :ask_uid %DEFAULT_UID% ext4 || exit /b 1
call :ask_mode FILE_MODE %DEFAULT_FILE_MODE% files || exit /b 1
call :ask_mode DIR_MODE %DEFAULT_DIR_MODE% folders || exit /b 1
call :ask_removable %DEFAULT_REMOVABLE%
set /a "FILE_MODE=0%FILE_MODE%, DIR_MODE=0%DIR_MODE%"
call :test_signing || exit /b 1

echo Installing WinExt4 files to %INSTALL_DIR%...
if not exist "%ROOT_DIR%" mkdir "%ROOT_DIR%"
call :lock_dir "%ROOT_DIR%" || exit /b 1
if not exist "%BIN_DIR%" mkdir "%BIN_DIR%"
if not exist "%BIN_DIR%" exit /b 1

copy /Y "%SRC_DIR%mkext4.exe" "%BIN_DIR%\mkext4.exe" >nul || exit /b 1
if /I not "%SRC_DIR%"=="%INSTALL_DIR%\" (
    for %%F in (winext4.sys winext4.inf uninstall.bat) do copy /Y "%SRC_DIR%%%F" "%INSTALL_DIR%\%%F" >nul || exit /b 1
)

echo Installing WinExt4 driver via INF...
rem Don't put quotes around the path. InstallHinfSection would then do nothing, without giving an
rem error.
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
reg add "%PARAMS%" /v DefaultFileMode /t REG_DWORD /d %FILE_MODE% /f >nul || exit /b 1
reg add "%PARAMS%" /v DefaultDirMode /t REG_DWORD /d %DIR_MODE% /f >nul || exit /b 1
reg add "%PARAMS%" /v AllowRemovable /t REG_DWORD /d %ALLOW_REMOVABLE% /f >nul || exit /b 1

call :remove_old
echo Checking system PATH...
rem Other programs' entries stay as they are, such as those with %%SystemRoot%% in them. Deleting a variable
rem that doesn't exist only tells the running programs about the change.
powershell -NoProfile -Command ^
    "$ErrorActionPreference = 'Stop'; $dir = $env:BIN_DIR;" ^
    "$key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true);" ^
    "$cur = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames'); if (-not $cur) { throw 'the system PATH is empty' };" ^
    "$parts = @($cur -split ';' | Where-Object { $_ -ne '' });" ^
    "$new = $parts; if (-not (Test-Path -LiteralPath $env:OLD_DIR)) { $new = @($new | Where-Object { $_.TrimEnd('\') -ine $env:OLD_DIR }) };" ^
    "if (@($new | ForEach-Object { $_.TrimEnd('\') }) -notcontains $dir) { $new = $new + $dir };" ^
    "if (Compare-Object $parts $new) { $key.SetValue('Path', ($new -join ';'), 'ExpandString'); [Environment]::SetEnvironmentVariable('VolumeDriversPath', $null, 'Machine'); Write-Host 'Changed the system PATH.' }"
if errorlevel 1 exit /b 1

call :check_hibernation "ext4 volumes are read-only"
echo WinExt4 installation complete. Restart Windows to start the driver.
echo To remove it: %INSTALL_DIR%\uninstall.bat
exit /b 0

rem Versions before this one were installed in C:\opt\bin, all drivers together.
:remove_old
set "OLD_DIR=%SystemDrive%\opt\bin"
for %%F in (winext4.sys winext4.inf mkext4.exe uninstall-winext4.bat) do if exist "%OLD_DIR%\%%F" (
    del /F /Q "%OLD_DIR%\%%F" >nul 2>&1
    if exist "%OLD_DIR%\%%F" echo Warning: "%OLD_DIR%\%%F" is in use. Delete it, it's from an older version.
)
if not exist "%OLD_DIR%\uninstall-win*.bat" del /F /Q "%OLD_DIR%\uninstall-volume-drivers.bat" >nul 2>&1
rem this only removes it if it's empty
rmdir "%OLD_DIR%" >nul 2>&1
exit /b 0

rem Asks for LINUX_UID. %1 is the default.
:ask_uid
if not defined LINUX_UID (
    echo Files created on %~2 will belong to a Linux user, with permissions as on Linux.
    set /p "LINUX_UID=Linux user id [%~1]: "
    echo.
)
if not defined LINUX_UID set "LINUX_UID=%~1"
set LINUX_UID | findstr /R /X /C:"LINUX_UID=0" /C:"LINUX_UID=[1-9][0-9]*" >nul
if errorlevel 1 (
    echo Error: not a Linux user id.
    exit /b 1
)
exit /b 0

rem Asks for %1, the permissions for new %3, in octal as for chmod. %2 is the default.
:ask_mode
set /a "MODE=((%~2>>6)&7)*100+((%~2>>3)&7)*10+(%~2&7)"
set "MODE=00%MODE%"
set "MODE=%MODE:~-3%"
if not defined %~1 (
    set /p "%~1=Permissions of new %~3 [%MODE%]: "
    echo.
)
if not defined %~1 set "%~1=%MODE%"
set %~1 | findstr /R /X /C:"%~1=[0-7][0-7][0-7]" /C:"%~1=0[0-7][0-7][0-7]" >nul
if errorlevel 1 (
    echo Error: not permissions as chmod takes them ^(such as %MODE%^).
    exit /b 1
)
exit /b 0

rem Asks whether to set ALLOW_REMOVABLE to 1 or 0. %1 is the default.
:ask_removable
if defined ALLOW_REMOVABLE exit /b 0
set "ALLOW_REMOVABLE=%~1"
set "ANSWER="
echo USB and other removable disks can lose data if they are pulled out without being removed safely.
if "%~1"=="1" (set /p "ANSWER=Mount them, too? [Y/n]: ") else set /p "ANSWER=Mount them, too? [y/N]: "
echo.
if not defined ANSWER exit /b 0
set ANSWER | findstr /I /R /X /C:"ANSWER=y" /C:"ANSWER=yes" >nul && set "ALLOW_REMOVABLE=1"
set ANSWER | findstr /I /R /X /C:"ANSWER=n" /C:"ANSWER=no" >nul && set "ALLOW_REMOVABLE=0"
exit /b 0

rem Sets %1 to the DWORD value %3 of the registry key %2, if it exists.
:reg_dword
for /f "tokens=3" %%V in ('reg query "%~2" /v "%~3" 2^>nul ^| findstr /C:"REG_DWORD"') do set /a "%~1=%%V"
exit /b 0

rem Allows only administrators to change the contents of %1. Elevated programs use the INF and the
rem uninstaller in there. By default every user can write to a directory created in C:\, or rename
rem its parent. The parent keeps the permissions that it passes on to other directories, but users
rem lose the right to rename them.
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
rem make everything in it inherit these permissions, this fails harmlessly if it's empty
icacls "%LOCK_DIR%\*" /reset /T /C /Q >nul 2>&1
exit /b 0

rem Sets RESTART if test signing isn't active yet.
:test_signing
set "RESTART="
reg query "HKLM\SYSTEM\CurrentControlSet\Control" /v SystemStartOptions 2>nul | findstr /I /C:"TESTSIGNING" >nul
if errorlevel 1 set "RESTART=1"
if defined RESTART (
    rem 0 means that protection is on, and -1 that it's off. "if errorlevel" treats -1 as success.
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

rem Both WinLUKS and WinExt4 need hibernation to be disabled, which includes fast startup.
:check_hibernation
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Power" /v HibernateEnabled 2>nul | findstr /C:"0x1" >nul
if not errorlevel 1 (
    echo Warning: hibernation is on: %~1.
    echo Turn it off, and fast startup with it: powercfg /h off
)
exit /b 0
