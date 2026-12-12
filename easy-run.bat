@echo off
setlocal
cd /d "%~dp0"

rem Double-click (no arguments) opens the Axoltek app (GUI) in your browser: approvals, scope and every
rem setting live there. The console runner is for advanced users only: pass --console (or console
rem parameters such as -Tier 2) to use it. "%~1" strips any quotes the caller used.
if "%~1"=="" goto :gui
if /i "%~1"=="--gui" goto :gui
if /i "%~1"=="-gui" goto :gui
if /i "%~1"=="--console" goto :console_shift
if /i "%~1"=="-console" goto :console_shift
rem Any other argument is a console-runner parameter (advanced use): keep today's behaviour.
set "ARGS=%*"
goto :console

:console_shift
set "ARGS="
shift
:collect
if "%~1"=="" goto :console
set ARGS=%ARGS% %1
shift
goto :collect

:console
where pwsh >nul 2>&1
if %ERRORLEVEL% equ 0 (
    pwsh -NoProfile -ExecutionPolicy Bypass -File "%~dp0tools\easy-run.ps1" %ARGS%
) else (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0tools\easy-run.ps1" %ARGS%
)
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
    echo.
    echo The assessment launcher exited with code %RC%. Review the messages above.
    echo Tip: double-click easy-run without --console to fix everything in the Axoltek app instead.
    rem Keep a double-clicked window open so the error can be read.
    pause
)
exit /b %RC%

:gui
rem easy-gui.bat never starts the console runner, so this cannot loop back here.
call "%~dp0easy-gui.bat"
exit /b %ERRORLEVEL%
