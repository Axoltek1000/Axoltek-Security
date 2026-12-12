@echo off
REM SPDX-License-Identifier: Apache-2.0
REM SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
setlocal
rem '&' must be escaped as '^&' in title/echo, otherwise cmd runs the rest of the line as a command.
title Axoltek Security Posture ^& Purple-Team Platform
cd /d "%~dp0"

rem Double-click (no arguments) opens the Axoltek app (GUI). --console (or any console parameter such as
rem -Tier 2) runs the console runner easy-run.ps1 instead (advanced use).
if "%~1"=="" goto :gui
if /i "%~1"=="--gui" goto :gui
if /i "%~1"=="-gui" goto :gui
if /i "%~1"=="--console" goto :console_shift
if /i "%~1"=="-console" goto :console_shift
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
echo =======================================================================
echo    AXOLTEK SECURITY POSTURE ^& PURPLE-TEAM PLATFORM - CONSOLE RUNNER
echo =======================================================================
echo.

where pwsh >nul 2>&1
if %ERRORLEVEL% equ 0 (
    pwsh -NoProfile -ExecutionPolicy Bypass -File "%~dp0easy-run.ps1" %ARGS%
) else (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0easy-run.ps1" %ARGS%
)
set "RC=%ERRORLEVEL%"

echo.
if not "%RC%"=="0" echo The assessment launcher exited with code %RC%. Review the messages above before closing this window.
pause
exit /b %RC%

:gui
rem easy-gui.bat never starts the console runner, so this cannot loop back here.
call "%~dp0..\easy-gui.bat"
exit /b %ERRORLEVEL%
