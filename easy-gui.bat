@echo off
setlocal
cd /d "%~dp0"
title Axoltek Security Posture ^& Purple-Team Platform - GUI

rem Auto-discover portable tools in Utilities folder
if exist "%~dp0Utilities\hashcat-8.0.0" set "PATH=%~dp0Utilities\hashcat-8.0.0;%PATH%"
if exist "%~dp0Utilities\winX64_1_JtR\JtR\run" set "PATH=%~dp0Utilities\winX64_1_JtR\JtR\run;%PATH%"

echo =======================================================================
echo   AXOLTEK SECURITY POSTURE ^& PURPLE-TEAM PLATFORM - LAUNCHING GUI
echo =======================================================================
echo.

rem CQ-17: prefer the py launcher. "python" on PATH may be the Windows Store alias stub, which only
rem opens the Store, so every candidate (py -3, python3, python) must actually run Python 3.8+ before it is used.
set "PYEXE="
rem Self-healing Python: tools\ensure-python-env.ps1 finds a Python that can run the report engine (3.11+ with
rem jinja2, jsonschema, cryptography) or builds a private one (.venv-axoltek) from a tested Python (3.11-3.13),
rem downloading one with uv if needed. It prints the python path on stdout; its messages go to the console.
rem If it finds nothing, the older discovery below still runs (and still offers the winget install).
if exist "%~dp0tools\ensure-python-env.ps1" for /f "usebackq delims=" %%P in (`powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0tools\ensure-python-env.ps1"`) do set PYEXE="%%P"
if defined PYEXE for %%D in (%PYEXE%) do set "PATH=%%~dpD;%PATH%"
if defined PYEXE goto :haspy
rem An activated virtual environment (or a .venv next to this file) wins: that is where the user ran
rem "pip install -r tools\axoltek\requirements.txt", so the GUI must not fall back to the system Python.
if defined VIRTUAL_ENV if exist "%VIRTUAL_ENV%\Scripts\python.exe" "%VIRTUAL_ENV%\Scripts\python.exe" -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" >nul 2>&1
if defined VIRTUAL_ENV if exist "%VIRTUAL_ENV%\Scripts\python.exe" if not errorlevel 1 set PYEXE="%VIRTUAL_ENV%\Scripts\python.exe"
if not defined PYEXE if exist "%~dp0.venv\Scripts\python.exe" "%~dp0.venv\Scripts\python.exe" -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" >nul 2>&1
if not defined PYEXE if exist "%~dp0.venv\Scripts\python.exe" if not errorlevel 1 set PYEXE="%~dp0.venv\Scripts\python.exe"
if defined PYEXE goto :haspy
py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" >nul 2>&1
if not errorlevel 1 set "PYEXE=py -3"
if not defined PYEXE python3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" >nul 2>&1
if not defined PYEXE if not errorlevel 1 set "PYEXE=python3"
if not defined PYEXE python -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" >nul 2>&1
if not defined PYEXE if not errorlevel 1 set "PYEXE=python"

if defined PYEXE goto :haspy

echo The Web GUI needs Python 3.8 or later, and none was found.
echo.
rem One-click bootstrap: if the Windows Package Manager (winget) is present, offer to install
rem Python automatically. The 'py' launcher lands in C:\Windows (always on PATH), so a re-check
rem usually succeeds in this same window without a sign-out.
where winget >nul 2>&1
if errorlevel 1 goto :nopy_manual
choice /C YN /N /M "Install Python 3.12 now automatically with winget? [Y/N] "
if errorlevel 2 goto :nopy_manual
echo.
echo Installing Python 3.12 via winget - approve any Windows prompt that appears...
winget install -e --id Python.Python.3.12 --source winget --accept-source-agreements --accept-package-agreements
py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" >nul 2>&1
if not errorlevel 1 (
    set "PYEXE=py -3"
    echo Python installed.
    goto :haspy
)
echo.
echo Python was installed but is not visible in this window yet.
echo Please close this window and double-click easy-gui.bat again.
pause
exit /b 1

:nopy_manual
echo.
echo   - Install Python from https://www.python.org/downloads/ and tick "Add python.exe to PATH",
echo     or run:  winget install Python.Python.3.12
echo   - If typing "python" opens the Microsoft Store, that is the Store alias stub: install Python,
echo     or turn the alias off in Settings - Apps - Advanced app settings - App execution aliases.
echo.
rem The Axoltek app needs Python. This launcher never starts the console runner instead (no loop back into
rem easy-run, and a person never ends up typing approvals into a console by surprise).
echo After installing Python, double-click easy-gui (or easy-run) again.
pause
exit /b 1

:haspy

rem UX-14: the server picks a free port itself, so the real URL and the private sign-in link are printed below.
echo Starting the Web GUI with %PYEXE% - the console below shows its URL and private sign-in link.
%PYEXE% "%~dp0tools\gui_server.py" %*
rem Exit code 2 = the app was already open: the browser now shows it (signed in again). Not an error.
if errorlevel 2 if not errorlevel 3 (
    echo.
    echo The app was already open. Your browser now shows it. You can close this window.
    timeout /t 8 >nul 2>&1
    exit /b 0
)
if errorlevel 1 (
    echo.
    echo The GUI did not start, or stopped with an error. Read the messages above.
    pause
    exit /b 1
)
endlocal
