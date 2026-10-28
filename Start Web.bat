@echo off
setlocal EnableExtensions
REM ===================================================================
REM  ATK Grimoire - start the search page on THIS computer only (127.0.0.1).
REM  Close this window, or press Ctrl+C, to stop it.
REM  Different port: set GRIMOIRE_PORT before running, e.g. 8765.
REM ===================================================================
cd /d "%~dp0"
set "HERE=%~dp0"
set "HERE=%HERE:~0,-1%"
set "GRIMOIRE_HOME=%HERE%"
set "PYTHONUTF8=1"
set "VPY=%HERE%\.venv\Scripts\python.exe"
if not defined GRIMOIRE_PORT set "GRIMOIRE_PORT=8000"
if not exist "%VPY%" (
    echo Run Setup.bat first.
    pause
    exit /b 1
)
if not exist "%HERE%\data\index.db" (
    echo No library yet - run "Update Library.bat" first.
    pause
    exit /b 1
)
start "" cmd /c "timeout /t 2 /nobreak >nul & start http://127.0.0.1:%GRIMOIRE_PORT%"
"%VPY%" "%HERE%\grimoire.py" serve --host 127.0.0.1 --port %GRIMOIRE_PORT%
pause
