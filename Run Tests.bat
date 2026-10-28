@echo off
setlocal EnableExtensions
REM ===================================================================
REM  ATK Grimoire - run the test suite, including the no-execution guard.
REM  Run this after any merge from upstream. Temp files stay in .tmp\ here
REM  and are removed afterwards.
REM ===================================================================
cd /d "%~dp0"
set "HERE=%~dp0"
set "HERE=%HERE:~0,-1%"
set "GRIMOIRE_HOME=%HERE%"
set "PYTHONUTF8=1"
set "VPY=%HERE%\.venv\Scripts\python.exe"
if not exist "%VPY%" (
    echo Run Setup.bat first.
    pause
    exit /b 1
)
if not exist "%HERE%\.tmp" mkdir "%HERE%\.tmp"
set "TMPDIR=%HERE%\.tmp"
set "TEMP=%HERE%\.tmp"
set "TMP=%HERE%\.tmp"
set "GRIMOIRE_LOGS=%HERE%\.tmp\logs"
"%VPY%" -m unittest -v test_grimoire
if errorlevel 1 (
    echo.
    echo [FAIL] Some tests failed. If any TestNoExecution test failed, execution code came back - do not use this build.
) else (
    echo.
    echo [OK] All tests passed, including the no-execution guard.
)
rmdir /s /q "%HERE%\.tmp" 2>nul
pause
