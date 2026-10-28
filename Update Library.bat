@echo off
setlocal EnableExtensions
REM ===================================================================
REM  ATK Grimoire - download/refresh the documents listed in sources.yaml
REM  and rebuild the search index. Needs the network and Git for Windows.
REM  Search and MCP work fully offline afterwards.
REM  Progress is also saved to logs\update_last.log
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
where git >nul 2>&1
if errorlevel 1 (
    echo Git for Windows is needed to download the documents: https://git-scm.com/download/win
    pause
    exit /b 1
)
echo Updating the library. The first run can take a while...
echo.
"%VPY%" "%HERE%\grimoire.py" all
if errorlevel 1 (
    echo.
    echo [FAIL] The update did not finish - see logs\update_last.log and logs\atk_grimoire.log
) else (
    echo.
    echo [OK] Library updated. Run "Start Web.bat" to search it.
)
pause
