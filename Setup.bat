@echo off
setlocal EnableExtensions
REM ===================================================================
REM  ATK Grimoire - one-time setup. Safe to run again.
REM  Makes a private Python environment in .venv\ inside THIS folder and
REM  installs the four small packages Grimoire needs. Nothing is written to
REM  C:\ or AppData: pip's cache and version check are turned off.
REM  Everything it does is also written to logs\setup.log.
REM ===================================================================
cd /d "%~dp0"
set "HERE=%~dp0"
set "HERE=%HERE:~0,-1%"
set "GRIMOIRE_HOME=%HERE%"
set "PYTHONUTF8=1"
set "VPY=%HERE%\.venv\Scripts\python.exe"
set "PIP_NO_CACHE_DIR=1"
set "PIP_DISABLE_PIP_VERSION_CHECK=1"
set "PYTHONNOUSERSITE=1"
if not exist "%HERE%\logs" mkdir "%HERE%\logs"
set "LOG=%HERE%\logs\setup.log"

call :say ==== ATK Grimoire setup started ====

REM ---- 1. find a Python: ATK's own first, then PYTHON, py -3, python ----
set "PY="
if exist "%HERE%\..\ATK\.python\python.exe" set "PY=%HERE%\..\ATK\.python\python.exe"
if defined PY call :check_py && goto :have_py
set "PY="
if defined PYTHON set "PY=%PYTHON%"
if defined PY call :check_py && goto :have_py
set "PY="
for /f "usebackq delims=" %%P in (`py -3 -c "import sys;print(sys.executable)" 2^>nul`) do set "PY=%%P"
if defined PY call :check_py && goto :have_py
set "PY="
for /f "usebackq delims=" %%P in (`python -c "import sys;print(sys.executable)" 2^>nul`) do set "PY=%%P"
if defined PY call :check_py && goto :have_py
call :say [FAIL] No usable Python 3.9 or newer with SQLite FTS5 was found.
call :say        Run ATK's install.bat first - it provides ATK\.python\ - or install Python 3.11 from python.org.
goto :fail

:have_py
call :say Using Python: %PY%

REM ---- 2. private environment in .venv\ ----
if exist "%VPY%" (
    call :say .venv already exists - reusing it.
) else (
    call :say Creating .venv ...
    "%PY%" -m venv "%HERE%\.venv" >>"%LOG%" 2>&1
    if errorlevel 1 (
        call :say [FAIL] Could not create .venv - see logs\setup.log
        goto :fail
    )
)
call :say Installing PyYAML, markdown, nh3, docutils ...
"%VPY%" -m pip install --upgrade pip >>"%LOG%" 2>&1
"%VPY%" -m pip install -r "%HERE%\requirements.txt" >>"%LOG%" 2>&1
if errorlevel 1 (
    call :say [FAIL] Package install failed - see logs\setup.log
    goto :fail
)

REM ---- 3. git is needed by Update Library ----
where git >nul 2>&1
if errorlevel 1 (
    call :say [WARN] Git for Windows was not found. Update Library needs it to download the documents.
    call :say        Install it from https://git-scm.com/download/win
) else (
    call :say Git found.
)

call :say ==== Setup complete. Next: run "Update Library.bat" ====
echo.
pause
exit /b 0

:fail
echo.
call :say ==== Setup did NOT finish. ====
pause
exit /b 1

:check_py
"%PY%" -c "import sys,sqlite3; assert sys.version_info>=(3,9); sqlite3.connect(':memory:').execute('create virtual table t using fts5(x)')" >nul 2>&1
exit /b %errorlevel%

:say
echo %*
>>"%LOG%" echo [%date% %time%] %*
exit /b 0
