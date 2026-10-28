@echo off
REM ===================================================================
REM  ATK Grimoire - read-only MCP server for a local model.
REM  Your MCP client starts this file. It talks JSON over stdin/stdout, so
REM  this file must NEVER echo to stdout - its messages go to stderr only.
REM ===================================================================
setlocal EnableExtensions
set "HERE=%~dp0"
set "HERE=%HERE:~0,-1%"
set "GRIMOIRE_HOME=%HERE%"
set "PYTHONUTF8=1"
set "VPY=%HERE%\.venv\Scripts\python.exe"
if not exist "%VPY%" (
    1>&2 echo [atk-grimoire] Run Setup.bat first.
    exit /b 1
)
"%VPY%" "%HERE%\grimoire.py" mcp
