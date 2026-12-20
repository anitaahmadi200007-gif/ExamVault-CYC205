@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
 echo Open Start-Demo.cmd first.
 pause
 exit /b 1
)
".venv\Scripts\python.exe" tools\check_host.py
pause
