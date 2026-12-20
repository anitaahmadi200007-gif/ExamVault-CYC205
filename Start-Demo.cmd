@echo off
setlocal
cd /d "%~dp0"
call tools\setup.cmd
if errorlevel 1 goto failed
".venv\Scripts\python.exe" run.py --demo
if not errorlevel 1 exit /b 0
:failed
echo See START-HERE.txt for help.
pause
exit /b 1
