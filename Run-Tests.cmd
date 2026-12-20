@echo off
setlocal
cd /d "%~dp0"
call tools\setup.cmd
if errorlevel 1 goto done
".venv\Scripts\python.exe" -m unittest discover -s tests -v
:done
pause
