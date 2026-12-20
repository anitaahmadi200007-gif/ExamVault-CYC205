@echo off
setlocal
if exist ".venv\Scripts\python.exe" goto packages
py -3.12 -c "import sys" >nul 2>&1
if errorlevel 1 goto fallback
py -3.12 -m venv .venv
if errorlevel 1 exit /b 1
goto packages
:fallback
python -c "import sys;sys.exit(0 if (3,11)<=sys.version_info[:2]<=(3,13) else 1)" >nul 2>&1
if errorlevel 1 (
  echo Install Python 3.12 x64 with its launcher, then reopen this file.
  exit /b 1
)
python -m venv .venv
if errorlevel 1 exit /b 1
:packages
".venv\Scripts\python.exe" -c "import sys,platform;sys.exit(0 if sys.version_info[:2]==(3,12) and platform.machine().upper()=='AMD64' else 1)"
if errorlevel 1 goto online
echo Checking local Windows packages...
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check --no-index --find-links=offline --require-hashes -r offline\windows.lock --quiet
exit /b %errorlevel%
:online
echo This Python version requires Internet access for the first installation.
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r requirements.txt
exit /b %errorlevel%
