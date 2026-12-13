@echo off
REM TUSK installer for Windows
cd /d "%~dp0"
where py >nul 2>nul && (set PY=py) || (set PY=python)
%PY% -m pip install --upgrade pip
%PY% -m pip install -r requirements.txt
echo.
echo [+] TUSK installed. Double-click TUSK.bat to start.
pause
