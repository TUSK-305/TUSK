@echo off
REM Launch TUSK (asks for Administrator automatically)
cd /d "%~dp0"
where py >nul 2>nul && (py tusk.py %*) || (python tusk.py %*)
pause
