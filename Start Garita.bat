@echo off
rem Double-click to start Garita on Windows.
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (py -3 start_garita.py) else (python start_garita.py)
if errorlevel 1 pause
