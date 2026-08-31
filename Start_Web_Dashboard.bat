@echo off
title WinVulnScope - Web Server
cd /d "%~dp0"
echo ============================================================
echo         WinVulnScope - Launching Web Dashboard
echo ============================================================
echo [*] Checking Python environment...
where python >nul 2>&1
if %errorlevel% neq 0 (
    if exist "%LOCALAPPDATA%\Programs\Python\Python311\python.exe" (
        set "PYTHON_EXE=%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
    ) else (
        echo [-] Python not found. Please run Setup_Environment.bat first.
        pause
        exit /b 1
    )
) else (
    set "PYTHON_EXE=python"
)

echo [*] Starting Flask web server at http://127.0.0.1:5000/
start http://127.0.0.1:5000/
"%PYTHON_EXE%" main.py --web
pause
