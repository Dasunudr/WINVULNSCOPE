@echo off
title WinVulnScope - Instant Assessment
cd /d "%~dp0"
echo ============================================================
echo      WinVulnScope - Running Live Vulnerability Assessment
echo ============================================================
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

"%PYTHON_EXE%" main.py --cli
echo.
echo [OK] Assessment complete. PDF, HTML, and JSON reports saved to reports/
pause
