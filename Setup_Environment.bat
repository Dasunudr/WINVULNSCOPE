@echo off
title WinVulnScope - Setup & Dependency Installer
cd /d "%~dp0"
echo ============================================================
echo      WinVulnScope - Production Setup & Requirements
echo ============================================================
where python >nul 2>&1
if %errorlevel% neq 0 (
    if exist "%LOCALAPPDATA%\Programs\Python\Python311\python.exe" (
        set "PYTHON_EXE=%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
    ) else (
        echo [*] Python not detected. Attempting automatic installation via winget...
        winget install --id Python.Python.3.11 --custom "/quiet InstallAllUsers=0 Include_launcher=0 PrependPath=1" --accept-source-agreements --accept-package-agreements
        if exist "%LOCALAPPDATA%\Programs\Python\Python311\python.exe" (
            set "PYTHON_EXE=%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
        ) else (
            echo [-] Could not automatically install Python. Please download Python 3.11 from https://www.python.org/
            pause
            exit /b 1
        )
    )
) else (
    set "PYTHON_EXE=python"
)

echo [*] Installing required Python packages from requirements.txt...
"%PYTHON_EXE%" -m pip install --upgrade pip
"%PYTHON_EXE%" -m pip install -r requirements.txt
"%PYTHON_EXE%" -m pip install psutil
echo.
echo ============================================================
echo [OK] Setup completed successfully! You can now run:
echo    • Start_Web_Dashboard.bat
echo    • Start_Desktop_GUI.bat
echo    • Run_Instant_CLI_Scan.bat
echo ============================================================
pause
