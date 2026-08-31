@echo off
title WinVulnScope - Standalone Executable Builder
cd /d "%~dp0"
echo ============================================================
echo      WinVulnScope - Building Portable Executable (.exe)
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

echo [*] Installing PyInstaller if needed...
"%PYTHON_EXE%" -m pip install pyinstaller

echo [*] Compiling WinVulnScope standalone package...
"%PYTHON_EXE%" -m PyInstaller --noconfirm WinVulnScope_Build.spec

echo.
echo ============================================================
echo [OK] Standalone build complete!
echo Binary output located at: dist\WinVulnScope.exe
echo ============================================================
pause
