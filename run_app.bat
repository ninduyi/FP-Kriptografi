@echo off
setlocal
cd /d "%~dp0"

echo ============================================
echo   ECC-Pay Launcher
echo ============================================

where python >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Python tidak ditemukan di PATH. Silakan install Python terlebih dahulu.
    pause
    exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
    echo [1/3] Membuat virtual environment .venv ...
    python -m venv .venv
    if errorlevel 1 (
        echo [ERROR] Gagal membuat virtual environment.
        pause
        exit /b 1
    )
)

".venv\Scripts\python.exe" -c "import cryptography, customtkinter" >nul 2>nul
if errorlevel 1 (
    echo [2/3] Menginstall dependensi cryptography dan customtkinter ...
    ".venv\Scripts\python.exe" -m pip install --upgrade pip
    ".venv\Scripts\python.exe" -m pip install cryptography customtkinter
    if errorlevel 1 (
        echo [ERROR] Gagal menginstall dependensi. Pastikan koneksi internet aktif.
        pause
        exit /b 1
    )
)

echo [3/3] Menjalankan ECC-Pay...
".venv\Scripts\python.exe" ecc_pay_app.py
if errorlevel 1 (
    echo.
    echo [ERROR] Aplikasi berhenti dengan error.
    pause
    exit /b 1
)
