@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul
cd /d "%~dp0"

title DT143 (H-VRS) - Khoi chay Demo May Truong

echo ========================================================================
echo   DO AN DT143 - NGUYEN MAU CHAM DIEM AN NINH NHA CUNG CAP (H-VRS)
echo   Che do Portable Offline/Local cho May Truong
echo ========================================================================
echo.

REM 1. Tu dong tim Python
set "PY_CMD="
py -3.12 --version >nul 2>&1
if %errorlevel%==0 (
    set "PY_CMD=py -3.12"
) else (
    py -3 --version >nul 2>&1
    if %errorlevel%==0 (
        set "PY_CMD=py -3"
    ) else (
        python --version >nul 2>&1
        if %errorlevel%==0 (
            set "PY_CMD=python"
        )
    )
)

if "%PY_CMD%"=="" (
    echo [LOI] Khong tim thay Python tren may nay!
    echo Vui long cai dat Python 3.10+ (khuyen nghi Python 3.12) va tich chon "Add python.exe to PATH".
    echo Sau do chay lai tep CHAY_DEMO_MAY_TRUONG.bat.
    echo.
    pause
    exit /b 1
)

for /f "delims=" %%V in ('%PY_CMD% --version 2^>^&1') do set "PY_VER=%%V"
echo [OK] Phat hien Python: %PY_VER% (%PY_CMD%)

REM 2. Khoi tao .venv va cai requirements.txt neu chua co
if not exist ".venv\Scripts\python.exe" (
    echo.
    echo [INFO] Chua co moi truong ao .venv. Dang tao .venv va cai thu vien...
    echo [LUU Y] Chi can ket noi mang o lan cai thu vien dau tien nay.
    %PY_CMD% -m venv .venv
    if errorlevel 1 (
        echo [LOI] Khong the tao moi truong ao .venv!
        pause
        exit /b 1
    )
    ".venv\Scripts\python.exe" -m pip install --upgrade pip
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt
    if errorlevel 1 (
        echo [LOI] Cai dat thu vien tu requirements.txt that bai!
        echo Kiem tra lai ket noi mang hoac quyen ghi tai thu muc hien tai.
        pause
        exit /b 1
    )
    echo [OK] Da cai dat xong moi truong .venv!
) else (
    echo [OK] Da san sang moi truong ao .venv.
)

:MENU
echo.
echo ========================================================================
echo   MENU THAO TAC BAO VE DO AN DT143 (H-VRS)
echo ========================================================================
echo   [1] Mo Web Demo tieng Viet (tu dong chon cong 8000 hoac 8001)
echo   [2] Chay toan bo 33 ca kiem thu (pytest -v)
echo   [3] Chay cham diem lai 20 Docker image (python -m src.cli run-pipeline)
echo   [4] Mo Terminal CMD da kich hoat san .venv de go lenh tay
echo   [0] Thoat
echo ========================================================================
set "CHOICE="
set /p "CHOICE=Nhap lua chon cua ban (0-4): "

if "%CHOICE%"=="1" goto RUN_DEMO
if "%CHOICE%"=="2" goto RUN_PYTEST
if "%CHOICE%"=="3" goto RUN_PIPELINE
if "%CHOICE%"=="4" goto OPEN_SHELL
if "%CHOICE%"=="0" goto END_SCRIPT

echo [!] Lua chon khong hop le. Vui long nhap 0, 1, 2, 3 hoac 4.
goto MENU

:RUN_DEMO
echo.
set "DEMO_PORT=8000"
".venv\Scripts\python.exe" -c "import socket, sys; s=socket.socket(); rc=s.connect_ex(('127.0.0.1', 8000)); s.close(); sys.exit(0 if rc != 0 else 1)"
if errorlevel 1 (
    set "DEMO_PORT=8001"
    echo [INFO] Cong 8000 dang ban, tu dong chuyen sang cong 8001.
)
echo [INFO] Dang khoi chay Web Demo tai http://127.0.0.1:%DEMO_PORT%
echo [INFO] Nhan Ctrl+C trong cua so nay de dung server va quay lai Menu.
start "" cmd /c "timeout /t 2 /nobreak >nul & start "" http://127.0.0.1:%DEMO_PORT%"
".venv\Scripts\python.exe" -m src.cli serve-demo --host 127.0.0.1 --port %DEMO_PORT%
goto MENU

:RUN_PYTEST
echo.
echo [INFO] Dang chay toan bo bo kiem thu (ky vong: 33 passed)...
".venv\Scripts\pytest.exe" -v
echo.
pause
goto MENU

:RUN_PIPELINE
echo.
echo [INFO] Dang chay lai pipeline cham diem 20 Docker images tu SQLite + SBOM...
".venv\Scripts\python.exe" -m src.cli run-pipeline
echo.
pause
goto MENU

:OPEN_SHELL
echo.
echo [INFO] Dang mo cua so CMD moi da kich hoat san .venv...
start "DT143 H-VRS (.venv)" cmd /k "cd /d "%~dp0" && call ".venv\Scripts\activate.bat" && chcp 65001 >nul && echo [OK] Da kich hoat .venv tai %~dp0"
goto MENU

:END_SCRIPT
echo Tam biet!
endlocal
exit /b 0
