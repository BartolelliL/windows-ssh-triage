@echo off
setlocal enabledelayedexpansion

echo ==============================================================
echo   Build Windows 10 x64 EXE - Win10 Malware Triage Toolkit
echo ==============================================================
echo [NOTA] Eseguire questo script su un PC Windows PULITO (non sul PC sospetto).
echo.

cd /d "%~dp0.."

where python >nul 2>&1
if errorlevel 1 (
    echo [ERRORE] Python non trovato nel PATH. Installa Python 3.12 x64 da python.org.
    pause
    exit /b 1
)

if not exist ".venv-build" (
    echo [*] Creazione ambiente virtuale .venv-build...
    python -m venv .venv-build
)

call .venv-build\Scripts\activate.bat
echo [*] Aggiornamento pip e installazione dipendenze...
python -m pip install --upgrade pip
pip install -r requirements-build.txt

echo.
echo [*] Esecuzione test unitari prima della compilazione...
python -m unittest discover -s tests -v
if errorlevel 1 (
    echo [ERRORE] I test unitari hanno fallito. Compilazione interrotta.
    pause
    exit /b 1
)

echo.
echo [*] Compilazione eseguibile singolo (onefile)...
set TRIAGE_BUILD_MODE=onefile
pyinstaller --clean --noconfirm build\triage_malware.spec
if errorlevel 1 (
    echo [ERRORE] Compilazione onefile fallita.
    pause
    exit /b 1
)

echo.
echo [*] Compilazione bundle cartella (onedir - meno falsi positivi AV)...
set TRIAGE_BUILD_MODE=onedir
pyinstaller --clean --noconfirm build\triage_malware.spec
if errorlevel 1 (
    echo [ERRORE] Compilazione onedir fallita.
    pause
    exit /b 1
)

echo.
echo [*] Verifica smoke test dell'eseguibile...
dist\triage_malware_win10.exe --help
if errorlevel 1 (
    echo [ERRORE] Smoke test fallito.
    pause
    exit /b 1
)

echo.
echo [*] Calcolo SHA-256 dell'eseguibile...
certutil -hashfile dist\triage_malware_win10.exe SHA256

echo.
echo ==============================================================
echo   BUILD COMPLETATA CON SUCCESSO!
echo   - Eseguibile singolo : dist\triage_malware_win10.exe
echo   - Cartella portatile : dist\triage_malware_win10_portable\
echo ==============================================================
pause
