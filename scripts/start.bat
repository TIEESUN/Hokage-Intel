@echo off
REM ==========================================================
REM  Hokage Intel - bootstrap + start (Windows)
REM ==========================================================
cd /d "%~dp0\.."
REM ---- Find Python ------------------------------------------
set PYCMD=
py -3 --version >nul 2>nul
if %errorlevel%==0 set PYCMD=py -3
if not defined PYCMD (
    python --version >nul 2>nul
    if %errorlevel%==0 set PYCMD=python
)
if not defined PYCMD goto no_python
REM ---- Show version ----------------------------------------
for /f "tokens=2" %%v in ('%PYCMD% --version 2^>^&1') do set PYVER=%%v
echo [+] Python %PYVER% detected
REM ---- Verify >= 3.11 --------------------------------------
%PYCMD% -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)"
if not %errorlevel%==0 goto too_old
REM ---- Create venv if missing ------------------------------
if exist ".venv\Scripts\python.exe" goto venv_ok
echo [+] Creating virtualenv (.venv)...
%PYCMD% -m venv .venv
if not %errorlevel%==0 goto venv_failed
:venv_ok
REM ---- Activate venv ---------------------------------------
call ".venv\Scripts\activate.bat"
if not %errorlevel%==0 goto activate_failed
REM ---- Install dependencies --------------------------------
echo [+] Upgrading pip...
python -m pip install --upgrade pip --quiet --disable-pip-version-check
echo [+] Installing dependencies (1-3 minutes first time)...
python -m pip install -r requirements.txt --disable-pip-version-check
if not %errorlevel%==0 goto deps_failed
REM ---- Initialize DB ---------------------------------------
echo [+] Initializing database + seed data...
python -m hokage_intel.db.bootstrap
if not %errorlevel%==0 goto db_failed
REM ---- Start server ----------------------------------------
echo.
echo ==================================================
echo   HOKAGE INTEL  -  http://127.0.0.1:8080
echo   Press Ctrl+C to stop the server.
echo ==================================================
echo.
python server.py
goto end
:no_python
echo.
echo [!] Python is not installed or not on PATH.
echo     Install Python 3.11+ from https://www.python.org/downloads/
echo.
exit /b 1
:too_old
echo.
echo [!] Python %PYVER% is too old. Need 3.11 or newer.
echo.
exit /b 1
:venv_failed
echo [!] Failed to create virtualenv.
exit /b 1
:activate_failed
echo [!] Failed to activate virtualenv.
exit /b 1
:deps_failed
echo.
echo [!] Dependency installation FAILED. Scroll up to see which package broke.
echo.
exit /b 1
:db_failed
echo [!] Database bootstrap failed.
exit /b 1
:end
