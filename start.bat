@echo off
setlocal
title Wif-G
cd /d "%~dp0"
chcp 65001 >nul
set "PYTHONUTF8=1"
set "VENV_PY=.venv\Scripts\python.exe"

rem Later starts: nothing to install, open right away.
if exist "%VENV_PY%" (
    fc /b requirements.txt ".venv\installed.txt" >nul 2>&1 && goto run
)

set "PY="
for %%P in ("py -3" "python") do (
    if not defined PY (
        %%~P -c "import sys; sys.exit(sys.version_info < (3, 11))" >nul 2>&1 && set "PY=%%~P"
    )
)
if not defined PY (
    echo.
    echo  Python 3.11 or newer was not found. / Python 3.11 veya ustu bulunamadi.
    echo  To install / Kurmak icin:  winget install Python.Python.3.13
    echo.
    pause
    exit /b 1
)

echo.
echo  First-time setup, this can take a minute... / Ilk kurulum yapiliyor...
if not exist "%VENV_PY%" %PY% -m venv .venv || goto failed
"%VENV_PY%" -m pip install --quiet --disable-pip-version-check -r requirements.txt || goto failed
copy /y requirements.txt ".venv\installed.txt" >nul

:run
"%VENV_PY%" main.py -i %*
if errorlevel 1 goto failed
exit /b 0

:failed
echo.
echo  Something failed, see above and logs\wifg.log. / Bir hata olustu, ayrinti yukarida.
pause
exit /b 1
