@echo off
title VIGIA-SOC - Probar contencion (canario)
cd /d "%~dp0"
echo.
echo  ============================================================
echo     PROBAR LA CONTENCION CON UN PROCESO CANARIO
echo  ============================================================
echo.
echo  Se crea un proceso CANARIO inofensivo (Python que solo espera).
echo  Matarlo NO afecta en nada a tu equipo: es solo para practicar.
echo.

set "PYEXE="
for /f "delims=" %%p in ('python -c "import sys;print(sys.executable)" 2^>nul') do set "PYEXE=%%p"
if not defined PYEXE for /f "delims=" %%p in ('py -3 -c "import sys;print(sys.executable)" 2^>nul') do set "PYEXE=%%p"
if not defined PYEXE (
  echo  No se encontro Python. Instalalo y vuelve a intentar.
  echo.
  pause
  exit /b
)

set "CANFILE=%TEMP%\vigia_canario.py"
> "%CANFILE%" echo import time  # VIGIA-CANARIO (proceso de prueba de VIGIA-SOC)
>> "%CANFILE%" echo time.sleep(99999)

set "CANPID="
for /f %%i in ('powershell -NoProfile -Command "(Start-Process -FilePath '%PYEXE%' -ArgumentList '%CANFILE%' -WindowStyle Hidden -PassThru).Id" 2^>nul') do set "CANPID=%%i"
if not defined CANPID (
  echo  No se pudo crear el canario.
  echo.
  pause
  exit /b
)

echo  Canario creado:  python.exe   PID = %CANPID%
echo.
echo  Ahora, en el panel VIGIA-SOC (http://127.0.0.1:8765):
echo    1) Pulsa  "ANALIZAR AHORA"
echo    2) Abre   "Contencion - finalizar un proceso"
echo    3) Elige  el proceso  python.exe  con PID %CANPID%
echo       (o busca  canario  en el Modulo 06 para ubicarlo)
echo    4) Pulsa  "Finalizar proceso"  y confirma.
echo.
echo  El canario debe desaparecer: la contencion funciono.
echo  (Para cerrarlo sin el panel:  taskkill /PID %CANPID% /F)
echo.
pause
