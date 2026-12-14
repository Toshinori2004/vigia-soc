@echo off
title VIGIA-SOC
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (set "PY=py -3") else (set "PY=python")
%PY% --version >nul 2>nul
if errorlevel 1 (
  echo.
  echo  No se encontro Python. Instalalo desde https://www.python.org/downloads/
  echo  y marca "Add Python to PATH". Luego vuelve a abrir este archivo.
  echo.
  pause
  exit /b
)

:menu
cls
echo ===============================================
echo            V I G I A - S O C
echo      Centro de Operaciones de Seguridad
echo ===============================================
echo.
echo    [1]  Analizar ESTA PC  (datos reales)
echo    [2]  Ver demostracion  (datos de laboratorio)
echo    [3]  Salir
echo.
set "op="
set /p "op=Elige una opcion (1/2/3) y presiona Enter: "
if "%op%"=="1" goto real
if "%op%"=="2" goto demo
if "%op%"=="3" exit /b
goto menu

:freeport
rem Libera el puerto 8765 por si quedo otra ventana abierta (evita ver datos viejos)
for /f "tokens=5" %%a in ('netstat -ano ^| findstr ":8765 " ^| findstr LISTENING') do taskkill /F /PID %%a >nul 2>nul
exit /b

:real
echo.
echo  Analizando esta PC (solo lectura)...
del /q data\real.db data\real.db-wal data\real.db-shm >nul 2>nul
powershell -NoProfile -ExecutionPolicy Bypass -File ".\collectors\windows_scan.ps1" -OutputPath ".\data\mi_pc.jsonl"
%PY% -m vigia_soc --db data\real.db ingest data\mi_pc.jsonl
call :freeport
echo.
echo  Abriendo panel en http://127.0.0.1:8765  (cierra con Ctrl+C)
start "" http://127.0.0.1:8765
%PY% -m vigia_soc --db data\real.db serve
goto menu

:demo
echo.
%PY% -m vigia_soc demo
call :freeport
echo.
echo  Abriendo panel en http://127.0.0.1:8765  (cierra con Ctrl+C)
start "" http://127.0.0.1:8765
%PY% -m vigia_soc serve
goto menu
