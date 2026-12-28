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
echo    [1]  Vigilancia en vivo   (vigila tu red y tu equipo y te avisa)
echo    [2]  Analizar ahora       (una foto de tu equipo y tu red)
echo    [3]  Ver demostracion     (datos de laboratorio)
echo    [4]  Informe ejecutivo    (resumen para imprimir/compartir en PDF)
echo    [5]  Autodiagnostico      (revisa que todo este listo)
echo    [6]  Marcar todo como normal (deja de avisar de lo actual)
echo    [7]  Salir
echo.
set "op="
set /p "op=Elige una opcion (1-7) y presiona Enter: "
if "%op%"=="1" goto vivo
if "%op%"=="2" goto analizar
if "%op%"=="3" goto demo
if "%op%"=="4" goto informe
if "%op%"=="5" goto doctor
if "%op%"=="6" goto aprender
if "%op%"=="7" exit /b
goto menu

:freeport
rem Libera el puerto 8765 por si quedo otra ventana abierta (evita ver datos viejos)
for /f "tokens=5" %%a in ('netstat -ano ^| findstr ":8765 " ^| findstr LISTENING') do taskkill /F /PID %%a >nul 2>nul
exit /b

:vivo
call :freeport
echo.
echo  Vigilancia en vivo: revisa tu red y tus puertos cada minuto y te avisa.
echo  Se abrira el panel en el navegador. Deja esta ventana abierta.
echo  Para detener: pulsa Ctrl+C en esta ventana.
echo.
%PY% -m vigia_soc --db data\real.db vigilar --panel --intervalo 60
goto menu

:analizar
echo.
echo  Analizando tu equipo y tu red (solo lectura)...
%PY% -m vigia_soc --db data\real.db escanear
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

:informe
echo.
echo  Generando informe ejecutivo a partir del ultimo analisis...
%PY% -m vigia_soc --db data\real.db informe --out data\informe.html --abrir
echo.
echo  En el navegador: boton "Imprimir / Guardar como PDF".
pause
goto menu

:doctor
echo.
echo  Autodiagnostico: comprobando que todo este listo...
echo.
%PY% -m vigia_soc --db data\real.db doctor
echo.
pause
goto menu

:aprender
echo.
echo  Marcando los dispositivos y puertos actuales como "lo normal"...
%PY% -m vigia_soc aprender
echo.
pause
goto menu
