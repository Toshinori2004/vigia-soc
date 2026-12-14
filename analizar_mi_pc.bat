@echo off
cd /d "%~dp0"
echo.
echo  VIGIA-SOC - Analizar esta PC (solo lectura)
echo  Recolectando procesos, tareas, conexiones y accesos de este equipo...
echo.
del /q data\real.db data\real.db-wal data\real.db-shm >nul 2>nul
powershell -NoProfile -ExecutionPolicy Bypass -File ".\collectors\windows_scan.ps1" -OutputPath ".\data\mi_pc.jsonl"
rem Libera el puerto 8765 por si quedo otra ventana abierta sirviendo datos viejos
for /f "tokens=5" %%a in ('netstat -ano ^| findstr ":8765 " ^| findstr LISTENING') do taskkill /F /PID %%a >nul 2>nul
where py >nul 2>nul
if %errorlevel%==0 (
  py -3 -m vigia_soc --db data\real.db ingest data\mi_pc.jsonl
  start "" http://127.0.0.1:8765
  py -3 -m vigia_soc --db data\real.db serve
) else (
  python -m vigia_soc --db data\real.db ingest data\mi_pc.jsonl
  start "" http://127.0.0.1:8765
  python -m vigia_soc --db data\real.db serve
)
pause
