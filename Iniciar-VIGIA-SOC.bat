@echo off
rem Lanzador de un clic para el menu PowerShell de VIGIA-SOC.
rem Doble clic aqui. No cambia la politica de ejecucion del sistema: solo esta sesion.
title VIGIA-SOC
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0VIGIA-SOC.ps1"
if errorlevel 1 (
  echo.
  echo  No se pudo iniciar el menu de PowerShell. Revisa que PowerShell este disponible.
  pause
)
