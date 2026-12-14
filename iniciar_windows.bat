@echo off
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (
  py -3 -m vigia_soc demo
  start "" http://127.0.0.1:8765
  py -3 -m vigia_soc serve
) else (
  python -m vigia_soc demo
  start "" http://127.0.0.1:8765
  python -m vigia_soc serve
)
pause
