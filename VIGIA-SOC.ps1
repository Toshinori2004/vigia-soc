<#
.SYNOPSIS
  Lanzador único de VIGÍA-SOC (menú de un clic). Solo lectura del sistema.
.DESCRIPTION
  Centro de mando en PowerShell: vigilancia en vivo, análisis, demostración,
  informe ejecutivo (PDF), recolección de eventos de Windows, autodiagnóstico y
  aprendizaje de lo normal. No instala nada ni cambia la configuración del equipo.
  Ábrelo con doble clic en Iniciar-VIGIA-SOC.bat, o:
    powershell -ExecutionPolicy Bypass -File .\VIGIA-SOC.ps1
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root
$Db = 'data\real.db'
$Port = 8765

# --- Detectar Python -------------------------------------------------------
function Get-Python {
  foreach ($c in @(@('py','-3'), @('python'), @('python3'))) {
    try { & $c[0] @($c[1..($c.Length-1)]) --version *> $null; if ($LASTEXITCODE -eq 0) { return $c } } catch { }
  }
  return $null
}
$Py = Get-Python
if (-not $Py) {
  Write-Host ''
  Write-Host '  No se encontro Python.' -ForegroundColor Red
  Write-Host '  Instalalo desde https://www.python.org/downloads/ y marca "Add Python to PATH".'
  Write-Host ''
  Read-Host 'Pulsa Enter para salir'; exit 1
}
function Invoke-Vigia([string[]]$VigiaArgs) { & $Py[0] @($Py[1..($Py.Length-1)]) '-m' 'vigia_soc' @VigiaArgs }

# --- Liberar el puerto del panel (por si quedo otra ventana) ---------------
function Clear-Port([int]$p) {
  try {
    $lines = netstat -ano | Select-String ":$p\s" | Select-String 'LISTENING'
    foreach ($ln in $lines) {
      $procId = ($ln.ToString() -split '\s+')[-1]
      if ($procId -match '^\d+$') { taskkill /F /PID $procId *> $null }
    }
  } catch { }
}

function Show-Header {
  Clear-Host
  Write-Host ''
  Write-Host '   ===============================================' -ForegroundColor DarkCyan
  Write-Host '            V I G I A - S O C'               -ForegroundColor Cyan
  Write-Host '        Centro de Operaciones de Seguridad'  -ForegroundColor Gray
  Write-Host '   ===============================================' -ForegroundColor DarkCyan
  Write-Host ''
}

function Show-Menu {
  Show-Header
  Write-Host '    [1]  Vigilancia en vivo      ' -NoNewline -ForegroundColor White; Write-Host '(vigila tu red y tu equipo y te avisa)' -ForegroundColor DarkGray
  Write-Host '    [2]  Analizar ahora          ' -NoNewline -ForegroundColor White; Write-Host '(una foto de tu equipo y tu red)' -ForegroundColor DarkGray
  Write-Host '    [3]  Ver demostracion        ' -NoNewline -ForegroundColor White; Write-Host '(datos de laboratorio)' -ForegroundColor DarkGray
  Write-Host '    [4]  Informe ejecutivo (PDF) ' -NoNewline -ForegroundColor White; Write-Host '(resumen para imprimir/compartir)' -ForegroundColor DarkGray
  Write-Host '    [5]  Recolectar eventos Windows ' -NoNewline -ForegroundColor White; Write-Host '(logs reales -> analisis)' -ForegroundColor DarkGray
  Write-Host '    [6]  Autodiagnostico         ' -NoNewline -ForegroundColor White; Write-Host '(revisa que todo este listo)' -ForegroundColor DarkGray
  Write-Host '    [7]  Marcar todo como normal ' -NoNewline -ForegroundColor White; Write-Host '(deja de avisar de lo actual)' -ForegroundColor DarkGray
  Write-Host '    [8]  Salir' -ForegroundColor White
  Write-Host ''
}

while ($true) {
  Show-Menu
  $op = Read-Host '   Elige una opcion (1-8) y presiona Enter'
  switch ($op) {
    '1' {
      Clear-Port $Port
      Write-Host ''
      Write-Host '  Vigilancia en vivo: revisa tu red y tus puertos cada minuto y te avisa.' -ForegroundColor Gray
      Write-Host '  Se abrira el panel en el navegador. Deja esta ventana abierta (Ctrl+C para detener).' -ForegroundColor Gray
      Write-Host ''
      Invoke-Vigia @('--db', $Db, 'vigilar', '--panel', '--intervalo', '60')
    }
    '2' {
      Write-Host ''
      Write-Host '  Analizando tu equipo y tu red (solo lectura)...' -ForegroundColor Gray
      Invoke-Vigia @('--db', $Db, 'escanear')
      Clear-Port $Port
      Write-Host ''
      Write-Host "  Abriendo panel en http://127.0.0.1:$Port  (Ctrl+C para cerrar)" -ForegroundColor Gray
      Start-Process "http://127.0.0.1:$Port"
      Invoke-Vigia @('--db', $Db, 'serve')
    }
    '3' {
      Write-Host ''
      Invoke-Vigia @('demo')
      Clear-Port $Port
      Write-Host "  Abriendo panel en http://127.0.0.1:$Port  (Ctrl+C para cerrar)" -ForegroundColor Gray
      Start-Process "http://127.0.0.1:$Port"
      Invoke-Vigia @('serve')
    }
    '4' {
      Write-Host ''
      Write-Host '  Generando informe ejecutivo a partir del ultimo analisis...' -ForegroundColor Gray
      Invoke-Vigia @('--db', $Db, 'informe', '--out', 'data\informe.html', '--abrir')
      Write-Host ''
      Write-Host '  En el navegador: boton "Imprimir / Guardar como PDF".' -ForegroundColor Gray
      Read-Host '  Pulsa Enter para volver al menu'
    }
    '5' {
      Write-Host ''
      Write-Host '  Recolectando eventos del Registro de Windows (solo lectura)...' -ForegroundColor Gray
      Write-Host '  Sugerencia: para incluir inicios de sesion y procesos, abre como Administrador.' -ForegroundColor DarkGray
      & "$Root\collectors\windows_collect.ps1" -Hours 24 -OutputPath 'data\windows.jsonl'
      Write-Host '  Incorporando al analisis...' -ForegroundColor Gray
      Invoke-Vigia @('--db', $Db, 'ingest', 'data\windows.jsonl')
      Invoke-Vigia @('--db', $Db, 'analyze')
      Write-Host '  Listo. Usa la opcion 2 o 4 para ver el panel o el informe.' -ForegroundColor Green
      Read-Host '  Pulsa Enter para volver al menu'
    }
    '6' {
      Write-Host ''
      Invoke-Vigia @('--db', $Db, 'doctor')
      Write-Host ''
      Read-Host '  Pulsa Enter para volver al menu'
    }
    '7' {
      Write-Host ''
      Write-Host '  Marcando los dispositivos y puertos actuales como "lo normal"...' -ForegroundColor Gray
      Invoke-Vigia @('--db', $Db, 'aprender')
      Write-Host ''
      Read-Host '  Pulsa Enter para volver al menu'
    }
    '8' { break }
    default { }
  }
}
