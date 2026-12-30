<#
.SYNOPSIS
  Instala (o quita) una tarea programada de Windows que corre el colector de
  VIGIA-SOC cada cierto tiempo y vuelca la telemetria a la base de datos.
.DESCRIPTION
  Convierte la foto por ejecucion del colector en vigilancia periodica, sin
  depender de que el operador lo lance a mano. La tarea ejecuta
  collectors\windows_collect.ps1 y luego `python -m vigia_soc ... ingest`.

  SOLO crea una tarea programada; no abre puertos, no instala servicios ni toca
  el firewall. DRY-RUN por defecto: sin -Execute solo muestra lo que haria.

  Dot-sourceable: `. .\Install-VigiaCollector.ps1` solo define funciones.
.EXAMPLE
  # Ver que tarea se crearia (no cambia nada):
  .\collectors\Install-VigiaCollector.ps1 -Action install -IntervalMinutes 30
.EXAMPLE
  # Crear la tarea de verdad (requiere administrador):
  .\collectors\Install-VigiaCollector.ps1 -Action install -Database .\data\real.db -Execute
.EXAMPLE
  .\collectors\Install-VigiaCollector.ps1 -Action uninstall -Execute
.NOTES
  Guardar como UTF-8 CON BOM (Windows PowerShell 5.1).
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
  [ValidateSet('install', 'uninstall', 'show')][string]$Action = 'show',
  [ValidateRange(1, 1440)][int]$IntervalMinutes = 60,
  [string]$TaskName = 'VIGIA-SOC Colector',
  [string]$Database = '.\data\real.db',
  [string]$OutputPath = '.\data\windows.jsonl',
  [string]$Python = 'py -3',
  [switch]$Execute
)
Set-StrictMode -Version Latest

function Get-VigiaPythonFromVersionText {
  <# Extrae "X.Y.Z" de la salida de `python --version`. Vacio si no hay version. #>
  param([string]$Text)
  if ($Text -and ($Text -match '(\d+\.\d+\.\d+)')) { return $matches[1] }
  return ''
}

function New-VigiaCollectorTaskSpec {
  <# Arma (sin registrar nada) la especificacion de la tarea programada. #>
  [CmdletBinding()]
  param(
    [string]$TaskName = 'VIGIA-SOC Colector',
    [ValidateRange(1, 1440)][int]$IntervalMinutes = 60,
    [string]$Collector = '',
    [string]$Database = '.\data\real.db',
    [string]$OutputPath = '.\data\windows.jsonl',
    [string]$Python = 'py -3'
  )
  if (-not $Collector) {
    $root = if ($PSScriptRoot) { $PSScriptRoot } else { '.' }
    $Collector = Join-Path $root 'windows_collect.ps1'
  }
  # La accion: corre el colector en modo eventos y luego ingesta en la base.
  $inner = "& '$Collector' -Mode eventos -OutputPath '$OutputPath'; " +
  "$Python -m vigia_soc --db '$Database' ingest '$OutputPath'"
  $command = "powershell.exe -NoProfile -ExecutionPolicy Bypass -Command `"$inner`""

  return [PSCustomObject]@{
    TaskName        = $TaskName
    IntervalMinutes = $IntervalMinutes
    Collector       = $Collector
    Database        = $Database
    OutputPath      = $OutputPath
    Command         = $command
    Description     = "VIGIA-SOC: recoleccion periodica de telemetria de Windows cada $IntervalMinutes min."
  }
}

function Invoke-VigiaSchtasks {
  <# Costura: ejecuta schtasks.exe. Se intercepta con Mock en las pruebas. #>
  param([string[]]$Arguments)
  & schtasks.exe @Arguments | Out-Null
  return ($LASTEXITCODE -eq 0)
}

function Register-VigiaCollectorTask {
  [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
  param([Parameter(Mandatory = $true)][PSCustomObject]$Spec)

  $taskArgs = @(
    '/Create',
    '/TN', $Spec.TaskName,
    '/TR', $Spec.Command,
    '/SC', 'MINUTE',
    '/MO', [string]$Spec.IntervalMinutes,
    '/F'
  )
  $executed = $false; $ok = $true; $msg = ''
  if ($PSCmdlet.ShouldProcess($Spec.TaskName, "Registrar tarea programada cada $($Spec.IntervalMinutes) min")) {
    $ok = [bool](Invoke-VigiaSchtasks $taskArgs)
    $executed = $true
    $msg = if ($ok) { "Tarea '$($Spec.TaskName)' registrada (cada $($Spec.IntervalMinutes) min)." }
    else { 'No se pudo registrar la tarea (requiere administrador).' }
  }
  else {
    $msg = "Simulado (dry-run): se crearia la tarea '$($Spec.TaskName)'. Usa -Execute para aplicarlo."
  }
  return [PSCustomObject]@{ Ok = $ok; Executed = $executed; TaskName = $Spec.TaskName; Message = $msg }
}

function Unregister-VigiaCollectorTask {
  [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
  param([Parameter(Mandatory = $true)][string]$TaskName)

  $executed = $false; $ok = $true; $msg = ''
  if ($PSCmdlet.ShouldProcess($TaskName, 'Quitar la tarea programada')) {
    $ok = [bool](Invoke-VigiaSchtasks @('/Delete', '/TN', $TaskName, '/F'))
    $executed = $true
    $msg = if ($ok) { "Tarea '$TaskName' eliminada." } else { "No se pudo quitar la tarea (requiere administrador o no existe)." }
  }
  else { $msg = "Simulado (dry-run): se quitaria la tarea '$TaskName'." }
  return [PSCustomObject]@{ Ok = $ok; Executed = $executed; TaskName = $TaskName; Message = $msg }
}

# --- Dispatcher (solo si NO se hace dot-source) ----------------------------

if ($MyInvocation.InvocationName -ne '.') {
  switch ($Action) {
    'show' {
      $spec = New-VigiaCollectorTaskSpec -TaskName $TaskName -IntervalMinutes $IntervalMinutes -Database $Database -OutputPath $OutputPath -Python $Python
      Write-Host 'Tarea programada que se instalaria (VIGIA-SOC):' -ForegroundColor Cyan
      Write-Host "  Nombre    : $($spec.TaskName)"
      Write-Host "  Cada      : $($spec.IntervalMinutes) min"
      Write-Host "  Comando   : $($spec.Command)"
      Write-Host 'Usa -Action install -Execute para crearla.' -ForegroundColor Yellow
    }
    'install' {
      $spec = New-VigiaCollectorTaskSpec -TaskName $TaskName -IntervalMinutes $IntervalMinutes -Database $Database -OutputPath $OutputPath -Python $Python
      Write-Host "Tarea: $($spec.TaskName) — cada $($spec.IntervalMinutes) min" -ForegroundColor Cyan
      if (-not $Execute) {
        Write-Host 'Modo simulacro: no se registro nada. Agrega -Execute para crearla.' -ForegroundColor Yellow
      }
      else {
        $r = Register-VigiaCollectorTask -Spec $spec
        Write-Host $r.Message -ForegroundColor $(if ($r.Ok) { 'Green' } else { 'Red' })
      }
    }
    'uninstall' {
      if (-not $Execute) {
        Write-Host "Modo simulacro: se quitaria la tarea '$TaskName'. Agrega -Execute." -ForegroundColor Yellow
      }
      else {
        $r = Unregister-VigiaCollectorTask -TaskName $TaskName
        Write-Host $r.Message -ForegroundColor $(if ($r.Ok) { 'Green' } else { 'Red' })
      }
    }
  }
}
