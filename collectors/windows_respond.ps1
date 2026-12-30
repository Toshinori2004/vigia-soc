<#
.SYNOPSIS
  Respuesta y contencion SUPERVISADA en Windows para VIGIA-SOC.
.DESCRIPTION
  Espejo en Windows del responder de Linux: acciones de contencion de alto valor
  para un SOC, pero SIEMPRE con humano en el bucle y en modo simulacro por
  defecto. VIGIA-SOC no actua por su cuenta.

  Acciones:
    block_ip     : bloquea una IP atacante con una regla de firewall de Windows
                   (reversible con unblock_ip).
    unblock_ip   : quita la regla de bloqueo creada por block_ip.
    kill_process : finaliza un proceso por PID (contencion; NO reversible).
    isolate      : aisla el equipo de la red dejando solo lo imprescindible
                   (reversible con unisolate). Accion fuerte: pensada para un
                   incidente confirmado.
    unisolate    : revierte el aislamiento.

  CANDADOS (misma filosofia que vigia_soc/actions.py):
    * DRY-RUN POR DEFECTO. Sin -Execute solo imprime el PLAN; no cambia nada.
    * Respeta -WhatIf / -Confirm en cada accion destructiva.
    * Nunca bloquea una IP propia, el loopback ni 0.0.0.0 (no te encierras).
    * Nunca finaliza los PID del sistema (0-4) ni el propio proceso.
    * Deja un registro JSONL append-only de lo que se hizo (auditoria).

  Este modulo es dot-sourceable: al cargarlo con `. .\windows_respond.ps1` solo
  define funciones (no ejecuta nada), para poder probarlo con Pester.
.EXAMPLE
  # Ver el plan (no cambia nada):
  .\collectors\windows_respond.ps1 -Action block_ip -Ip 203.0.113.7
.EXAMPLE
  # Aplicar de verdad (pide confirmacion, requiere administrador):
  .\collectors\windows_respond.ps1 -Action block_ip -Ip 203.0.113.7 -Execute
.EXAMPLE
  # Finalizar un proceso ya confirmado como malicioso:
  .\collectors\windows_respond.ps1 -Action kill_process -ProcessId 40212 -Execute
.NOTES
  Guardar como UTF-8 CON BOM (Windows PowerShell 5.1 lo exige para los no-ASCII).
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
  [ValidateSet('plan', 'block_ip', 'unblock_ip', 'kill_process', 'isolate', 'unisolate')]
  [string]$Action = 'plan',
  [string]$Ip = '',
  [int]$ProcessId = 0,
  [switch]$Execute,
  [string]$LogPath = '.\data\respuestas.jsonl'
)
Set-StrictMode -Version Latest

# --- Validacion y guardas (logica pura, sin efectos) -----------------------

function Test-VigiaIp {
  <# Devuelve $true solo si la cadena es una IPv4 valida (cuatro octetos 0-255). #>
  param([string]$Ip)
  if ([string]::IsNullOrWhiteSpace($Ip)) { return $false }
  if ($Ip -notmatch '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$') { return $false }
  foreach ($octeto in $Ip.Split('.')) {
    $n = [int]$octeto
    if ($n -lt 0 -or $n -gt 255) { return $false }
  }
  return $true
}

function Test-VigiaBlockableIp {
  <# $false si la IP no se debe bloquear: invalida, loopback, 0.0.0.0,
     broadcast, o una IP propia del equipo (no encerrarse a si mismo). #>
  param([string]$Ip, [string[]]$LocalIps = @())
  if (-not (Test-VigiaIp $Ip)) { return $false }
  if ($Ip -eq '0.0.0.0' -or $Ip -eq '255.255.255.255') { return $false }
  if ($Ip.StartsWith('127.')) { return $false }
  if ($LocalIps -and ($LocalIps -contains $Ip)) { return $false }
  return $true
}

function Get-VigiaProtectedPid {
  <# PID del sistema intocables + el propio proceso (ver actions.py). #>
  return @(0, 1, 2, 3, 4, $PID)
}

function Test-VigiaProtectedPid {
  param([int]$TargetPid, [int[]]$Protected)
  return ($Protected -contains $TargetPid)
}

function Get-VigiaLocalIp {
  <# IPv4 propias del equipo, para no bloquearlas. Degrada a @() si no puede. #>
  try {
    return @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
      Select-Object -ExpandProperty IPAddress)
  }
  catch {
    try {
      return @([System.Net.Dns]::GetHostAddresses($env:COMPUTERNAME) |
        Where-Object { $_.AddressFamily -eq 'InterNetwork' } |
        ForEach-Object { $_.IPAddressToString })
    }
    catch { return @() }
  }
}

# --- Plan (describe la accion sin ejecutarla) ------------------------------

function New-VigiaResponsePlan {
  <# Devuelve un objeto-plan: que haria la accion, su comando y si es reversible.
     NO ejecuta nada. Lanza excepcion ante una accion desconocida. #>
  param([string]$Action, [hashtable]$Target = @{})

  $ip = if ($Target.ContainsKey('ip')) { [string]$Target['ip'] } else { '' }
  $tpid = if ($Target.ContainsKey('pid')) { [int]$Target['pid'] } else { 0 }
  $rule = if ($Target.ContainsKey('rule') -and $Target['rule']) { [string]$Target['rule'] } else { "VIGIA-SOC bloqueo $ip" }

  switch ($Action) {
    'block_ip' {
      return [PSCustomObject]@{
        Action     = 'block_ip'
        Summary    = "Bloquear la IP $ip con una regla de firewall de entrada y salida."
        Command    = "netsh advfirewall firewall add rule name=`"$rule`" dir=in action=block remoteip=$ip"
        Reversible = $true
        Risk       = 'Media'
        Target     = $ip
      }
    }
    'unblock_ip' {
      return [PSCustomObject]@{
        Action     = 'unblock_ip'
        Summary    = "Quitar la regla de bloqueo de la IP $ip."
        Command    = "netsh advfirewall firewall delete rule name=`"$rule`""
        Reversible = $true
        Risk       = 'Baja'
        Target     = $ip
      }
    }
    'kill_process' {
      return [PSCustomObject]@{
        Action     = 'kill_process'
        Summary    = "Finalizar el proceso con PID $tpid."
        Command    = "Stop-Process -Id $tpid -Force"
        Reversible = $false
        Risk       = 'Alta'
        Target     = $tpid
      }
    }
    'isolate' {
      return [PSCustomObject]@{
        Action     = 'isolate'
        Summary    = 'Aislar el equipo de la red (bloquear todo el trafico salvo lo imprescindible).'
        Command    = 'netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound'
        Reversible = $true
        Risk       = 'Alta'
        Target     = $env:COMPUTERNAME
      }
    }
    'unisolate' {
      return [PSCustomObject]@{
        Action     = 'unisolate'
        Summary    = 'Revertir el aislamiento (restaurar la politica por defecto del firewall).'
        Command    = 'netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound'
        Reversible = $true
        Risk       = 'Baja'
        Target     = $env:COMPUTERNAME
      }
    }
    default {
      throw "Accion desconocida: '$Action'. Validas: block_ip, unblock_ip, kill_process, isolate, unisolate."
    }
  }
}

function Format-VigiaResponsePlan {
  <# Representacion legible de un plan, para mostrarselo al operador. #>
  param([PSCustomObject]$Plan)
  $rev = if ($Plan.Reversible) { 'si' } else { 'NO' }
  return @(
    "  Accion     : $($Plan.Action)",
    "  Objetivo   : $($Plan.Target)",
    "  Que hace   : $($Plan.Summary)",
    "  Comando    : $($Plan.Command)",
    "  Reversible : $rev   Riesgo: $($Plan.Risk)"
  ) -join [Environment]::NewLine
}

# --- Costuras de efecto (se interceptan con Mock en las pruebas) -----------

function Invoke-VigiaNetshBlock {
  <# Crea la regla de firewall real. Aislada para poder probar sin tocar el SO. #>
  param([string]$Ip, [string]$RuleName)
  & netsh advfirewall firewall add rule name="$RuleName" dir=in action=block remoteip=$Ip | Out-Null
  $okIn = ($LASTEXITCODE -eq 0)
  & netsh advfirewall firewall add rule name="$RuleName (out)" dir=out action=block remoteip=$Ip | Out-Null
  return ($okIn -and ($LASTEXITCODE -eq 0))
}

function Invoke-VigiaNetshUnblock {
  param([string]$RuleName)
  & netsh advfirewall firewall delete rule name="$RuleName" | Out-Null
  & netsh advfirewall firewall delete rule name="$RuleName (out)" | Out-Null
  return $true
}

function Write-VigiaResponseLog {
  <# Registro append-only (JSONL) de cada accion para auditoria. #>
  param([string]$LogPath, [PSCustomObject]$Record)
  try {
    $dir = Split-Path -Parent $LogPath
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $line = $Record | ConvertTo-Json -Compress -Depth 5
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $sw = New-Object System.IO.StreamWriter($LogPath, $true, $utf8)
    try { $sw.WriteLine($line) } finally { $sw.Dispose() }
  }
  catch { Write-Warning "No se pudo escribir el registro de respuesta: $($_.Exception.Message)" }
}

# --- Acciones publicas (supervisadas; honran -WhatIf/-Confirm) -------------

function Block-VigiaIp {
  [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
  param([Parameter(Mandatory = $true)][string]$IpAddress, [string]$RuleName = '')

  if (-not $RuleName) { $RuleName = "VIGIA-SOC bloqueo $IpAddress" }
  if (-not (Test-VigiaIp $IpAddress)) {
    return [PSCustomObject]@{ Ok = $false; Executed = $false; Action = 'block_ip'
      Message = "IP con formato invalido: '$IpAddress'."; Plan = $null
    }
  }
  if (-not (Test-VigiaBlockableIp $IpAddress (Get-VigiaLocalIp))) {
    return [PSCustomObject]@{ Ok = $false; Executed = $false; Action = 'block_ip'
      Message = "No se bloquea '$IpAddress': es loopback, 0.0.0.0 o una IP propia del equipo."; Plan = $null
    }
  }
  $plan = New-VigiaResponsePlan 'block_ip' @{ ip = $IpAddress; rule = $RuleName }
  $executed = $false; $ok = $true; $msg = ''
  if ($PSCmdlet.ShouldProcess($IpAddress, 'Bloquear IP en el firewall de Windows')) {
    $res = Invoke-VigiaNetshBlock $IpAddress $RuleName
    $executed = $true; $ok = [bool]$res
    $msg = if ($ok) { "IP $IpAddress bloqueada (regla '$RuleName')." }
    else { 'No se pudo crear la regla (requiere administrador).' }
  }
  else {
    $msg = "Simulado (dry-run): se bloquearia $IpAddress. Usa -Execute para aplicarlo."
  }
  return [PSCustomObject]@{ Ok = $ok; Executed = $executed; Action = 'block_ip'; Message = $msg; Plan = $plan }
}

function Unblock-VigiaIp {
  [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
  param([Parameter(Mandatory = $true)][string]$IpAddress, [string]$RuleName = '')

  if (-not $RuleName) { $RuleName = "VIGIA-SOC bloqueo $IpAddress" }
  if (-not (Test-VigiaIp $IpAddress)) {
    return [PSCustomObject]@{ Ok = $false; Executed = $false; Action = 'unblock_ip'
      Message = "IP con formato invalido: '$IpAddress'."; Plan = $null
    }
  }
  $plan = New-VigiaResponsePlan 'unblock_ip' @{ ip = $IpAddress; rule = $RuleName }
  $executed = $false; $ok = $true; $msg = ''
  if ($PSCmdlet.ShouldProcess($IpAddress, 'Quitar la regla de bloqueo')) {
    [void](Invoke-VigiaNetshUnblock $RuleName)
    $executed = $true; $msg = "Regla de bloqueo de $IpAddress eliminada."
  }
  else { $msg = "Simulado (dry-run): se quitaria el bloqueo de $IpAddress." }
  return [PSCustomObject]@{ Ok = $ok; Executed = $executed; Action = 'unblock_ip'; Message = $msg; Plan = $plan }
}

function Stop-VigiaProcess {
  # ConfirmImpact Medium (no fuerza prompt): la puerta humana es el -Execute del
  # dispatcher y el rechazo de PIDs protegidos, igual que vigia_soc/actions.py.
  [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
  param([Parameter(Mandatory = $true)][int]$ProcessId)

  if (Test-VigiaProtectedPid $ProcessId (Get-VigiaProtectedPid)) {
    return [PSCustomObject]@{ Ok = $false; Executed = $false; Action = 'kill_process'
      Message = "PID $ProcessId protegido del sistema; no se finaliza."; Plan = $null
    }
  }
  $plan = New-VigiaResponsePlan 'kill_process' @{ pid = $ProcessId }
  $executed = $false; $ok = $true; $msg = ''
  if ($PSCmdlet.ShouldProcess("PID $ProcessId", 'Finalizar proceso')) {
    try {
      Stop-Process -Id $ProcessId -Force -ErrorAction Stop
      $executed = $true; $ok = $true; $msg = "Proceso $ProcessId finalizado."
    }
    catch {
      $executed = $true; $ok = $false; $msg = $_.Exception.Message
    }
  }
  else { $msg = "Simulado (dry-run): se finalizaria el PID $ProcessId." }
  return [PSCustomObject]@{ Ok = $ok; Executed = $executed; Action = 'kill_process'; Message = $msg; Plan = $plan }
}

# --- Dispatcher de linea de comandos (solo si NO se hace dot-source) --------

if ($MyInvocation.InvocationName -ne '.') {
  if ($Action -eq 'plan') {
    Write-Host 'VIGIA-SOC — respuesta supervisada. Elige una accion:' -ForegroundColor Cyan
    Write-Host '  -Action block_ip     -Ip <IP>          [-Execute]'
    Write-Host '  -Action unblock_ip   -Ip <IP>          [-Execute]'
    Write-Host '  -Action kill_process -ProcessId <PID>  [-Execute]'
    Write-Host '  -Action isolate | unisolate            [-Execute]'
    Write-Host 'Sin -Execute solo se muestra el PLAN; no se cambia nada.' -ForegroundColor Yellow
    return
  }

  # Arma el plan para mostrarlo siempre.
  $target = @{}
  if ($Ip) { $target['ip'] = $Ip }
  if ($ProcessId) { $target['pid'] = $ProcessId }
  $plan = New-VigiaResponsePlan $Action $target
  Write-Host 'PLAN DE RESPUESTA (VIGIA-SOC):' -ForegroundColor Cyan
  Write-Host (Format-VigiaResponsePlan $plan)

  if (-not $Execute) {
    Write-Host 'Modo simulacro: no se aplico nada. Agrega -Execute para ejecutarlo.' -ForegroundColor Yellow
    return
  }

  # Ejecuta la accion elegida (cada una pide confirmacion segun su ConfirmImpact).
  $result = switch ($Action) {
    'block_ip' { Block-VigiaIp -IpAddress $Ip }
    'unblock_ip' { Unblock-VigiaIp -IpAddress $Ip }
    'kill_process' { Stop-VigiaProcess -ProcessId $ProcessId }
    'isolate' {
      if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'AISLAR el equipo de la red')) {
        & netsh advfirewall set allprofiles firewallpolicy blockinbound, blockoutbound | Out-Null
        [PSCustomObject]@{ Ok = ($LASTEXITCODE -eq 0); Executed = $true; Action = 'isolate'
          Message = 'Equipo aislado. Revierte con -Action unisolate.'; Plan = $plan
        }
      }
      else { [PSCustomObject]@{ Ok = $true; Executed = $false; Action = 'isolate'; Message = 'Simulado.'; Plan = $plan } }
    }
    'unisolate' {
      & netsh advfirewall set allprofiles firewallpolicy blockinbound, allowoutbound | Out-Null
      [PSCustomObject]@{ Ok = ($LASTEXITCODE -eq 0); Executed = $true; Action = 'unisolate'
        Message = 'Aislamiento revertido.'; Plan = $plan
      }
    }
  }

  $stamp = (Get-Date).ToString('o')
  Write-VigiaResponseLog $LogPath ([PSCustomObject]@{
      timestamp = $stamp; host = $env:COMPUTERNAME; action = $result.Action
      target = $plan.Target; executed = $result.Executed; ok = $result.Ok; message = $result.Message
    })
  $color = if ($result.Ok) { 'Green' } else { 'Red' }
  Write-Host $result.Message -ForegroundColor $color
}
