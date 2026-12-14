<#
.SYNOPSIS
  VIGIA-SOC - "Analizar esta PC": telemetria real de este Windows en JSONL. Solo lectura.
.DESCRIPTION
  Recolecta, SIN modificar nada y SIN requerir administrador:
   - Procesos en ejecucion (con proceso padre y linea de comandos).
   - Tareas programadas con accion sospechosa (indicio de persistencia).
   - Conexiones de red establecidas (a donde habla el equipo).
   - Inicios de sesion recientes del registro de Seguridad (si estan disponibles).
  No ejecuta ni bloquea nada. Revisa el JSONL antes de compartirlo (contiene datos del equipo).
.EXAMPLE
  .\collectors\windows_scan.ps1 -OutputPath .\data\mi_pc.jsonl
#>
[CmdletBinding()]
param(
  [ValidateRange(1,5000)][int]$MaxProcs = 500,
  [string]$OutputPath = '.\data\mi_pc.jsonl'
)
$ErrorActionPreference = 'Stop'

$parentDir = Split-Path -Parent $OutputPath
if ($parentDir -and !(Test-Path $parentDir)) { New-Item -ItemType Directory -Path $parentDir -Force | Out-Null }
$utf8 = New-Object System.Text.UTF8Encoding($false)
$stream = New-Object System.IO.StreamWriter($OutputPath, $false, $utf8)
$hostName = $env:COMPUTERNAME
$nowUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
$total = 0

function Write-Ev($obj) {
  $script:total++
  $script:stream.WriteLine(($obj | ConvertTo-Json -Compress -Depth 5))
}

# ---------- 1) Procesos en ejecucion (todos los programas) ----------
try {
  $procs = @(Get-CimInstance Win32_Process -ErrorAction Stop)
  $byPid = @{}
  foreach ($p in $procs) { $byPid[[int]$p.ProcessId] = [string]$p.Name }
  $count = 0
  foreach ($p in $procs) {
    if ($count -ge $MaxProcs) { break }
    $count++
    $exe = if ($p.ExecutablePath) { [string]$p.ExecutablePath } else { [string]$p.Name }
    $parentName = ''
    if ($null -ne $p.ParentProcessId -and $byPid.ContainsKey([int]$p.ParentProcessId)) { $parentName = [string]$byPid[[int]$p.ParentProcessId] }
    $cmd = if ($p.CommandLine) { [string]$p.CommandLine } else { '' }
    $isPwsh = ($exe -match '(?i)(powershell|pwsh)')
    $encoded = ($isPwsh -and ($cmd -match '(?i)\s[-/]e(nc(odedcommand)?)?\b'))
    $ts = $nowUtc
    if ($p.CreationDate) { try { $ts = ([datetime]$p.CreationDate).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { } }
    $cmdShort = if ($cmd.Length -gt 200) { $cmd.Substring(0,200) } else { $cmd }
    Write-Ev @{
      timestamp = $ts; source = 'windows'; kind = 'process_start'; host = $hostName
      process = $exe; parent_process = $parentName; simulated = $false
      details = @{ pid = [int]$p.ProcessId; encoded_command = [bool]$encoded; cmdline = [string]$cmdShort }
    }
  }
} catch { }

# ---------- 2) Tareas programadas con accion sospechosa ----------
# Filtro ESTRECHO a proposito: una tarea legitima que usa powershell o vive en
# \ProgramData NO es sospechosa. Solo se marcan binarios de abuso clasicos (LOLBins),
# rutas transitorias de usuario (Temp/Descargas/Public) o PowerShell codificado.
try {
  $lolbin = '(?i)\b(mshta|regsvr32|certutil|bitsadmin|wscript|cscript)\b'
  $transient = '(?i)(\\AppData\\Local\\Temp\\|\\Downloads\\|\\Public\\|\\Temp\\|\\Users\\Public\\)'
  $encodedPS = '(?i)(powershell|pwsh).*\s[-/]e(nc(odedcommand)?)?\b'
  foreach ($t in (Get-ScheduledTask -ErrorAction Stop)) {
    foreach ($a in @($t.Actions)) {
      $ex = [string]$a.Execute
      $ar = [string]$a.Arguments
      if (-not $ex) { continue }
      if (($ex -match $lolbin) -or ($ar -match $lolbin) -or ($ex -match $transient) -or ($ar -match $transient) -or ($ex -match $encodedPS) -or ($ar -match $encodedPS)) {
        $argShort = if ($ar.Length -gt 180) { $ar.Substring(0,180) } else { $ar }
        Write-Ev @{
          timestamp = $nowUtc; source = 'windows'; kind = 'scheduled_task_created'; host = $hostName
          process = $ex; simulated = $false
          details = @{ task = [string]$t.TaskName; args = $argShort }
        }
      }
    }
  }
} catch { }

# ---------- 3) Conexiones de red establecidas ----------
try {
  $procById = @{}
  foreach ($pr in (Get-Process -ErrorAction SilentlyContinue)) { $procById[[int]$pr.Id] = [string]$pr.ProcessName }
  foreach ($c in (Get-NetTCPConnection -State Established -ErrorAction Stop)) {
    $rip = [string]$c.RemoteAddress
    if ([string]::IsNullOrWhiteSpace($rip)) { continue }
    if ($rip -eq '0.0.0.0' -or $rip -eq '127.0.0.1' -or $rip -eq '::' -or $rip -eq '::1') { continue }
    if ($rip -like 'fe80:*') { continue }
    $parsed = $null
    if (-not [System.Net.IPAddress]::TryParse($rip, [ref]$parsed)) { continue }
    $pn = ''
    if ($null -ne $c.OwningProcess -and $procById.ContainsKey([int]$c.OwningProcess)) { $pn = [string]$procById[[int]$c.OwningProcess] }
    Write-Ev @{
      timestamp = $nowUtc; source = 'windows'; kind = 'net_connection'; host = $hostName
      dst_ip = $rip; dst_port = [int]$c.RemotePort; process = $pn; simulated = $false
      details = @{ local_port = [int]$c.LocalPort }
    }
  }
} catch { }

# ---------- 4) Inicios de sesion recientes (si el registro es accesible) ----------
try {
  $events = Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4624,4625; StartTime=(Get-Date).AddHours(-24)} -MaxEvents 200 -ErrorAction Stop
  foreach ($ev in $events) {
    [xml]$xml = $ev.ToXml()
    $f = @{}
    foreach ($n in $xml.Event.EventData.Data) { if ($n.Name) { $f[[string]$n.Name] = [string]$n.InnerText } }
    if ($ev.Id -eq 4625) { $kind = 'auth_failure' } else { $kind = 'auth_success' }
    $user = if ($f.ContainsKey('TargetUserName')) { [string]$f['TargetUserName'] } else { '' }
    $rec = @{
      timestamp = $ev.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
      source = 'windows'; kind = $kind; host = $hostName; user = $user; simulated = $false
      details = @{ windows_event_id = [int]$ev.Id }
    }
    if ($f.ContainsKey('IpAddress')) {
      $pp = $null
      if ([System.Net.IPAddress]::TryParse($f['IpAddress'], [ref]$pp)) { $rec['src_ip'] = [string]$f['IpAddress'] }
    }
    Write-Ev $rec
  }
} catch { }

$stream.Close()
Write-Host "VIGIA-SOC: $total eventos reales exportados en $OutputPath"
