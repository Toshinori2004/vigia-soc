<#
.SYNOPSIS
  VIGIA-SOC - "Analizar esta PC": telemetria real de este Windows en JSONL. Solo lectura.
.DESCRIPTION
  Recolecta, SIN modificar nada y SIN requerir administrador (salvo donde se indica):
   - Procesos en ejecucion (con proceso padre y linea de comandos).
   - Tareas programadas con accion sospechosa (indicio de persistencia).
   - Conexiones de red establecidas (a donde habla el equipo).
   - Inicios de sesion recientes del registro de Seguridad (si estan disponibles).
   - PowerShell ofuscado: bloques de script sospechosos (registro Operational, evento 4104).
   - Servicios recien instalados (registro System, evento 7045): posible persistencia.
   - Cuentas nuevas o agregadas a Administradores (registro Seguridad, 4720/4728/4732; requiere admin).
   - Estado de las defensas: antivirus en tiempo real (Microsoft Defender) y firewall.
   - Borrado de registros de eventos (Seguridad 1102, System 104): indicio anti-forense.
   - Arranque automatico sospechoso (claves Run/RunOnce del registro): posible persistencia.
   - Exclusiones de Microsoft Defender (Get-MpPreference): posible evasion.
   - Persistencia por suscripcion de eventos WMI (root\subscription): tecnica sigilosa.
  No ejecuta ni bloquea nada. Revisa el JSONL antes de compartirlo (contiene datos del equipo).
  Nota: 4104 solo trae datos si el "Script Block Logging" esta activado; 4720/4728/4732
  requieren privilegios de administrador. Si falta permiso o registro, esa seccion se omite sin fallar.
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

# ---------- 5) PowerShell ofuscado (registro Operational, evento 4104) ----------
# Solo trae datos si el "Script Block Logging" esta activado. Se filtra a indicios
# de ofuscacion/descarga en memoria para no exportar scripts legitimos.
try {
  # Indicios FUERTES de "cradle" de descarga/ejecucion en memoria (mismos que la regla R22).
  $rx = '(?i)(downloadstring|downloadfile|downloaddata|net\.webclient|reflection\.assembly|::load\(|-encodedcommand)'
  $vistosPS = @{}
  foreach ($ev in (Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104; StartTime=(Get-Date).AddHours(-24)} -MaxEvents 150 -ErrorAction Stop)) {
    $txt = [string]$ev.Message
    if (-not $txt) { continue }
    $m = [regex]::Match($txt, $rx)
    if (-not $m.Success) { continue }
    # Guarda un fragmento ALREDEDOR de la coincidencia para que el token quede visible.
    $start = [Math]::Max(0, $m.Index - 40)
    $len = [Math]::Min(220, $txt.Length - $start)
    $short = $txt.Substring($start, $len)
    $sig = $short.Trim()
    if ($vistosPS.ContainsKey($sig)) { continue }
    $vistosPS[$sig] = $true
    Write-Ev @{
      timestamp = $ev.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
      source = 'windows'; kind = 'powershell_script'; host = $hostName; process = 'powershell.exe'; simulated = $false
      details = @{ ps_event = 4104; texto = [string]$short }
    }
  }
} catch { }

# ---------- 6) Servicios recien instalados (registro System, evento 7045) ----------
try {
  foreach ($ev in (Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045; StartTime=(Get-Date).AddHours(-24)} -MaxEvents 80 -ErrorAction Stop)) {
    [xml]$xml = $ev.ToXml()
    $f = @{}
    foreach ($n in $xml.Event.EventData.Data) { if ($n.Name) { $f[[string]$n.Name] = [string]$n.InnerText } }
    $svc = if ($f.ContainsKey('ServiceName')) { [string]$f['ServiceName'] } else { '' }
    $img = if ($f.ContainsKey('ImagePath')) { [string]$f['ImagePath'] } else { '' }
    if (-not $svc) { continue }
    $imgShort = if ($img.Length -gt 200) { $img.Substring(0,200) } else { $img }
    Write-Ev @{
      timestamp = $ev.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
      source = 'windows'; kind = 'persistence'; host = $hostName; process = $imgShort; simulated = $false
      details = @{ tipo = 'servicio (recien instalado)'; nombre = $svc; comando = $imgShort; nuevo = $true }
    }
  }
} catch { }

# ---------- 7) Cuentas nuevas o elevacion a administrador (Seguridad; requiere admin) ----------
try {
  foreach ($ev in (Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4720,4728,4732; StartTime=(Get-Date).AddHours(-24)} -MaxEvents 100 -ErrorAction Stop)) {
    [xml]$xml = $ev.ToXml()
    $f = @{}
    foreach ($n in $xml.Event.EventData.Data) { if ($n.Name) { $f[[string]$n.Name] = [string]$n.InnerText } }
    $ts = $ev.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    if ($ev.Id -eq 4720) {
      $u = if ($f.ContainsKey('TargetUserName')) { [string]$f['TargetUserName'] } else { '' }
      if (-not $u) { continue }
      Write-Ev @{ timestamp = $ts; source = 'windows'; kind = 'account_change'; host = $hostName; user = $u; simulated = $false; details = @{ ev = [int]$ev.Id; accion = 'usuario_creado' } }
    } else {
      $grp = if ($f.ContainsKey('TargetUserName')) { [string]$f['TargetUserName'] } else { '' }
      $mem = if ($f.ContainsKey('MemberName')) { [string]$f['MemberName'] } else { '' }
      if (-not $mem -or $mem -eq '-') { if ($f.ContainsKey('MemberSid')) { $mem = [string]$f['MemberSid'] } }
      $memShort = if ($mem.Length -gt 120) { $mem.Substring(0,120) } else { $mem }
      Write-Ev @{ timestamp = $ts; source = 'windows'; kind = 'account_change'; host = $hostName; user = $memShort; simulated = $false; details = @{ ev = [int]$ev.Id; accion = 'agregado_a_grupo'; grupo = $grp } }
    }
  }
} catch { }

# ---------- 8) Estado de las defensas (antivirus en tiempo real y firewall) ----------
# Emite SIEMPRE un evento de estado (util para el panel). Solo marca "desactivado"
# el antivirus cuando Defender esta claramente apagado (si usas otro antivirus, puede
# reportar Defender en reposo; por eso se exige tiempo-real Y antivirus en falso).
try {
  $avOff = $false; $avText = ''
  try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    if ($mp -and (-not $mp.RealTimeProtectionEnabled) -and (-not $mp.AntivirusEnabled)) {
      $avOff = $true; $avText = 'antivirus en tiempo real (Microsoft Defender)'
    }
  } catch { }
  $fwOff = @()
  try {
    foreach ($p in (Get-NetFirewallProfile -ErrorAction Stop)) {
      if (-not $p.Enabled) { $fwOff += [string]$p.Name }
    }
  } catch { }
  $desact = $avOff -or ($fwOff.Count -gt 0)
  $que = @()
  if ($avOff) { $que += $avText }
  if ($fwOff.Count -gt 0) { $que += ('firewall (perfil ' + ($fwOff -join ', ') + ')') }
  $queTxt = if ($que.Count -gt 0) { $que -join ' y ' } else { 'ninguna (antivirus y firewall activos)' }
  Write-Ev @{
    timestamp = $nowUtc; source = 'windows'; kind = 'defense_status'; host = $hostName; simulated = $false
    details = @{ desactivado = [bool]$desact; que = [string]$queTxt; antivirus = [bool](-not $avOff); firewall = [bool]($fwOff.Count -eq 0) }
  }
} catch { }

# ---------- 9) Borrado de registros de eventos (anti-forense) ----------
# 1102 = se borro el registro de Seguridad; 104 = se borro un registro (System).
# Leer Seguridad requiere admin; si falta, esa parte se omite sin fallar.
try {
  foreach ($pair in @(,@('Security',1102)) + @(,@('System',104))) {
    try {
      foreach ($ev in (Get-WinEvent -FilterHashtable @{LogName=$pair[0]; Id=$pair[1]; StartTime=(Get-Date).AddHours(-24)} -MaxEvents 20 -ErrorAction Stop)) {
        Write-Ev @{
          timestamp = $ev.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
          source = 'windows'; kind = 'log_cleared'; host = $hostName; simulated = $false
          details = @{ registro = [string]$pair[0]; ev = [int]$pair[1] }
        }
      }
    } catch { }
  }
} catch { }

# ---------- 10) Arranque automatico (Run/RunOnce) con indicios sospechosos ----------
# Filtro ESTRECHO a proposito: solo se marca lo que parece abuso (LOLBins, rutas
# transitorias como Temp/Descargas/Public, o PowerShell codificado). Las entradas
# legitimas (apps en Archivos de programa, etc.) NO se reportan, para evitar
# falsos positivos. Las claves de HKCU no requieren administrador.
try {
  $lol = '(?i)\b(mshta|regsvr32|certutil|bitsadmin|wscript|cscript|rundll32)\b'
  $trans = '(?i)(\\Temp\\|\\Downloads\\|\\Users\\Public\\|\\AppData\\Local\\Temp\\)'
  $encPS = '(?i)(powershell|pwsh).*\s[-/]e(nc(odedcommand)?)?\b'
  $keys = @(
    @('HKCU','HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'),
    @('HKCU','HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'),
    @('HKLM','HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'),
    @('HKLM','HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce')
  )
  foreach ($k in $keys) {
    try {
      $item = Get-ItemProperty -Path $k[1] -ErrorAction Stop
      foreach ($prop in $item.PSObject.Properties) {
        if ($prop.Name -like 'PS*') { continue }
        $val = [string]$prop.Value
        if (-not $val) { continue }
        if (($val -match $lol) -or ($val -match $trans) -or ($val -match $encPS)) {
          $valShort = if ($val.Length -gt 200) { $val.Substring(0,200) } else { $val }
          Write-Ev @{
            timestamp = $nowUtc; source = 'windows'; kind = 'autorun'; host = $hostName; simulated = $false
            details = @{ nombre = [string]$prop.Name; comando = $valShort; ubicacion = ($k[0] + '\...\' + (Split-Path $k[1] -Leaf)); sospechoso = $true }
          }
        }
      }
    } catch { }
  }
} catch { }

# ---------- 11) Exclusiones de Microsoft Defender ----------
# Una exclusion puede ser legitima (tu la pusiste) o usarse para ocultar malware.
# Se reporta como senal MEDIA para que el analista la confirme. Se limita el total
# para no inundar el panel si hay muchas exclusiones legitimas.
try {
  $pref = Get-MpPreference -ErrorAction Stop
  $exCount = 0
  foreach ($grupo in @(@('ruta', $pref.ExclusionPath), @('extension', $pref.ExclusionExtension), @('proceso', $pref.ExclusionProcess))) {
    foreach ($valor in @($grupo[1])) {
      if ($exCount -ge 25) { break }
      $v = [string]$valor
      if (-not $v) { continue }
      $exCount++
      $vs = if ($v.Length -gt 200) { $v.Substring(0,200) } else { $v }
      Write-Ev @{
        timestamp = $nowUtc; source = 'windows'; kind = 'av_exclusion'; host = $hostName; simulated = $false
        details = @{ tipo = [string]$grupo[0]; ruta = [string]$vs }
      }
    }
  }
} catch { }

# ---------- 12) Persistencia por suscripcion de eventos WMI ----------
# Lectura pura del namespace root\subscription. Hay muy pocas suscripciones
# legitimas; se omite la de Windows por defecto ("SCM Event Log Consumer").
try {
  foreach ($c in @(Get-CimInstance -Namespace 'root/subscription' -ClassName '__EventConsumer' -ErrorAction Stop)) {
    $nombre = [string]$c.Name
    if ($nombre -eq 'SCM Event Log Consumer') { continue }
    $cmd = ''
    if     ($c.PSObject.Properties['CommandLineTemplate']) { $cmd = [string]$c.CommandLineTemplate }
    elseif ($c.PSObject.Properties['ScriptText'])          { $cmd = [string]$c.ScriptText }
    elseif ($c.PSObject.Properties['ExecutablePath'])      { $cmd = [string]$c.ExecutablePath }
    $cmdShort = if ($cmd.Length -gt 200) { $cmd.Substring(0,200) } else { $cmd }
    $clase = ''
    try { $clase = [string]$c.CimClass.CimClassName } catch { }
    Write-Ev @{
      timestamp = $nowUtc; source = 'windows'; kind = 'wmi_persistence'; host = $hostName; simulated = $false
      details = @{ nombre = $nombre; comando = $cmdShort; clase = $clase }
    }
  }
} catch { }

$stream.Close()
Write-Host "VIGIA-SOC: $total eventos reales exportados en $OutputPath"
