<#
.SYNOPSIS
  Colector de telemetría de Windows de grado SOC para VIGÍA-SOC. SOLO LECTURA.
.DESCRIPTION
  Exporta eventos en JSONL con el esquema de VIGÍA-SOC, listo para
  `python -m vigia_soc ingest <archivo>`. NO modifica nada del equipo: no bloquea
  cuentas, no cambia configuración, no ejecuta contenido, no escribe en el
  registro. Lo único que escribe en disco es el JSONL de salida.

  Dos familias de telemetría:

  A) REGISTRO DE EVENTOS (requiere que la auditoría estuviera activada y, salvo
     PowerShell, privilegios de administrador para leer Security):
       Security   : 4624/4625 (inicio OK/fallido) · 4688 (proceso, si no hay Sysmon)
                    4720 (cuenta creada) · 4732/4728 (agregado a grupo)
                    4698 (tarea programada) · 1102 (borrado del registro)
       System     : 7045 (servicio instalado) · 104 (registro borrado)
       PowerShell : 4104 (bloque de script) — Script Block Logging
       Sysmon     : 1 (proceso con línea de comandos y proceso padre, SIN depender
                    de la auditoría 4688) · 3 (conexión de red con su proceso)

  B) ESTADO EN VIVO (la mayoría funciona SIN administrador y NO necesita que la
     auditoría estuviera activada — clave para un PC real de hogar/pyme):
       Microsoft Defender apagado / firewall apagado        -> R24
       Exclusiones de Microsoft Defender                     -> R27
       Persistencia por suscripción de eventos WMI           -> R28
       Arranque automático (claves Run, carpeta Inicio)      -> R26 (si es sospechoso)
       Tareas/servicios con indicios de abuso                -> R26 (si es sospechoso)

  Si una fuente no tiene permisos, no existe en este Windows o no tiene datos, se
  OMITE con un aviso y el resto continúa. Al final imprime un MANIFIESTO DE SALUD
  (qué se recogió y qué se omitió y por qué). Nunca inventa un dato.

  Límite honesto: un colector de solo lectura ve procesos, conexiones, puertos,
  configuración y registros, pero NO el contenido de la memoria (inyección sin
  Sysmon), el acceso a LSASS ni el contenido de los archivos. No sustituye a un
  EDR ni a un antivirus.
.EXAMPLE
  .\collectors\windows_collect.ps1 -Hours 24 -OutputPath .\data\windows.jsonl
  python -m vigia_soc --db data\real.db ingest data\windows.jsonl
.EXAMPLE
  # Solo estado en vivo (no necesita administrador ni auditoría previa):
  .\collectors\windows_collect.ps1 -Mode estado
.NOTES
  Revisa datos personales (usuarios, IP, rutas) antes de compartir el JSONL.
#>
[CmdletBinding()]
param(
  [ValidateRange(1,168)][int]$Hours = 24,
  [ValidateRange(1,20000)][int]$MaxEvents = 3000,
  [ValidateSet('todo','eventos','estado')][string]$Mode = 'todo',
  [string]$OutputPath = '.\data\windows.jsonl'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$parentDir = Split-Path -Parent $OutputPath
if ($parentDir -and !(Test-Path $parentDir)) { New-Item -ItemType Directory -Path $parentDir -Force | Out-Null }
$utf8 = New-Object System.Text.UTF8Encoding($false)
$stream = New-Object System.IO.StreamWriter($OutputPath, $false, $utf8)
$host_name = $env:COMPUTERNAME
$start = (Get-Date).AddHours(-$Hours)
$total = 0
$salud = New-Object System.Collections.Generic.List[string]

function Write-Event([hashtable]$record) {
  $script:total++
  # ConvertTo-Json en Windows PowerShell escapa los no-ASCII como \uXXXX:
  # el JSONL queda seguro para el ingest de Python aunque haya tildes o rutas raras.
  $stream.WriteLine(($record | ConvertTo-Json -Compress -Depth 6))
}

function Note([string]$msg) { $script:salud.Add($msg) }

# ¿Sesión elevada? (para avisar honestamente qué canales podrían faltar).
function Test-Admin {
  try {
    $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object System.Security.Principal.WindowsPrincipal($id)
           ).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
  } catch { return $false }
}

# ¿Sysmon instalado? (su canal da process_start con línea de comandos y proceso
# padre sin depender de la auditoría 4688).
function Test-Sysmon {
  try { Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction Stop | Out-Null; return $true }
  catch { return $false }
}

# Heurística de "sospechoso" para arranque automático / tareas / servicios (R26).
# Lección aprendida (como con R04): un LOLBin POR SÍ SOLO NO es sospechoso
# (rundll32/regsvr32 en System32 son normales), o inundaríamos de falsos
# positivos. Se marca sospechoso solo con una señal fuerte:
#   (a) ruta temporal/descargas, (b) PowerShell codificado o "cradle" de
#   descarga en memoria, o (c) un LOLBin ejecutando algo desde una URL.
$script:LOLBINS = @('mshta','regsvr32','rundll32','certutil','bitsadmin','wscript',
                    'cscript','msbuild','installutil','hh.exe','forfiles')
$script:TEMP_RUTAS = @('\temp\','\appdata\local\temp','\downloads\','\users\public\',
                       '\programdata\temp','%temp%','\windows\temp\')
$script:ENC_TOKENS = @('-enc','-encodedcommand','frombase64string','downloadstring',
                       'downloadfile','downloaddata','iex(','net.webclient','-nop -w hidden',
                       'powershell -e ','pwsh -e ','reflection.assembly')
function Test-Sospechoso([string]$cmd) {
  if (-not $cmd) { return $false }
  $c = $cmd.ToLowerInvariant()
  foreach ($t in ($script:TEMP_RUTAS + $script:ENC_TOKENS)) {
    if ($c.Contains($t)) { return $true }   # ruta temporal o indicio de descarga/ofuscación
  }
  $tieneUrl = $c.Contains('http://') -or $c.Contains('https://') -or $c.Contains('ftp://')
  if ($tieneUrl) {
    foreach ($l in $script:LOLBINS) { if ($c.Contains($l)) { return $true } }  # LOLBin + URL
  }
  return $false
}

function Get-Fields($ev) {
  $fields = @{}
  try {
    [xml]$xml = $ev.ToXml()
    foreach ($node in $xml.Event.EventData.Data) {
      if ($null -ne $node.Name) { $fields[[string]$node.Name] = [string]$node.InnerText }
    }
  } catch { }
  return $fields
}

function Get-Field($fields, [string[]]$names, [string]$default = '') {
  foreach ($n in $names) { if ($fields.ContainsKey($n) -and $fields[$n]) { return [string]$fields[$n] } }
  return $default
}

function Read-Log([string]$logName, [int[]]$ids) {
  try {
    return Get-WinEvent -FilterHashtable @{ LogName = $logName; ID = $ids; StartTime = $start } `
                        -MaxEvents $MaxEvents -ErrorAction Stop
  } catch {
    Note "OMITIDO registro '$logName' (sin eventos o sin permisos de administrador)."
    return @()
  }
}

function Ts($ev) { return $ev.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
function Now() { return (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }

$esAdmin  = Test-Admin
$haySysmon = Test-Sysmon
if (-not $esAdmin) { Note 'Sesión SIN administrador: el registro Security puede no leerse; el estado en vivo sí.' }

# ===================== A) REGISTRO DE EVENTOS =====================
if ($Mode -ne 'estado') {
  # --- Security --- (4688 solo si NO hay Sysmon, para no duplicar procesos)
  $secIds = @(4624,4625,4720,4732,4728,4698,4699,4702,4697,1102)
  if (-not $haySysmon) { $secIds += 4688 }
  $nSec = 0
  foreach ($ev in (Read-Log 'Security' $secIds)) {
    $f = Get-Fields $ev
    switch ([int]$ev.Id) {
      4625 {
        $ip = Get-Field $f @('IpAddress'); $p = $null
        if ($ip -and -not [System.Net.IPAddress]::TryParse($ip, [ref]$p)) { $ip = '' }
        Write-Event @{ timestamp = Ts $ev; source = 'windows'; kind = 'auth_failure'; host = $host_name
          user = (Get-Field $f @('TargetUserName','SubjectUserName')); src_ip = $ip
          details = @{ windows_event_id = 4625 } }; $nSec++
      }
      4624 {
        $ip = Get-Field $f @('IpAddress'); $p = $null
        if ($ip -and -not [System.Net.IPAddress]::TryParse($ip, [ref]$p)) { $ip = '' }
        Write-Event @{ timestamp = Ts $ev; source = 'windows'; kind = 'auth_success'; host = $host_name
          user = (Get-Field $f @('TargetUserName','SubjectUserName')); src_ip = $ip
          details = @{ windows_event_id = 4624 } }; $nSec++
      }
      4688 {
        $cmd = Get-Field $f @('CommandLine','ProcessCommandLine')
        $encoded = [bool]($cmd -match '(?i)(?:-|/)(?:enc|encodedcommand)\b')
        Write-Event @{ timestamp = Ts $ev; source = 'windows'; kind = 'process_start'; host = $host_name
          user = (Get-Field $f @('SubjectUserName')); process = (Get-Field $f @('NewProcessName'))
          parent_process = (Get-Field $f @('ParentProcessName'))
          details = @{ windows_event_id = 4688; cmdline = $cmd; encoded_command = $encoded } }; $nSec++
      }
      4720 {
        Write-Event @{ timestamp = Ts $ev; source = 'windows'; kind = 'account_change'; host = $host_name
          user = (Get-Field $f @('TargetUserName'))
          details = @{ windows_event_id = 4720; accion = 'usuario_creado' } }; $nSec++
      }
      { $_ -in 4732,4728 } {
        Write-Event @{ timestamp = Ts $ev; source = 'windows'; kind = 'account_change'; host = $host_name
          user = (Get-Field $f @('MemberName','MemberSid'))
          details = @{ windows_event_id = [int]$ev.Id; accion = 'agregado_a_grupo'
            grupo = (Get-Field $f @('TargetUserName')) } }; $nSec++
      }
      4698 {
        Write-Event @{ timestamp = Ts $ev; source = 'windows'; kind = 'scheduled_task_created'; host = $host_name
          user = (Get-Field $f @('SubjectUserName'))
          details = @{ windows_event_id = 4698; nombre = (Get-Field $f @('TaskName')); accion = 'creada' } }; $nSec++
      }
      { $_ -in 4699,4702 } {
        # Tarea programada eliminada (4699) o actualizada (4702): un cambio en la
        # persistencia es tan relevante como su creación (secuestro / anti-forense).
        $acc = if ([int]$ev.Id -eq 4699) { 'eliminada' } else { 'actualizada' }
        Write-Event @{ timestamp = Ts $ev; source = 'windows'; kind = 'scheduled_task_created'; host = $host_name
          user = (Get-Field $f @('SubjectUserName'))
          details = @{ windows_event_id = [int]$ev.Id; nombre = (Get-Field $f @('TaskName')); accion = $acc } }; $nSec++
      }
      4697 {
        # Servicio instalado (visto desde Security; registra la cuenta que lo instaló).
        $img = Get-Field $f @('ServiceFileName','ImagePath')
        Write-Event @{ timestamp = Ts $ev; source = 'windows'; kind = 'persistence'; host = $host_name
          user = (Get-Field $f @('SubjectUserName')); process = $img
          details = @{ windows_event_id = 4697; nuevo = $true; tipo = 'servicio'
            nombre = (Get-Field $f @('ServiceName')); comando = $img } }; $nSec++
      }
      1102 {
        Write-Event @{ timestamp = Ts $ev; source = 'windows'; kind = 'log_cleared'; host = $host_name
          details = @{ windows_event_id = 1102; registro = 'Security' } }; $nSec++
      }
    }
  }
  if ($nSec) { Note "Security: $nSec evento(s)." }

  # --- System ---
  $nSys = 0
  foreach ($ev in (Read-Log 'System' @(7045,104))) {
    $f = Get-Fields $ev
    switch ([int]$ev.Id) {
      7045 {
        Write-Event @{ timestamp = Ts $ev; source = 'windows'; kind = 'persistence'; host = $host_name
          process = (Get-Field $f @('ImagePath'))
          details = @{ windows_event_id = 7045; nuevo = $true; tipo = 'servicio'
            nombre = (Get-Field $f @('ServiceName')); comando = (Get-Field $f @('ImagePath')) } }; $nSys++
      }
      104 {
        Write-Event @{ timestamp = Ts $ev; source = 'windows'; kind = 'log_cleared'; host = $host_name
          details = @{ windows_event_id = 104; registro = (Get-Field $f @('Channel') 'System') } }; $nSys++
      }
    }
  }
  if ($nSys) { Note "System: $nSys evento(s)." }

  # --- PowerShell (bloques de script) ---
  $nPs = 0
  foreach ($ev in (Read-Log 'Microsoft-Windows-PowerShell/Operational' @(4104))) {
    $f = Get-Fields $ev
    $texto = Get-Field $f @('ScriptBlockText')
    if ($texto) {
      if ($texto.Length -gt 1800) { $texto = $texto.Substring(0,1800) }
      Write-Event @{ timestamp = Ts $ev; source = 'windows'; kind = 'powershell_script'; host = $host_name
        process = 'powershell.exe'
        details = @{ ps_event = 4104; texto = $texto } }; $nPs++
    }
  }
  if ($nPs) { Note "PowerShell 4104: $nPs bloque(s) de script." }

  # --- Microsoft Defender/Operational: protección en tiempo real desactivada (5001) ---
  # Evento histórico (lo capta aunque la protección ya se haya vuelto a encender);
  # complementa la lectura de estado en vivo de Get-MpComputerStatus.
  $nDef = 0
  foreach ($ev in (Read-Log 'Microsoft-Windows-Windows Defender/Operational' @(5001))) {
    Write-Event @{ timestamp = Ts $ev; source = 'windows'; kind = 'defense_status'; host = $host_name
      details = @{ windows_event_id = 5001; desactivado = $true
        que = 'Proteccion en tiempo real de Microsoft Defender (evento 5001)' } }; $nDef++
  }
  if ($nDef) { Note "Defender 5001: $nDef evento(s) de protección desactivada." }

  # --- Microsoft Defender/Operational: amenaza detectada (1116) y acción (1117) ---
  # Señal de MÁS alta confianza: un producto de seguridad identificó malware de
  # forma positiva. VIGÍA-SOC la eleva a alerta (R31) para que el analista
  # confirme el origen y que quedó contenida; no sustituye al antivirus.
  $nMal = 0
  foreach ($ev in (Read-Log 'Microsoft-Windows-Windows Defender/Operational' @(1116,1117))) {
    $f = Get-Fields $ev
    $amenaza = Get-Field $f @('Threat Name','ThreatName','Threat')
    $ruta = Get-Field $f @('Path')
    # Defender antepone "file:_" / "containerfile:_" y encadena rutas con ';'.
    $ruta = ($ruta -replace '(?i)\b(?:container)?file:_', '') -split ';' | Select-Object -First 1
    $ruta = "$ruta".Trim()
    $accion = Get-Field $f @('Action Name','ActionName','Action')
    $sev = Get-Field $f @('Severity Name','SeverityName','Severity')
    $det = @{ defender_event_id = [int]$ev.Id; amenaza = $amenaza }
    if ($ruta)   { $det['ruta'] = $ruta }
    if ($accion) { $det['accion'] = $accion }
    if ($sev)    { $det['severidad'] = $sev }
    Write-Event @{ timestamp = Ts $ev; source = 'windows'; kind = 'threat_detected'
      host = $host_name; details = $det }; $nMal++
  }
  if ($nMal) { Note "Defender 1116/1117: $nMal detección(es) de amenaza." }

  # --- Sysmon (proceso con línea de comandos y conexiones) ---
  if ($haySysmon) {
    $nSm = 0
    foreach ($ev in (Read-Log 'Microsoft-Windows-Sysmon/Operational' @(1,3))) {
      $f = Get-Fields $ev
      switch ([int]$ev.Id) {
        1 {
          $cmd = Get-Field $f @('CommandLine')
          $encoded = [bool]($cmd -match '(?i)(?:-|/)(?:enc|encodedcommand)\b')
          Write-Event @{ timestamp = Ts $ev; source = 'windows'; kind = 'process_start'; host = $host_name
            user = (Get-Field $f @('User')); process = (Get-Field $f @('Image'))
            parent_process = (Get-Field $f @('ParentImage'))
            details = @{ sysmon_event = 1; cmdline = $cmd; encoded_command = $encoded } }; $nSm++
        }
        3 {
          $dip = Get-Field $f @('DestinationIp'); $dport = 0
          [void][int]::TryParse((Get-Field $f @('DestinationPort')), [ref]$dport)
          Write-Event @{ timestamp = Ts $ev; source = 'windows'; kind = 'net_connection'; host = $host_name
            process = (Get-Field $f @('Image')); dst_ip = $dip; dst_port = $dport
            details = @{ sysmon_event = 3 } }; $nSm++
        }
      }
    }
    if ($nSm) { Note "Sysmon: $nSm evento(s) (proceso/red)." }
  } else {
    Note 'Sysmon NO instalado: process_start depende de la auditoría 4688 (Security). Instalar Sysmon mejora mucho la cobertura.'
  }
}

# ===================== B) ESTADO EN VIVO =====================
if ($Mode -ne 'eventos') {

  # --- Microsoft Defender: protección en tiempo real / tamper ---
  try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    if ($mp.RealTimeProtectionEnabled -eq $false) {
      Write-Event @{ timestamp = Now; source = 'windows'; kind = 'defense_status'; host = $host_name
        details = @{ desactivado = $true; que = 'Proteccion en tiempo real de Microsoft Defender' } }
    }
    if (($mp.PSObject.Properties.Name -contains 'AntivirusEnabled') -and $mp.AntivirusEnabled -eq $false) {
      Write-Event @{ timestamp = Now; source = 'windows'; kind = 'defense_status'; host = $host_name
        details = @{ desactivado = $true; que = 'Antivirus de Microsoft Defender' } }
    }
    Note 'Defender: estado leído.'
  } catch { Note 'OMITIDO Defender (Get-MpComputerStatus no disponible: otro antivirus u OS sin Defender).' }

  # --- Firewall de Windows por perfil ---
  try {
    foreach ($fp in (Get-NetFirewallProfile -ErrorAction Stop)) {
      if ("$($fp.Enabled)" -eq 'False') {
        Write-Event @{ timestamp = Now; source = 'windows'; kind = 'defense_status'; host = $host_name
          details = @{ desactivado = $true; que = "Firewall de Windows (perfil $($fp.Name))" } }
      }
    }
    Note 'Firewall: perfiles leídos.'
  } catch { Note 'OMITIDO Firewall (Get-NetFirewallProfile no disponible).' }

  # --- Exclusiones de Microsoft Defender (R27) ---
  try {
    $pref = Get-MpPreference -ErrorAction Stop
    $exCount = 0
    foreach ($par in @(@('ExclusionPath','ruta'), @('ExclusionExtension','extension'), @('ExclusionProcess','proceso'))) {
      $prop = $par[0]; $tipo = $par[1]
      if ($pref.PSObject.Properties.Name -contains $prop) {
        foreach ($val in @($pref.$prop)) {
          if ($val) {
            Write-Event @{ timestamp = Now; source = 'windows'; kind = 'av_exclusion'; host = $host_name
              details = @{ tipo = $tipo; ruta = [string]$val } }; $exCount++
          }
        }
      }
    }
    Note "Exclusiones de Defender: $exCount."
  } catch { Note 'OMITIDO exclusiones de Defender (Get-MpPreference no disponible).' }

  # --- Persistencia por suscripción de eventos WMI (R28) ---
  try {
    $cons = Get-CimInstance -Namespace 'root/subscription' -ClassName '__EventConsumer' -ErrorAction Stop
    $nWmi = 0
    foreach ($c in $cons) {
      $cmd = ''
      if ($c.PSObject.Properties.Name -contains 'CommandLineTemplate' -and $c.CommandLineTemplate) { $cmd = [string]$c.CommandLineTemplate }
      elseif ($c.PSObject.Properties.Name -contains 'ScriptText' -and $c.ScriptText) { $cmd = [string]$c.ScriptText }
      Write-Event @{ timestamp = Now; source = 'windows'; kind = 'wmi_persistence'; host = $host_name
        details = @{ nombre = [string]$c.Name; comando = $cmd } }; $nWmi++
    }
    Note "Persistencia WMI: $nWmi consumidor(es)."
  } catch { Note 'OMITIDO persistencia WMI (root/subscription suele requerir administrador).' }

  # --- Arranque automático: claves Run / RunOnce (R26 si es sospechoso) ---
  $nAuto = 0
  $runKeys = @(
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
  )
  foreach ($k in $runKeys) {
    try {
      if (Test-Path $k) {
        $props = (Get-ItemProperty -Path $k -ErrorAction Stop).PSObject.Properties
        foreach ($p in $props) {
          if ($p.Name -like 'PS*') { continue }
          $cmd = [string]$p.Value
          Write-Event @{ timestamp = Now; source = 'windows'; kind = 'autorun'; host = $host_name
            process = $cmd
            details = @{ nombre = $p.Name; comando = $cmd; ubicacion = $k
              sospechoso = (Test-Sospechoso $cmd) } }; $nAuto++
        }
      }
    } catch { }
  }
  # Carpeta de Inicio (accesos directos .lnk)
  foreach ($dir in @("$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
                     "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup")) {
    try {
      if (Test-Path $dir) {
        foreach ($lnk in (Get-ChildItem -Path $dir -Filter *.lnk -ErrorAction Stop)) {
          Write-Event @{ timestamp = Now; source = 'windows'; kind = 'autorun'; host = $host_name
            process = $lnk.Name
            details = @{ nombre = $lnk.Name; comando = $lnk.FullName; ubicacion = 'Carpeta de Inicio'
              sospechoso = (Test-Sospechoso $lnk.FullName) } }; $nAuto++
        }
      }
    } catch { }
  }
  if ($nAuto) { Note "Arranque automático: $nAuto entrada(s)." }

  # --- Tareas y servicios con indicios de abuso (R26 si es sospechoso) ---
  $nSusp = 0
  try {
    foreach ($t in (Get-ScheduledTask -ErrorAction Stop)) {
      $acc = ''
      try { $acc = (($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' ').Trim() } catch { }
      if ($acc -and (Test-Sospechoso $acc)) {
        Write-Event @{ timestamp = Now; source = 'windows'; kind = 'autorun'; host = $host_name
          process = $acc
          details = @{ nombre = [string]$t.TaskName; comando = $acc; ubicacion = 'Tarea programada'
            sospechoso = $true } }; $nSusp++
      }
    }
  } catch { Note 'OMITIDO tareas programadas (Get-ScheduledTask no disponible).' }
  try {
    foreach ($s in (Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)) {
      $ip = [string]$s.PathName
      if ($ip -and (Test-Sospechoso $ip)) {
        Write-Event @{ timestamp = Now; source = 'windows'; kind = 'autorun'; host = $host_name
          process = $ip
          details = @{ nombre = [string]$s.Name; comando = $ip; ubicacion = 'Servicio'
            sospechoso = $true } }; $nSusp++
      }
    }
  } catch { Note 'OMITIDO servicios (Win32_Service no disponible).' }
  if ($nSusp) { Note "Tareas/servicios con indicios: $nSusp." }
}

$stream.Close()

# ===================== MANIFIESTO DE SALUD =====================
Write-Host ''
Write-Host "VIGIA-SOC - colector de Windows ($Mode). Admin: $esAdmin | Sysmon: $haySysmon"
Write-Host "Exportados: $total evento(s) en $OutputPath"
foreach ($m in $salud) { Write-Host "  - $m" }
Write-Host ''
Write-Host "Siguiente paso:  python -m vigia_soc --db data\real.db ingest $OutputPath"
Write-Host 'Revisa datos personales (usuarios, IP, rutas) antes de compartir el JSONL.'
