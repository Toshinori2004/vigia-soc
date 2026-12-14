<#
.SYNOPSIS
  Exporta eventos Windows Security en JSONL para VIGÍA-SOC. Solo lectura.
.DESCRIPTION
  IDs 4624, 4625, 4688 y 4698. No modifica configuración ni bloquea cuentas.
  4688 puede requerir habilitar auditoría de creación de procesos; el comando NO la habilita.
.EXAMPLE
  .\collectors\windows_events.ps1 -Hours 24 -OutputPath .\data\windows.jsonl
#>
[CmdletBinding()]
param(
  [ValidateRange(1,168)][int]$Hours = 24,
  [ValidateRange(1,10000)][int]$MaxEvents = 1000,
  [string]$OutputPath = '.\data\windows.jsonl'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$parentDir = Split-Path -Parent $OutputPath
if ($parentDir -and !(Test-Path $parentDir)) { New-Item -ItemType Directory -Path $parentDir -Force | Out-Null }
$utf8 = New-Object System.Text.UTF8Encoding($false)
$stream = New-Object System.IO.StreamWriter($OutputPath, $false, $utf8)
$total = 0
try {
  $events = Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4624,4625,4688,4698; StartTime=(Get-Date).AddHours(-$Hours)} -MaxEvents $MaxEvents -ErrorAction Stop
  foreach ($ev in $events) {
    [xml]$xml = $ev.ToXml()
    $fields = @{}
    foreach ($node in $xml.Event.EventData.Data) {
      if ($null -ne $node.Name) { $fields[[string]$node.Name] = [string]$node.InnerText }
    }
    $kind = switch ($ev.Id) { 4624 {'auth_success'} 4625 {'auth_failure'} 4688 {'process_start'} 4698 {'scheduled_task_created'} }
    $ip = ''
    if ($fields.ContainsKey('IpAddress')) {
      $parsed = $null
      if ([System.Net.IPAddress]::TryParse($fields['IpAddress'], [ref]$parsed)) { $ip = $fields['IpAddress'] }
    }
    $proc = if ($fields.ContainsKey('NewProcessName')) { $fields['NewProcessName'] } else { '' }
    $parent = if ($fields.ContainsKey('ParentProcessName')) { $fields['ParentProcessName'] } else { '' }
    $user = if ($fields.ContainsKey('TargetUserName')) { $fields['TargetUserName'] } elseif ($fields.ContainsKey('SubjectUserName')) { $fields['SubjectUserName'] } else { '' }
    $cmd = if ($fields.ContainsKey('CommandLine')) { $fields['CommandLine'] } elseif ($fields.ContainsKey('ProcessCommandLine')) { $fields['ProcessCommandLine'] } else { '' }
    $encoded = [bool]($cmd -match '(?i)(?:-|/)(?:enc|encodedcommand)\b')
    $record = @{
      timestamp = $ev.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
      source = 'windows'; kind = $kind; host = $env:COMPUTERNAME
      user = [string]$user; src_ip = $ip; process = [string]$proc
      parent_process = [string]$parent
      details = @{ windows_event_id = [int]$ev.Id; event_record_id = [string]$ev.RecordId; encoded_command = $encoded }
    }
    $stream.WriteLine(($record | ConvertTo-Json -Compress -Depth 5))
    $total++
  }
} catch {
  Write-Error "No se pudo leer Security: $_. Ejecuta con permisos de lectura o revisa que el canal tenga eventos."
  exit 1
} finally { $stream.Close() }
Write-Host "Exportados: $total eventos en $OutputPath. Revisa datos personales antes de compartir el JSONL."
