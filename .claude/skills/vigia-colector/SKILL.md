---
name: vigia-colector
description: >-
  Cómo añadir o reparar un COLECTOR de telemetría de VIGÍA-SOC (PowerShell de
  Windows o shell de Linux, o un sensor en vigia_soc/sensors.py) que produzca el
  esquema de evento JSONL del proyecto. Úsala SIEMPRE que se integre una fuente
  nueva (un canal de eventos de Windows, un log, un comando del sistema), cuando
  un colector devuelva vacío o falle, o cuando una regla necesite telemetría que
  hoy no se recolecta.
---

# Añadir o reparar un colector de telemetría

Los colectores viven en `collectors/` (PowerShell `.ps1`, shell `.sh`) y en
`vigia_soc/sensors.py` (sensores nativos multiplataforma). Todos son de **SOLO
LECTURA**: observan el sistema, nunca lo modifican.

## Reglas de oro
- **Solo lectura.** Nunca cambies configuración, mates procesos ni toques el
  firewall desde un colector. (La contención/IPS es aparte y human-in-the-loop.)
- **Degradar con aviso, nunca romper.** Si falta un permiso (p. ej. leer el canal
  de Seguridad sin admin) o una herramienta, salta esa parte con un mensaje y
  sigue con el resto. Un colector jamás debe abortar la recolección completa.
- **Avisa de datos personales.** Todo colector imprime «revisa datos personales
  antes de compartir». La salida con PII va a `data/` (gitignored), nunca al repo.
- **Recorta** líneas de comando/scripts largos (anti-volcado masivo) y **valida
  IPs** (`[System.Net.IPAddress]::TryParse` en PS; `ipaddress` en Python).

## Contrato del evento (JSONL, una línea por evento)
Campos de `model.normalize`: `timestamp` (ISO-8601 con zona), `source`
(`windows|linux|network|email|fim|lab`), `kind` (de `model.KINDS`), `host`, y
según el tipo: `user`, `src_ip`, `dst_ip`, `dst_port`, `bytes_out`, `process`,
`parent_process`, `file_path`, `attachment`, y `details` (dict de escalares,
≤20 claves, ≤2 KiB). `simulated` solo para la demo.

## Mapeo de telemetría de Windows → kind
El colector de grado SOC es `collectors/windows_collect.ps1`, con dos familias:

**A) Registro de eventos** (auditoría previa; Security normalmente necesita admin):
`4625→auth_failure`, `4624→auth_success`, `4688→process_start` (con `cmdline`),
`4104→powershell_script` (con `texto`), `7045/4697→persistence` (servicio),
`4698/4699/4702→scheduled_task_created` (creada/eliminada/actualizada),
`1102/104→log_cleared`, `4720→account_change` (usuario_creado),
`4732/4728→account_change` (agregado_a_grupo),
Defender/Operational `5001→defense_status`,
Defender/Operational `1116/1117→threat_detected` (R31; campos `details`:
`amenaza`=`Threat Name`, `ruta`=`Path` limpiando el prefijo `file:_`/`containerfile:_`,
`accion`=`Action Name`, `severidad`=`Severity Name`; parsear por `Get-Fields`/`Get-Field`).
**Sysmon** (si está instalado): `EID 1→process_start` (Image/ParentImage/CommandLine
SIN depender de la auditoría 4688 — gran salto de cobertura), `EID 3→net_connection`.
**NO mapear 4776 (NTLM) a R07/R08**: el 4776 trae el NOMBRE de la estación, no una
IP, y R07/R08 agrupan por `src_ip` (que `normalize` exige IP válida). Meterlo exigiría
inventar una IP o se descartaría solo; el 4625 ya aporta la fuerza bruta con IP real.

**B) Estado en vivo** (la mayoría SIN admin y sin auditoría previa — clave en PC
de hogar/pyme): `Get-MpComputerStatus`/`Get-NetFirewallProfile → defense_status`
(R24), `Get-MpPreference → av_exclusion` (R27), WMI `root/subscription
__EventConsumer → wmi_persistence` (R28), claves Run/RunOnce + carpeta Inicio +
tareas/servicios → `autorun` con `sospechoso` (R26).

## Heurística de "sospechoso" (evitar falsos positivos) — lección dura
Un LOLBin (rundll32/regsvr32/mshta…) **POR SÍ SOLO NO es sospechoso**: en
System32 son normales y marcarlos inunda de falsos R26 (igual que pasó con R04).
Marca sospechoso solo con señal fuerte: ruta temporal/descargas, PowerShell
codificado o cradle de descarga (`-enc`, `frombase64string`, `downloadstring`,
`net.webclient`, `iex(`), o LOLBin **+ URL**. Verifica el conteo en un PC limpio:
debe dar ~0 sospechosos.

## Gotchas de PowerShell (obligatorio)
- **UTF-8 CON BOM.** PowerShell 5.1 lee un `.ps1` sin BOM como cp1252; un guion
  largo `—` o una tilde se mal-decodifica en bytes que PS toma por comillas
  tipográficas y **rompe el parseo**. Guarda el `.ps1` como UTF-8 con BOM
  (`[System.Text.UTF8Encoding]::new($true)`). Prefiere ASCII en el CÓDIGO.
- **Valida el parseo** sin ejecutar:
  `[System.Management.Automation.Language.Parser]::ParseFile($p,[ref]$t,[ref]$e)`.
- **JSON ASCII-safe:** `ConvertTo-Json` en 5.1 escapa no-ASCII como `\uXXXX`; el
  ingest de Python no falla por codificación. Verifícalo (`Select-String '[^\x00-\x7F]'`).
- **Degradación + manifiesto de salud:** detecta admin y Sysmon al inicio; cada
  fuente va en try/catch y suma una nota; al final imprime qué se recogió y qué se
  omitió y por qué. Soporta `-Mode todo|eventos|estado`.

## Prueba de contrato (obligatoria)
`tests/test_contrato_windows.py` **fija la forma del JSONL** y las reglas que
alimenta: construye el evento EXACTO que emite el colector (mismo `kind` y claves
de `details`), lo pasa por `normalize`+`detect` y afirma el `rule_id`. Si alguien
cambia un nombre de campo en el colector o en `detection.py`, la regla deja de
dispararse y la prueba lo caza. Incluye un caso NEGATIVO (autorun benigno → sin R26).

## Tooling PowerShell que actúa (no es colector)
Los colectores son solo lectura; la **respuesta** vive aparte y supervisada:
- `collectors/windows_respond.ps1` — bloqueo/desbloqueo de IP (firewall),
  finalización de proceso y aislamiento del equipo. **Simulacro por defecto**
  (`-Execute` para aplicar). Candados espejo de `vigia_soc/actions.py`: PID 0–4 y
  el propio proceso intocables; no se bloquea loopback/`0.0.0.0`/IP propia.
- `collectors/Install-VigiaCollector.ps1` — crea/quita la tarea programada que
  corre el colector y lo ingesta cada N minutos.

**Convención de pruebas (TDD con Pester):** estos `.ps1` son *dot-sourceable* —el
guard `if ($MyInvocation.InvocationName -ne '.')` evita que al cargarlos corra el
dispatcher—, así Pester carga las funciones sin efectos. Los efectos (netsh,
`Stop-Process`, schtasks) se aíslan en funciones-costura (`Invoke-VigiaNetshBlock`,
`Invoke-VigiaSchtasks`) que las pruebas interceptan con `Mock` + `Assert-MockCalled`.
Usa **Pester 3.4** (el integrado en PS 5.1): sintaxis `Should Be`, **no** `Should -Be`.
Las acciones destructivas usan `SupportsShouldProcess` con `ConfirmImpact='Medium'`
(no fuerza prompt interactivo, igual que `actions.py`; la puerta humana es el
`-Execute` del dispatcher). Corre: `Invoke-Pester -Script .\tests\windows_respond.Tests.ps1`.

## Verificación en vivo (cuando se pueda)
Ejecuta el `.ps1` en una consola real y revisa que emite JSONL válido; luego
`python -m vigia_soc --db data/real.db ingest salida.jsonl`. El modo `estado`
corre sin admin y es la vía más útil en un PC real. Un solo evento sin contexto no
dispara reglas de correlación (R05/R08/R29): eso es «no aplicable», no un fallo.
