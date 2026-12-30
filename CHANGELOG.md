# Changelog

Todos los cambios notables de este proyecto se documentan aquí.

El formato sigue [Keep a Changelog](https://keepachangelog.com/es/1.1.0/)
y el proyecto se adhiere al [Versionado Semántico](https://semver.org/lang/es/).

## [Unreleased]

### Seguridad (auditoría del panel de expertos, nivel NSA)

- **Servidor — lista blanca de cabecera `Host`** (defensa anti **DNS-rebinding**):
  con enlace local, una petición cuyo `Host` no sea `127.0.0.1`/`localhost`/`::1`
  se rechaza con 403. Cierra el vector que convertía «localhost» en explotable
  desde una pestaña del navegador.
- **Tope de cuerpo HTTP (64 KiB → 413)** y captura de `RecursionError` al
  parsear el cuerpo: elimina un DoS de memoria/JSON anidado trivial.
- **Cerrojo anti-escaneos concurrentes (429):** `/api/scan` ya no se puede
  amplificar repitiéndolo (barridos ARP / tormentas de subprocesos).
- **Análisis estático resistente a artefactos hostiles:** `ast.parse` ahora
  atrapa `RecursionError`/`MemoryError`, no solo `SyntaxError`.
- **Consola en UTF-8 en la CLI:** evita que un carácter como `→` o `≥` rompa un
  `print` en la consola heredada de Windows (cp1252).
- **CI con privilegio mínimo** (`permissions: contents: read`) y **Dependabot**
  (`.github/dependabot.yml`) para acciones y la imagen base de Docker.
- **`.gitignore`** ignora los informes `*.html` generados en cualquier ruta
  (pueden contener telemetría real), salvo los estáticos del panel.
- Imports muertos (`subprocess`, `tempfile`) eliminados del servidor.

### Corregido

- **Mapeo MITRE más honesto** (panel de Detection Engineering): **R12** ya no
  afirma `T1200` (un equipo nuevo por DHCP no es una adición de hardware → sin
  técnica, informativo); **R15** ya no afirma `T1571` (un puerto a la *escucha*
  no es C2 saliente → `T1543`); **R06** usa `T1485` en vez de `T1486` (cambios
  masivos de archivos no prueban cifrado); **R22** añade `T1027.010`.
- Cierre **determinista** de la base de datos en la CLI (`closing()`), sin dejar
  el handle SQLite abierto (evita bloqueos de archivo en Windows).
- Prueba frágil del informe (`test_incluye_totales`) anclada a la tarjeta real;
  escapado de HTML verificado en **todos** los campos (título, host y
  recomendación), no solo el resumen.

### Añadido

- **Respuesta y contención supervisada en Windows (`collectors/windows_respond.ps1`).**
  Espejo en Windows del responder de Linux, con *humano en el bucle* y **simulacro
  por defecto**: bloqueo/desbloqueo de IP por regla de firewall, finalización de
  proceso y aislamiento (reversible) del equipo. Candados iguales a
  `vigia_soc/actions.py`: nunca finaliza los PID del sistema (0–4) ni el propio
  proceso, nunca bloquea el loopback, `0.0.0.0` ni una IP propia, honra
  `-WhatIf`/`-Confirm` y deja un registro JSONL de auditoría. Es *dot-sourceable*
  (cargarlo no ejecuta nada), por eso se puede probar con Pester.
- **Instalador de recolección periódica (`collectors/Install-VigiaCollector.ps1`).**
  Crea o quita una tarea programada que corre el colector y lo ingesta cada N
  minutos; convierte la foto por ejecución en vigilancia continua. Simulacro por
  defecto (`-Execute` para aplicar).
- **Pruebas Pester (3.4, el integrado en Windows PowerShell 5.1) del tooling
  PowerShell** (`tests/windows_respond.Tests.ps1`,
  `tests/Install-VigiaCollector.Tests.ps1`): **31 pruebas** de las guardas de
  IP/PID, los planes de respuesta y las costuras de efecto (netsh / `Stop-Process`
  / schtasks) interceptadas con Mock, sin tocar el firewall ni matar procesos
  reales.
- **Colector de Windows de grado SOC (`collectors/windows_collect.ps1`), solo
  lectura.** Dos familias de telemetría con degradación elegante y **manifiesto de
  salud** (qué se recogió y qué se omitió y por qué): (A) **Registro de eventos** —
  Security 4624/4625/4688/4720/4732/4728/4698/**4699/4702/4697**/1102, System
  7045/104, PowerShell **4104**, **Microsoft Defender/Operational 5001**, y
  **Sysmon** EID 1/3 si está instalado (proceso con línea de comandos y proceso
  padre SIN depender de la auditoría 4688); (B) **Estado en vivo sin admin** —
  Microsoft Defender/firewall apagados (R24), exclusiones de Defender (R27),
  persistencia por suscripción de eventos **WMI** (R28) y arranque automático
  (claves Run, carpeta Inicio, tareas/servicios con indicios) (R26). Conecta por
  fin los colectores en vivo de **R24/R26/R27/R28** en Windows. Modos
  `-Mode todo|eventos|estado`; JSON ASCII-safe; `.ps1` en UTF-8 con BOM (PS 5.1).
  Heurística de «sospechoso» afinada para ~0 falsos positivos en un PC limpio
  (un LOLBin por sí solo no alerta; sí con ruta temporal, PowerShell codificado o
  LOLBin+URL). Contrato fijado por `tests/test_contrato_windows.py`.
- **Interoperabilidad con SIEM (sin dependencias, `vigia_soc/siem.py`).**
  `export --formato cef` emite **CEF** (Common Event Format) ingerible por
  ArcSight/Splunk/QRadar/Sentinel; `export --formato ndjson` emite **NDJSON**
  enriquecido con la técnica ATT&CK de cada alerta para Elastic/Wazuh/OpenSearch.
  Escapado CEF correcto de `\`, `|`, `=` y saltos de línea. Pruebas en
  `tests/test_siem.py`.
- **Capa para el MITRE ATT&CK Navigator** (`navegador`): genera un `.json`
  (layer 4.5) que se carga en el Navigator oficial y pinta el mapa de calor de
  las técnicas detectadas (score = nº de reglas que la activaron). El alcance
  honesto se mantiene: una alerta es una hipótesis, no una atribución.
- **Motor Sigma mínimo (subset stdlib, `vigia_soc/sigma.py`).** Permite usar
  reglas estilo **Sigma** (JSON o un subconjunto de YAML) contra la telemetría:
  comando `sigma <carpeta>` carga las reglas, evalúa por evento y guarda las
  coincidencias como alertas `SG:`. Modificadores soportados: `contains`,
  `startswith`, `endswith`, `all`, `re`, `cidr`; condiciones `and/or/not`,
  paréntesis y `N of …`/`all of …`. **Límite honesto declarado:** coincidencia
  por evento individual, sin correlación temporal (`count`/`near` → regla «no
  soportada», nunca descartada en silencio). Pruebas en `tests/test_sigma.py`.
- **Autenticación del panel por token de sesión.** `serve()` genera un token
  aleatorio, lo inyecta en el panel (nunca viaja por la URL) y las acciones POST
  (`/api/scan`, `/api/kill`) lo exigen, comparado en **tiempo constante**
  (`hmac.compare_digest`), además de la cabecera anti-CSRF. Pruebas en
  `tests/test_server_seguridad.py`.
- **Regla R30 — Inhibición de recuperación del sistema (precursor de
  ransomware).** Detecta en la línea de comandos (4688) el borrado de *shadow
  copies* y la desactivación de la recuperación: `vssadmin/wmic shadowcopy
  delete`, `wbadmin delete`, `bcdedit … recoveryenabled no`. Severidad ALTA,
  confianza ALTA, MITRE `T1490`. Es la señal más accionable **antes** del cifrado.
  6 pruebas (`tests/test_deteccion_ransomware.py`).
- **Regla R31 — Amenaza detectada por el antivirus (Microsoft Defender).** El
  colector lee **Defender/Operational 1116/1117** (malware detectado y acción
  tomada) y VIGÍA-SOC lo eleva a alerta propia con el nombre de la amenaza, la
  ruta, la acción y la severidad del fabricante. Es la señal de **más alta
  confianza** (un producto de seguridad identificó malware de forma positiva):
  severidad ALTA, confianza ALTA, fase Instalación. No sustituye al antivirus; lo
  correlaciona y obliga a confirmar el origen y la contención. Mapeo MITRE
  deliberadamente **sin técnica fija** (la táctica depende de la familia que
  Defender nombró; afirmar una sería deshonesto). Playbook de respuesta propio.
  5 pruebas (`tests/test_deteccion_amenaza.py` + contrato del colector).
- **Informe ejecutivo conectado al panel** (`GET /informe.html`): el botón
  «Imprimir informe (PDF)» ahora abre el informe real de `report.py`, no una
  impresión del tablero. Antes solo existía por CLI.
- **Playbooks de respuesta para R12–R20 y R30** (antes esas alertas salían sin
  plan de acción en el panel). R16/R17 siguen sin playbook a propósito
  (informativas). Cobertura verificada por prueba.
- **Panel más usable:** el auto-refresco ya no cierra el detalle de una alerta
  que estás leyendo ni el buscador con foco; el menú lateral es accesible por
  teclado (Tab/Enter/Espacio, `aria-current`) con foco visible; mayor contraste
  del texto tenue (WCAG AA).
- **Empaquetado/calidad:** extras dev-only en `pyproject.toml`
  (`ruff`/`mypy`/`coverage`/`bandit`) y config `[tool.ruff]`/`[tool.mypy]` — el
  núcleo sigue cero-dependencias; índice SQLite `alerts(timestamp)`;
  `static/brand/*` empaquetado.
- **Más pruebas de regresión** sobre defensas que estaban sin cobertura:
  endurecimiento del servidor (`tests/test_server_seguridad.py`), inyección de
  fórmulas CSV y validación de host (`tests/test_cli.py`), determinismo del `id`
  y *fuzz* de validación (`tests/test_modelo_robustez.py`); interoperabilidad
  SIEM/Navigator (`tests/test_siem.py`), motor Sigma (`tests/test_sigma.py`) y
  token del panel; contrato colector Windows↔detección (`tests/test_contrato_windows.py`).
  **Batería: 211 pruebas en verde.**
- **Mapeo a MITRE ATT&CK (`vigia_soc/mitre.py`).** Cada regla R01–R29 se ubica en
  el marco ATT&CK for Enterprise con su(s) técnica(s) y táctica(s) reales
  (p. ej. R25 → T1070.001, R24/R27 → T1562.001, R28 → T1546.003, R07/R08 → T1110).
  El mapeo es orientativo y honesto: las reglas puramente informativas (R16/R17)
  no mapean a ninguna técnica ofensiva. Se expone en el panel (nueva vista **MITRE
  ATT&CK** con cobertura por táctica y enlace a attack.mitre.org), en el detalle de
  cada alerta y en el informe ejecutivo. 7 pruebas nuevas (`tests/test_mitre.py`).
- **Informe ejecutivo en HTML/PDF (`vigia_soc/report.py` + comando `informe`).** Un
  solo archivo `.html` autocontenido (sin dependencias) con diseño sobrio tema
  claro, listo para «Imprimir → Guardar como PDF»: resumen ejecutivo, distribución
  por fase de la Cyber Kill Chain, cobertura MITRE ATT&CK y detalle de alertas con
  severidad, confianza, técnica y recomendación. Todo el texto dinámico se escapa
  (sin inyección de HTML). `python -m vigia_soc informe --out data/informe.html
  [--abrir]`. 9 pruebas nuevas (`tests/test_report.py`).
- **Colector de telemetría de Windows (`collectors/windows_collect.ps1`).** Exporta
  en JSONL con el esquema de VIGÍA-SOC los canales de Seguridad (4624/4625/4688/
  4720/4732/4728/4698/1102), Sistema (7045 servicio nuevo, 104) y PowerShell (4104
  bloque de script), listo para `ingest`. Solo lectura; degrada con aviso si un
  canal no tiene permisos (sin romper el resto). Prueba de contrato que fija la
  forma del JSONL y las reglas que alimenta (`tests/test_windows_collector.py`).
- **Autodiagnóstico (`vigia_soc/doctor.py` + comando `doctor`).** Comprueba Python,
  permisos de la carpeta de datos, apertura de la base de datos, puerto del panel
  libre y dependencias opcionales (scapy, colectores), en lenguaje claro y sin
  cambiar nada. `python -m vigia_soc doctor`. 7 pruebas nuevas (`tests/test_doctor.py`).
- **Lanzador único premium (`VIGIA-SOC.ps1` + `Iniciar-VIGIA-SOC.bat`).** Menú de
  un clic en PowerShell con vigilancia en vivo, análisis, demostración, informe
  ejecutivo, recolección de eventos de Windows, autodiagnóstico y aprendizaje de lo
  normal. El `.bat` de doble clic lanza el menú con la política de ejecución
  limitada a esa sesión. El lanzador clásico `VIGIA-SOC.bat` también suma las
  opciones de Informe y Autodiagnóstico.
- **Nombre de cada equipo de la red (radar «¿quién está en mi red?»).** El panel
  (Módulo 07 / Tu red) ya identifica a los dispositivos por su nombre, no solo por
  IP y MAC. En Windows la tabla ARP no trae el nombre, así que se resuelve aparte,
  sin dependencias: por **DNS inverso**, por **NetBIOS** (`nbtstat`; en Linux
  `nmblookup`), marcando el **router** como «Puerta de enlace» y añadiendo **este
  propio equipo** (la tabla ARP no se incluye a sí misma). La MAC del equipo se
  toma del adaptador dueño de su IP (`ipconfig /all`), no de uno virtual al azar.
- Base OUI ampliada con fabricantes frecuentes en Perú (MitraStar, Skyworth,
  AzureWave), para que la columna «Fabricante» se complete en más equipos de casa.
- 15 pruebas nuevas de los analizadores de resolución de nombres (`nbtstat`/
  `nmblookup`, puerta de enlace con línea de continuación, MAC por adaptador).

## [0.8.0] - 2026-12-19

### Añadido

- **Confianza y correlación (Fase 1 del IDS/IPS).** Cada alerta lleva un nivel
  de confianza **BAJA / MEDIA / ALTA** que acota el «límite honesto» de la regla
  sin inventar certeza:
  - Sube a **ALTA** por correlación real entre reglas de la misma máquina (±15 min):
    escaneo (R01) corroborado por autenticación/servicio nuevo/conexión entrante;
    servicio expuesto (R13) con conexión entrante (R14); volumen (R10) con
    beaconing (R05); exclusión de antivirus (R27) junto a persistencia o descarga
    en memoria; etc.
  - **R03** se gradúa por el *contenido* del comando (`-EncodedCommand` o *cradle*
    de descarga en memoria → ALTA; solo la cadena Ofimática→shell → MEDIA).
  - **Lista de permitidos** opcional y local (`data/allowlist.json`): escáneres e
    IP de gestión conocidas no elevan la confianza. Si no existe, se trabaja sin ella.
  - La confianza se persiste (nueva columna en SQLite, con migración automática),
    se muestra en el panel (insignia en cada alerta y en el detalle) y se expone en
    `/api/status`. 9 pruebas nuevas (`tests/test_confianza.py`).
- **Sensor pasivo de red por flujos (Fase 2 del IDS/IPS).** Nueva regla **R29 —
  Escaneo de puertos entrante**: un mismo origen que toca ≥6 puertos distintos de
  tu equipo en 5 minutos (patrón de reconocimiento contra el host), leyendo la
  tabla de conexiones del sistema que ya recolecta el sensor — sin capturar
  paquetes ni dependencias, igual en Linux y Windows. Cuando hay un escaneo R29,
  las conexiones entrantes individuales (R14) de ese origen se resumen en R29 para
  no inundar la consola. Su confianza sube a ALTA si se corrobora (persistencia,
  autenticación, servicio nuevo…) y respeta la lista de permitidos. 8 pruebas
  nuevas (`tests/test_fase2.py`); 90 en total.
- **Captura de paquetes opcional (Fase 3 del IDS/IPS) — solo IDS, nunca en
  línea.** Nuevo módulo `netcapture.py` y comando `python -m vigia_soc captura`:
  con la dependencia **opcional** `scapy` y privilegios de administrador, observa
  el tráfico TCP y detecta también los **escaneos de media apertura** (SYN sin
  completar) que no aparecen en la tabla de conexiones del sistema; alimentan
  R29. Solo observa (`store=False`): jamás modifica, retiene ni bloquea paquetes.
  Multiplataforma (Linux con AF_PACKET; Windows con Npcap). Si `scapy` no está
  instalado o faltan privilegios, degrada con un mensaje claro y el resto
  funciona igual — el núcleo sigue siendo **cero dependencias**. La
  transformación paquete→evento es una función pura y testeable sin `scapy` ni
  privilegios. 5 pruebas nuevas (`tests/test_fase3.py`); 95 en total.
- **IPS por regla de firewall (Fase 4) — APAGADO por defecto y SUPERVISADO.**
  Nuevo módulo `ips.py` y comandos `ips-bloquear` / `ips-desbloquear` /
  `ips-listar`. VIGÍA-SOC **nunca bloquea solo**: no hay ningún camino automático
  de una alerta a un bloqueo. `ips-bloquear <IP>` propone el comando exacto
  (`netsh advfirewall` en Windows, `iptables` en Linux) y **solo lo aplica si se
  confirma con `--si`**; sin confirmación únicamente previsualiza. Cada bloqueo
  es **reversible** (`ips-desbloquear`) y se **registra** en `data/ips_bloqueos.json`
  (fuera de git). La IP se valida con `ipaddress` y los comandos se ejecutan como
  lista de argumentos, **sin shell** (anti-inyección); aplicar requiere
  privilegios de administrador y, si faltan, no se marca como bloqueado ni se
  registra. 9 pruebas nuevas (`tests/test_fase4.py`); 104 en total.

## [0.7.0] - 2026-12-19

### Añadido

- **Evasión, anti-forense y persistencia avanzada por PowerShell** (el colector
  `collectors/windows_scan.ps1` se amplió con 4 secciones nuevas; se integran
  solas en `escanear`, `vigilar` y el botón "Analizar ahora"). Reglas nuevas
  mapeadas a la Cyber Kill Chain:
  - **R25 — Borrado de registros de eventos** (fase Acciones sobre objetivos):
    se limpió el registro de Seguridad (evento 1102) o de System (104). Técnica
    anti-forense para borrar rastros. Leer Seguridad requiere administrador.
  - **R26 — Nueva entrada de arranque automático sospechosa** (fase Instalación):
    claves `Run`/`RunOnce` del registro con indicios de abuso (ruta temporal,
    LOLBin o PowerShell codificado). Filtro estrecho para evitar falsos
    positivos; las claves de usuario (HKCU) no requieren administrador.
  - **R27 — Exclusión de antivirus configurada** (fase Acciones sobre objetivos):
    rutas, extensiones o procesos excluidos de Microsoft Defender
    (`Get-MpPreference`). Severidad media: puede ser legítima o usarse para
    ocultar malware.
  - **R28 — Persistencia por suscripción de eventos WMI** (fase Instalación):
    consumidores de eventos en `root\subscription` que ejecutan un comando o
    script. Técnica de persistencia sigilosa; se omite el consumidor por
    defecto de Windows para no generar falsos positivos.
- Panel: etiquetas y detalle para los eventos nuevos (`Borrado de registros`,
  `Arranque automático`, `Exclusión de antivirus`, `Persistencia WMI`).
- **Guion de demostración para clase** (`docs/GUION_DEMOSTRACION_CLASE.md`):
  cómo mostrar en vivo que cada regla funciona, con comandos benignos.
- 4 reglas nuevas (R25–R28) → **28 reglas**. 7 pruebas nuevas → **73**.

### Nota honesta

- R25 (registro de Seguridad) y parte de R26/R28 rinden mejor con permisos de
  administrador; sin ellos, esas secciones se omiten sin fallar.
- R27 puede corresponder a una exclusión legítima que tú configuraste; por eso
  es de severidad media y pide confirmación, no afirma que haya malware.
- Esta telemetría es específica de **Windows** (por PowerShell).

## [0.6.0] - 2026-12-16

### Añadido

- **Telemetría avanzada de Windows por PowerShell** (el colector visible
  `collectors/windows_scan.ps1` se amplió; se integra sola en `escanear`,
  `vigilar` y el botón "Analizar ahora"). Reglas nuevas mapeadas a la Cyber
  Kill Chain:
  - **R21 — Proceso con indicios de descarga o ejecución en memoria** (fase
    Explotación): línea de comandos con «cradle» de descarga (`DownloadString`,
    `Net.WebClient`, `bitsadmin`, `certutil -urlcache`…).
  - **R22 — PowerShell ofuscado** (fase Explotación): bloques de script del
    registro de PowerShell (evento 4104) con descarga en red o carga de código
    en memoria. Filtro de indicios fuertes para evitar falsos positivos.
  - **R23 — Cuenta nueva o elevación a administrador** (fase Instalación):
    eventos de Seguridad 4720 (usuario creado) y 4728/4732 (agregado a un grupo
    de administradores). Requiere privilegios de administrador.
  - **R24 — Defensa de seguridad desactivada** (fase Acciones sobre objetivos):
    Microsoft Defender en tiempo real o el Firewall de Windows apagados.
  - Los **servicios recién instalados** (evento 7045) se tratan como
    persistencia nueva y disparan **R20**.
- Panel: etiquetas y detalle para los eventos nuevos (`PowerShell (script)`,
  `Cuenta de usuario`, `Estado de defensa`).
- 4 reglas nuevas (R21–R24) → **24 reglas**. 11 pruebas nuevas → **66**.

### Nota honesta

- R22 depende de que el **"Script Block Logging"** esté activado en Windows; sin
  él, no hay eventos 4104 que leer. R23 necesita permisos de administrador.
- R24 se refiere a **Microsoft Defender y al Firewall de Windows**: si usas otro
  antivirus o firewall de otra marca, verlos apagados es normal.
- Esta telemetría avanzada es específica de **Windows** (por PowerShell); en
  Linux siguen activos el resto de sensores.

## [0.5.0] - 2026-12-14

### Añadido

- **Inteligencia de amenazas offline (IOC):** compara los eventos con una lista
  local de indicadores "malos conocidos" —IPs (R18) y hashes SHA-256 (R19)— sin
  consultar internet. Base de ejemplo mínima (hash EICAR); añade los tuyos en
  `data/ioc.json` (ejemplo en `ioc.ejemplo.json`) o vuelca un feed offline.
- **Persistencia en vivo (R20):** detecta un **mecanismo de persistencia nuevo**
  —tarea programada / clave de arranque (Run) en Windows; `crontab`, `/etc/cron.d`
  y autostart en Linux— con el patrón "aprender y avisar": memoriza lo que hay y
  luego solo alerta de lo nuevo. Requiere privilegios para ver todo.
- El evento FIM (`file_change`) ahora lleva el **hash SHA-256** del archivo, para
  poder cruzarlo con los IOC.
- Panel: etiqueta y detalle de eventos de **persistencia**.
- 3 reglas nuevas (R18, R19, R20) → **20 reglas**. 7 pruebas nuevas → **55**.

### Nota honesta

- Los IOC son tan buenos como la lista que cargues; VIGÍA-SOC no descarga feeds.
- La persistencia se toma por **foto**: un mecanismo creado y borrado entre
  escaneos puede no verse. Los parsers son puros y están probados.

## [0.4.0] - 2026-12-14

### Añadido

- **Fabricante por MAC (OUI, offline):** cada dispositivo muestra su fabricante
  probable a partir de una base local curada (`vigia_soc/oui.py`); detecta las
  **MAC aleatorias** de privacidad. Cobertura parcial y honesta: un prefijo no
  listado se muestra como "Desconocido", nunca inventado.
- **Presencia de dispositivos:** avisa cuando un equipo conocido se **reconecta**
  (R16) o se **desconecta** (R17) de tu red, recordando la **última vez visto**.
- **Accesos en vivo (fuerza bruta sin importar logs a mano):** recolección
  autónoma de autenticaciones — Windows (registro de Seguridad 4624/4625) y Linux
  (`/var/log/auth.log`) — que alimenta R07/R08. Requiere privilegios de
  administrador/root; sin ellos **no falla**, simplemente no recolecta.
- Panel: columna **Fabricante** y estados de presencia (reconectado/desconectado).
- 2 reglas nuevas (R16, R17) → **17 reglas**. 7 pruebas nuevas → **48 pruebas**.

### Nota honesta

- Los parsers (`parse_auth_log`, `parse_winevent_accesos`, `oui.fabricante`) son
  puros y están probados; los recolectores que ejecutan comandos del sistema están
  aislados y nunca tumban la aplicación.

## [0.3.0] - 2026-12-14

### Añadido

- **Notificaciones** cuando salta una alerta, aunque el panel esté cerrado:
  - **Escritorio** (local y privado): aviso en la pantalla del equipo
    (Windows, Linux con `notify-send`, macOS con `osascript`).
  - **Webhook opcional** (`--webhook URL` o `data/notificaciones.json`): envía el
    aviso a una URL que **tú** eliges —por ejemplo un tema de **ntfy.sh** para
    recibirlo en el **celular**, o Telegram/Discord/Slack—. Apagado por defecto.
  - Opciones de `vigilar`: `--sin-avisos`, `--webhook`, `--avisar-todo`.
  - Archivo de ejemplo `notificaciones.ejemplo.json`.
- 8 pruebas nuevas (total **41**).

### Privacidad

- El aviso de escritorio es local. El webhook **solo** envía datos si tú pones
  una URL; en ese caso, el título y el resumen del aviso (que puede incluir
  IP/MAC) viajan al servicio que tú escogiste.

## [0.2.0] - 2026-12-14

Salto "SOC de casa": vigilancia de red y equipo, pensada para el usuario final.

### Añadido

- **Radar de red**: descubre los dispositivos de la red local (IP + MAC + nombre)
  y avisa cuando aparece uno nuevo o desconocido — regla **R12**. Incluye un
  barrido ligero opcional para descubrir más equipos.
- **Vigilancia de puertos y conexiones**: **R13** (servicio sensible expuesto:
  Telnet, FTP, SMB, RDP…), **R14** (conexión entrante desde otra máquina) y
  **R15** (puerto nuevo a la escucha).
- **Modo de vigilancia continua** `vigilar` (con `--panel` abre el tablero y
  avisa en vivo), y comandos `escanear` (una foto) y `aprender` (marcar lo
  actual como normal).
- **Recolector de procesos para Linux** (lee `/proc`, sin dependencias): hace la
  recolección de procesos multiplataforma.
- **Panel**: secciones nuevas "Dispositivos conectados a tu red" y "Puertos y
  conexiones de tu equipo"; el botón "Analizar ahora" ahora funciona en Windows
  y Linux e incluye red y puertos.
- **Guía de instalación en casa** (`docs/INSTALACION_EN_CASA.md`) y lanzadores
  (`VIGIA-SOC.bat`, `iniciar_linux.sh`) con menú en lenguaje claro.
- 14 pruebas nuevas (total **33**), incluidas las de los analizadores de `arp`,
  `netstat` y `/proc/net/tcp`.

### Nota de alcance

- VIGÍA-SOC ve la conexión, el puerto, la IP y el proceso, pero **no** el
  contenido ni los archivos que viajan: eso exigiría capturar paquetes y
  permisos de administrador. Detecta y avisa; no es DLP ni antivirus.

## [0.1.0] - 2026-12-14

Primera publicación abierta de VIGÍA-SOC.

### Añadido

- Motor de correlación con **11 reglas (R01–R11)** y ventana temporal.
- **Mapeo a las 7 fases de la Cyber Kill Chain** con evidencia trazable.
- Normalización estricta de eventos con identificador **SHA-256** (deduplicación).
- Persistencia en **SQLite (modo WAL)**.
- **Panel web local** de solo lectura (`127.0.0.1`): métricas, mapa de fases, severidad y consola de alertas con trazabilidad.
- **Contención manual** de procesos (*human-in-the-loop*) con PIDs del sistema protegidos y defensa anti-CSRF.
- **Análisis estático** de artefactos codificados (Base64/XOR/hex, entropía, AST sin ejecutar, IOC) — regla R11.
- Monitor de integridad de archivos (**FIM**) por SHA-256.
- Recolectores **Bash** (auth.log) y **PowerShell** (procesos, tareas, eventos).
- Interfaz de línea de comandos y módulo de respuesta/remediación guiada.
- **19 pruebas** automáticas (unittest), reproducibles en Windows, Linux y Docker.
- Empaquetado **Docker** y `pyproject.toml` (instalable con `pip`).
- Documentación: README, arquitectura, guía de uso y guía para escribir reglas.

### Seguridad

- Escucha solo en `127.0.0.1`; Content-Security-Policy estricta; valores del panel insertados como texto.
- El análisis de artefactos nunca ejecuta el contenido; sin dependencias de terceros.

[Unreleased]: https://github.com/Toshinori2004/vigia-soc/compare/v0.8.0...HEAD
[0.8.0]: https://github.com/Toshinori2004/vigia-soc/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/Toshinori2004/vigia-soc/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/Toshinori2004/vigia-soc/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/Toshinori2004/vigia-soc/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/Toshinori2004/vigia-soc/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/Toshinori2004/vigia-soc/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/Toshinori2004/vigia-soc/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Toshinori2004/vigia-soc/releases/tag/v0.1.0
