<div align="center">

<img src="docs/img/vigia-logo.png" alt="VIGÍA-SOC" width="440"/>

### Centro de Operaciones de Seguridad (SOC) con detección explicable y mapeo a la Cyber Kill Chain

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Dependencias](https://img.shields.io/badge/dependencias-0-success.svg)](#por-qué-sin-dependencias)
[![Plataformas](https://img.shields.io/badge/plataformas-Windows%20%7C%20Linux%20%7C%20Docker-lightgrey.svg)](#inicio-rápido)
[![Estado](https://img.shields.io/badge/estado-beta%20(v0.8.0)-orange.svg)](CHANGELOG.md)
<!-- Tras publicar, reemplaza Toshinori2004 por tu usuario/organización de GitHub: -->
<!-- [![CI](https://github.com/Toshinori2004/vigia-soc/actions/workflows/ci.yml/badge.svg)](https://github.com/Toshinori2004/vigia-soc/actions) -->

Correlaciona telemetría de **Linux, Windows y red**, genera **alertas verificables** con su evidencia y las ubica en las **siete fases de la Cyber Kill Chain** — todo local, sin dependencias y auditable. Incluye **radar de red** (te avisa de equipos nuevos en tu WiFi), **vigilancia de puertos y conexiones** (servicios de riesgo como Telnet, conexiones entrantes), **modo de vigilancia continua**, panel web, contención manual de procesos y análisis estático de artefactos (sin ejecutarlos).

<img src="docs/img/panel.jpg" alt="Panel de VIGÍA-SOC" width="760">

</div>

> **English TL;DR.** VIGÍA-SOC is a transparent, dependency-free SOC/correlation engine written in pure Python. It ingests Linux/Windows/network telemetry, raises explainable alerts with traceable evidence, maps each one to a Cyber Kill Chain phase, serves a local read-only dashboard, statically analyses encoded artifacts **without executing them**, and offers **human-in-the-loop** process containment. It is a focused, honest tool — not an enterprise SIEM/EDR.

---

## Tabla de contenido

- [¿Qué es y qué no es?](#qué-es-y-qué-no-es)
- [Características](#características)
- [Capturas](#capturas)
- [Inicio rápido](#inicio-rápido)
- [Comandos (CLI)](#comandos-cli)
- [Reglas de detección y fases](#reglas-de-detección-y-fases)
- [Arquitectura](#arquitectura)
- [Respuesta y contención](#respuesta-y-contención)
- [Pruebas](#pruebas)
- [Seguridad del propio software](#seguridad-del-propio-software)
- [Hoja de ruta](#hoja-de-ruta)
- [Contribuir](#contribuir)
- [Licencia](#licencia)
- [Aviso ético y legal](#aviso-ético-y-legal)

---

## ¿Qué es y qué no es?

VIGÍA-SOC nace como proyecto educativo y crece como herramienta de ciberseguridad defensiva. Su valor está en la **transparencia**: cada detección es una hipótesis con su evidencia a la vista, y todo el comportamiento es inspeccionable y reproducible.

| ✅ Qué **es** | ❌ Qué **no es** |
|---|---|
| Un motor de correlación explicable, local y portátil | Un SIEM/EDR comercial a gran escala |
| Detección por reglas mapeada a la Cyber Kill Chain | Un IDS/IPS de red que inspecciona tráfico en línea |
| Un panel de solo lectura con evidencia trazable | Un bloqueador automático de amenazas |
| Contención manual de procesos (con confirmación) | Una herramienta que actúa por su cuenta |
| Análisis estático de artefactos **sin ejecutarlos** | Un motor que atribuye autoría de un ataque |

> Las alertas son **hipótesis** basadas en evidencia, no confirmaciones de intrusión. La recolección es puntual (una fotografía por ejecución), no vigilancia continua, y **requiere autorización** del responsable del activo.

## Características

- 🧩 **Normalización estricta** de eventos heterogéneos a un contrato único, con identificador **SHA-256** (deduplicación idempotente).
- 🔗 **31 reglas (R01–R31)** con correlación por ventana temporal, cada una con fase, severidad, recomendación, **confianza (BAJA/MEDIA/ALTA)** y evidencia.
- 🧯 **Precursor de ransomware (R30)**: detecta el borrado de *shadow copies* y la desactivación de la recuperación (`vssadmin/wmic shadowcopy delete`, `wbadmin delete`, `bcdedit … recoveryenabled no`) — la señal más accionable **antes** del cifrado (MITRE T1490).
- 🎛️ **Mapeo a MITRE ATT&CK**: cada regla se ubica en el marco ATT&CK (técnica + táctica), con vista de cobertura en el panel y en el informe ejecutivo. Honesto: las reglas informativas no afirman técnicas ofensivas.
- 📄 **Informe ejecutivo** en HTML autocontenido (listo para «Imprimir → PDF»), accesible desde la CLI (`informe`) y **desde el propio panel** (botón «Imprimir informe»).
- 🛰️ **IDS de red por flujos (sensor pasivo):** detecta **escaneos entrantes** contra tu equipo (R29) leyendo la tabla de conexiones del sistema, sin capturar paquetes ni dependencias.
- 📡 **Captura de paquetes opcional (IDS, nunca en línea):** con la dependencia *opcional* `scapy` y privilegios de administrador, `python -m vigia_soc captura` observa el tráfico TCP y ve también los **escaneos de media apertura** (SYN que no completan). Solo observa —jamás bloquea ni modifica tráfico— y si falta `scapy` degrada con un mensaje claro; el núcleo sigue siendo cero-dependencias.
- 🎯 **Mapeo a la Cyber Kill Chain** (7 fases): del reconocimiento a las acciones sobre los objetivos.
- 🛰️ **Radar de red**: descubre los dispositivos de tu red local (IP + MAC + **fabricante**) y **avisa cuando aparece uno nuevo o desconocido** (posible intruso en tu WiFi). El fabricante sale de una **base OUI local** (offline) y detecta las MAC aleatorias de privacidad.
- 📡 **Presencia de dispositivos**: te avisa cuando un equipo conocido se **reconecta** (R16) o se **desconecta** (R17), con la **última vez visto**.
- 🔌 **Vigilancia de puertos y conexiones**: detecta **servicios sensibles expuestos** (Telnet, FTP, SMB, RDP…), **conexiones entrantes** desde otras máquinas y **puertos nuevos** a la escucha.
- 🔑 **Accesos en vivo**: recolecta las autenticaciones del propio sistema (registro de Seguridad de Windows 4624/4625; `/var/log/auth.log` en Linux) para detectar **fuerza bruta** (R07/R08) sin importar logs a mano. Requiere privilegios de administrador/root; sin ellos no falla, simplemente no recolecta.
- 🧭 **Inteligencia de amenazas offline (IOC)**: compara los eventos con una lista local de **IPs y hashes "malos conocidos"** (R18/R19), sin consultar internet. Trae una base de ejemplo (hash EICAR) y tú añades los tuyos en `data/ioc.json` o vuelcas un feed offline.
- ⚓ **Persistencia en vivo**: avisa de un **mecanismo de persistencia nuevo** (R20) —tarea programada, **servicio recién instalado** o clave de arranque en Windows; `crontab` y autostart en Linux—, lo que suele usar el malware para sobrevivir a reinicios.
- 🪟 **Telemetría avanzada de Windows por PowerShell**: el colector `collectors/windows_scan.ps1` detecta **procesos con descarga/ejecución en memoria** (R21), **PowerShell ofuscado** (evento 4104 → R22), **cuentas nuevas o elevadas a administrador** (4720/4728/4732 → R23) y **antivirus/firewall de Windows apagados** (R24). Sin administrador recolecta lo que puede; nunca falla.
- 🕵️ **Evasión, anti-forense y persistencia avanzada** (v0.7): **borrado de registros de eventos** (1102/104 → R25), **arranque automático sospechoso** (claves `Run`/`RunOnce` → R26), **exclusiones de Microsoft Defender** (`Get-MpPreference` → R27) y **persistencia por suscripción de eventos WMI** (`root\subscription` → R28). Filtros estrechos para mantener los falsos positivos al mínimo.
- 👁️ **Modo de vigilancia continua** (`vigilar`): revisa tu red y tu equipo cada cierto tiempo y te avisa en vivo; opcionalmente abre el panel.
- 🔔 **Notificaciones** aunque el panel esté cerrado: aviso de **escritorio** (local) y **webhook opcional** (p. ej. [ntfy.sh](https://ntfy.sh) para que te llegue al **celular**, también fuera de casa).
- 🖥️ **Panel web local** (`127.0.0.1`) de solo lectura: métricas, mapa de fases, severidad, **dispositivos de tu red**, **puertos de tu equipo** y consola de alertas con trazabilidad.
- 🛡️ **Contención manual** de procesos (*human-in-the-loop*): selección + confirmación, con PIDs del sistema protegidos.
- 🚧 **IPS por regla de firewall — apagado por defecto y supervisado:** `vigia_soc` **nunca bloquea solo**. `ips-bloquear <IP>` propone el comando exacto (`netsh`/`iptables`) y solo lo aplica si confirmas con `--si`; cada bloqueo es **reversible** (`ips-desbloquear`) y queda registrado. La IP se valida (sin shell, anti-inyección) y aplicar requiere privilegios de administrador.
- 🔬 **Análisis estático** de artefactos codificados (Base64/XOR/hex, entropía, **AST** sin `exec`/`eval`, extracción de IOC).
- 🪟 **Colector de Windows de grado SOC** (`collectors/windows_collect.ps1`, solo lectura): registro de eventos (Security, System, PowerShell 4104, Defender 5001 y **1116/1117** —amenaza detectada—, y **Sysmon** si está), más **estado en vivo sin administrador** (Defender/firewall apagados, exclusiones, persistencia **WMI**, arranque automático) con manifiesto de salud honesto. Modos `-Mode todo|eventos|estado`.
- 🚑 **Respuesta supervisada en Windows** (`collectors/windows_respond.ps1`): bloqueo/desbloqueo de IP por regla de firewall, finalización de proceso y aislamiento del equipo — **en simulacro por defecto** (`-Execute` para aplicar), con los PID del sistema protegidos y sin poder bloquear el loopback ni una IP propia. Espejo del responder de Linux.
- ⏱️ **Instalador de recolección periódica** (`collectors/Install-VigiaCollector.ps1`): crea una tarea programada que corre el colector y lo ingesta cada N minutos (también en simulacro por defecto).
- 🧪 **211 pruebas** Python (unittest) que corren igual en **Windows, Linux y Docker**, más **31 pruebas Pester** del tooling PowerShell (Windows).
- 🐳 **Reproducible con Docker**; imagen pequeña y determinista.
- 📦 **Cero dependencias de terceros en el núcleo** — solo la biblioteca estándar de Python. La única dependencia opcional es `scapy`, exclusiva del comando `captura`; sin ella todo lo demás funciona igual.

### ¿Por qué sin dependencias?

Una herramienta de seguridad debe ser auditable y no introducir, ella misma, riesgo de cadena de suministro. VIGÍA-SOC usa únicamente la biblioteca estándar de Python (`sqlite3`, `http.server`, `ast`, `hashlib`, `argparse`, `unittest`), por lo que se puede leer de principio a fin y no depende de paquetes externos.

## Capturas

| Consola de alertas (detección) | Diagrama de arquitectura |
|---|---|
| <img src="docs/img/consola-alertas.jpg" width="420"> | <img src="docs/img/arquitectura.png" width="300"> |

## Inicio rápido

Requisito único: **Python 3.10 o superior**. No hay que instalar nada más.

```bash
git clone https://github.com/Toshinori2004/vigia-soc.git
cd vigia-soc
python -m vigia_soc demo         # carga telemetría de demostración (62 eventos → 20 alertas)
python -m vigia_soc serve        # abre el panel en http://127.0.0.1:8765
# …o vigila tu propia red y tu equipo en vivo:
python -m vigia_soc vigilar --panel
```

En **Windows** puedes usar `py -3` en vez de `python`, o el lanzador `VIGIA-SOC.bat` (doble clic → menú).

> ¿No eres experto? Sigue la **[guía de instalación en casa](docs/INSTALACION_EN_CASA.md)**: paso a paso, para Windows y Linux.

### Con Docker

```bash
docker build -t vigia-soc .
docker run --rm -p 8765:8765 vigia-soc        # panel en http://127.0.0.1:8765
docker run --rm vigia-soc python -m unittest discover -s tests   # pruebas en el contenedor
```

### Instalación como paquete (opcional)

```bash
pip install -e .
vigia-soc demo && vigia-soc serve
```

## Comandos (CLI)

```bash
python -m vigia_soc <comando> [--db data/vigia.db]
```

| Comando | Qué hace |
|---|---|
| `demo` | Inserta telemetría sintética y genera alertas (idempotente). |
| `escanear` | Una **foto** de tu equipo y tu red: dispositivos, puertos y procesos. |
| `vigilar [--panel] [--intervalo 60] [--webhook URL]` | **Vigilancia continua** de tu red y tus puertos; **avisa** en escritorio (y al celular con `--webhook`). |
| `aprender` | Marca lo actual (dispositivos y puertos) como **normal** para dejar de avisar de ello. |
| `captura [--segundos 20] [--limite 2000]` | **IDS opcional**: observa el tráfico TCP y detecta escaneos (incl. media apertura). Necesita `scapy` + privilegios; **solo observa, nunca bloquea**. |
| `ips-bloquear <IP> [--si]` | **IPS supervisado**: propone bloquear una IP en el firewall; sin `--si` solo **previsualiza** (nunca bloquea solo). Reversible y registrado. |
| `ips-desbloquear <IP> [--si]` | Revierte un bloqueo del IPS. |
| `ips-listar` | Muestra los bloqueos de firewall vigentes aplicados por VIGÍA-SOC. |
| `ingest <archivo.jsonl>` | Importa eventos recolectados (con autorización). |
| `analyze` | Reevalúa las reglas sobre la base existente. |
| `summary` | Resumen de métricas en JSON. |
| `inspect <artefacto>` | Análisis estático de un artefacto, **sin ejecutarlo**. |
| `respond` | Genera un plan de respuesta sugerido (no ejecuta acciones). |
| `export <archivo> [--formato csv\|cef\|ndjson]` | Exporta las alertas: CSV, **CEF** (ArcSight/Splunk/QRadar) o **NDJSON** enriquecido con ATT&CK (Elastic/Wazuh). |
| `navegador [--out capa.json]` | Genera una capa para el **MITRE ATT&CK Navigator** (mapa de calor de técnicas). |
| `sigma <carpeta>` | Evalúa reglas **Sigma** (JSON/YAML) contra los eventos y guarda coincidencias (`SG:`). Por evento, sin correlación temporal. |
| `fim-baseline <carpeta>` / `fim-check <carpeta>` | Integridad SHA-256 de archivos. |
| `serve [--port 8765] [--host 127.0.0.1]` | Panel web local de solo lectura. |

## Reglas de detección y fases

| Regla | Fase (Cyber Kill Chain) | Señal / condición | Límite honesto |
|---|---|---|---|
| R01 | 1 · Reconocimiento | ≥6 puertos distintos por origen en 5 min | También marca escaneos autorizados |
| R11 | 2 · Armamento | Artefacto codificado con indicio de ejecución (AST, sin ejecutar) | Decodificar no prueba malware |
| R02 | 3 · Entrega | Adjunto con extensión riesgosa | Extensión ≠ malware |
| R03 | 4 · Explotación | Ofimática → PowerShell/CMD o `-EncodedCommand` | Puede ser actividad legítima |
| R07 | 4 · Explotación | ≥5 fallos de autenticación en 10 min | Anomalía de acceso, no explotación confirmada |
| R08 | 4 · Explotación | Acceso correcto tras ≥3 fallos en 15 min | El éxito no confirma compromiso |
| R04 | 5 · Instalación | Nueva tarea programada / cambio en cron | Puede ser cambio administrativo |
| R09 | 5 · Instalación | SHA-256 distinto de la línea base | No atribuye intención ni autor |
| R05 | 6 · Comando y control | ≥4 conexiones con intervalos de 50–70 s | La periodicidad no demuestra C2 |
| R06 | 7 · Acciones s/ objetivos | ≥6 archivos distintos cambiados en 2 min | Backup/indexación pueden coincidir |
| R10 | 7 · Acciones s/ objetivos | Transferencia saliente ≥5 MB | El tamaño no demuestra exfiltración |
| R12 | 1 · Reconocimiento | Dispositivo nuevo/desconocido en tu red local | No distingue un invitado legítimo de un intruso |
| R29 | 1 · Reconocimiento | **Escaneo de puertos entrante**: un origen toca ≥6 puertos tuyos en 5 min | Un escaneo es reconocimiento, no confirma intrusión (la confianza sube si se corrobora) |
| R15 | 5 · Instalación | Puerto nuevo a la escucha respecto a lo aprendido | Un programa legítimo pudo abrirlo |
| R13 | 6 · Comando y control | Servicio sensible expuesto a la red (Telnet, FTP, SMB, RDP…) | Exponer un servicio ≠ estar comprometido |
| R14 | 7 · Acciones s/ objetivos | Conexión entrante desde otra máquina a un servicio tuyo | Puede ser una conexión legítima |
| R16 | 1 · Reconocimiento | Dispositivo conocido se **reconecta** a la red | Normal al encender un equipo |
| R17 | 1 · Reconocimiento | Dispositivo conocido se **desconecta** de la red | Normal al apagar un equipo |
| R18 | 6 · Comando y control | Evento relacionado con una **IP marcada como amenaza** (IOC) | Tan bueno como la lista que cargues |
| R19 | 5 · Instalación | Archivo/artefacto cuyo **hash** coincide con un IOC | Un hash no explica cómo llegó |
| R20 | 5 · Instalación | **Nuevo mecanismo de persistencia** (tarea/servicio/cron/arranque) | Puede ser software legítimo recién instalado |
| R21 | 4 · Explotación | Proceso con **descarga o ejecución en memoria** (línea de comandos) | Revisar el comando; puede ser una herramienta de administración |
| R22 | 4 · Explotación | **PowerShell ofuscado** (evento 4104; descarga/carga en memoria) | Requiere *Script Block Logging* activado en Windows |
| R23 | 5 · Instalación | **Cuenta nueva** o **elevación a administrador** (4720/4728/4732) | Requiere privilegios de administrador para leerlo |
| R24 | 7 · Acciones s/ objetivos | **Antivirus (Defender) o Firewall de Windows desactivado** | Normal si usas otro producto de otra marca |
| R25 | 7 · Acciones s/ objetivos | **Borrado de registros de eventos** (Seguridad 1102 / System 104) | Técnica anti-forense; leer Seguridad requiere administrador |
| R26 | 5 · Instalación | **Arranque automático sospechoso** (claves `Run`/`RunOnce`) | Filtro estrecho (ruta temporal, LOLBin o PowerShell codificado) |
| R27 | 7 · Acciones s/ objetivos | **Exclusión de antivirus** configurada (`Get-MpPreference`) | Puede ser legítima si tú la pusiste (severidad media) |
| R28 | 5 · Instalación | **Persistencia por suscripción de eventos WMI** (`root\subscription`) | Técnica sigilosa; se omite el consumidor por defecto de Windows |
| R30 | 7 · Acciones s/ objetivos | **Inhibición de recuperación** (`vssadmin`/`wbadmin`/`bcdedit`): borra *shadow copies* o desactiva la recuperación | Precursor típico de ransomware (MITRE T1490); aísla el equipo y no reinicies |
| R31 | 5 · Instalación | **Amenaza detectada por el antivirus** (Microsoft Defender 1116/1117): nombre, ruta, acción y severidad | Señal de **máxima confianza**: un AV identificó malware; confirma la contención y el origen |

La columna de la fase **orienta el triage**, no es una verdad forense.

### Confianza y correlación — cómo se acota el «límite honesto»

Cada alerta lleva un nivel de **confianza** que mide —sin inventar certeza— cuánto respalda la evidencia a la hipótesis:

| Nivel | Significado |
|---|---|
| **BAJA** | La señal sola suele ser benigna (un escaneo autorizado, un equipo invitado). |
| **MEDIA** | Indicio razonable, aún sin corroborar. |
| **ALTA** | El contenido es inequívoco, o **varias señales se corroboran** entre sí. |

La confianza **sube solo con correlación real** (misma máquina, ±15 min) y **baja con listas de permitidos**. Así el límite honesto se encoge cuando hay evidencia y se mantiene honesto cuando no la hay. Ejemplos:

- **R01** (escaneo) nace **BAJA**; si va seguido de fallos de autenticación, un servicio nuevo o una conexión entrante en el mismo equipo, sube a **ALTA**. Si el origen está en tu lista de escáneres autorizados, se queda en **BAJA**.
- **R03** (Ofimática→PowerShell) es **MEDIA** por la sola cadena de procesos, pero **ALTA** si el comando trae `-EncodedCommand` o un *cradle* de descarga en memoria.
- **R13** (servicio expuesto) sube a **ALTA** cuando hay además una **conexión entrante** real a ese mismo puerto (R14).

**Lista de permitidos (opcional, local, nunca se publica):** crea `data/allowlist.json` con las IP que no deben elevar la confianza:

```json
{ "escaneres_autorizados": ["192.168.1.10"], "ips_gestion": ["192.168.1.1"] }
```

Si el archivo no existe, VIGÍA-SOC funciona igual (sin lista).

## Arquitectura

<div align="center"><img src="docs/img/arquitectura.png" width="420"></div>

Pipeline de responsabilidad única por módulo: recolección → normalización (contrato + SHA-256) → persistencia (SQLite WAL) → detección y correlación → mapeo a la Kill Chain → respuesta → panel local. Detalle en [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Respuesta y contención

VIGÍA-SOC **no bloquea de forma automática**. La contención convierte una hipótesis en una acción, siempre con decisión humana:

<div align="center"><img src="docs/img/flujo.png" width="760"></div>

El operador selecciona el proceso y confirma; la función de contención protege los PID del sistema (0–4) y el propio servidor, y usa `taskkill` en Windows o `SIGKILL` en POSIX. Las acciones con efecto exigen una cabecera anti-CSRF propia (`X-Vigia`), de modo que solo el panel puede invocarlas. Fuera del panel, `collectors/windows_respond.ps1` ofrece esas mismas acciones desde PowerShell —y además bloqueo de IP por firewall y aislamiento del equipo— en **simulacro por defecto** (`-Execute` para aplicar), con los mismos candados de PID y la negativa a bloquear IPs propias.

## Pruebas

```bash
python -m unittest discover -s tests -v
```

211 pruebas cubren normalización (incluido **determinismo del `id`** y *fuzz* de validación), detección regla por regla, los sensores de red y puertos, la **captura opcional de paquetes** (transformación pura paquete→evento y degradación sin `scapy`), el **fabricante por MAC**, la **presencia** (reconexión/desconexión), los **accesos en vivo** (fuerza bruta), la **inteligencia de amenazas** (IOC), la **persistencia**, la **telemetría avanzada de Windows** (R21–R24), la **evasión, anti-forense y persistencia avanzada** (R25–R28), el **escaneo entrante por flujos** (R29), la **inhibición de recuperación / ransomware** (R30), la **amenaza detectada por el antivirus** (R31), el **mapeo MITRE ATT&CK**, el **informe ejecutivo** (escapado de HTML) y la **confianza con correlación** (BAJA/MEDIA/ALTA), los avisos (escritorio y webhook), el **endurecimiento del servidor** (lista blanca de Host anti-rebinding, tope de cuerpo, cerrojo de escaneo, anti-path-traversal de `/brand/`), la **inyección de fórmulas CSV**, la **validación de host** y la contención (con un proceso "canario" que se crea y se finaliza dentro de la propia prueba), la **interoperabilidad SIEM** (CEF/NDJSON y capa para el ATT&CK Navigator), el **motor Sigma** (modificadores, condiciones y subset YAML) y la **autenticación por token** del panel.

<div align="center"><img src="docs/img/pruebas-kali.png" width="640"></div>

## Seguridad del propio software

- Escucha solo en `127.0.0.1` (la opción `0.0.0.0` es exclusiva del contenedor/laboratorio).
- **Lista blanca de cabecera `Host`** en el enlace local: defensa contra **DNS-rebinding**.
- **Content-Security-Policy** estricta; valores del panel insertados como texto (mitiga XSS).
- Acciones con efecto protegidas con cabecera **anti-CSRF**; **tope de cuerpo** (64 KiB) y **cerrojo anti-escaneos** concurrentes; PID del sistema **protegidos**.
- Ruta `/brand/` con lista blanca alfanumérica (**anti path-traversal**); análisis estático resistente a artefactos hostiles.
- Recolectores de **solo lectura**; el análisis de artefactos **nunca ejecuta** el contenido.
- Exportación CSV con **neutralización de inyección de fórmulas**; informes HTML con todo el texto **escapado**.
- Imagen Docker con usuario **sin privilegios**. Sin conexiones salientes ni CDN. CI con **privilegio mínimo** y **Dependabot**.

Reporte de vulnerabilidades: ver [`SECURITY.md`](SECURITY.md).

## Hoja de ruta

VIGÍA-SOC crece por fases, a la vista de la comunidad. Próximos objetivos (no implementados aún):

- [x] Modo **monitoreo continuo** (`vigilar`), no solo recolección puntual.
- [x] **Radar de red** y **vigilancia de puertos/conexiones** (v0.2).
- [x] Recolector nativo de procesos para **Linux**.
- [x] **Notificaciones** (escritorio y webhook/ntfy) con el panel cerrado (v0.3).
- [x] **Fabricante por MAC (OUI)** y **presencia** de dispositivos (v0.4).
- [x] **Accesos en vivo** (fuerza bruta) en Windows y Linux (v0.4).
- [x] **Inteligencia de amenazas offline (IOC)** y **persistencia en vivo** (v0.5).
- [x] Mapeo a **MITRE ATT&CK** además de la Cyber Kill Chain.
- [x] **Informe ejecutivo** (HTML/PDF), **colector de Windows**, **autodiagnóstico** y **lanzador único**.
- [x] **Endurecimiento de seguridad** del propio servidor (auditoría del panel de expertos).
- [x] Reglas declarativas estilo **Sigma** (subset stdlib, por evento) y **autenticación por token** del panel.
- [x] Exportación a **SIEM** (**CEF** / **NDJSON**) y capa para el **ATT&CK Navigator**.
- [ ] Ingesta y exportación de **syslog**; medición empírica de falsos positivos con tráfico benigno.
- [ ] Correlación temporal en reglas Sigma (`count`/`near`) y export a **STIX**.
- [ ] Agregación **multi-host** y firma del ejecutable (Authenticode/PyInstaller).

¿Te interesa alguna? Abre un *issue* o un *pull request*.

## Contribuir

¡Las contribuciones son bienvenidas! Lee la [guía de contribución](CONTRIBUTING.md) y el [código de conducta](CODE_OF_CONDUCT.md). En resumen: abre un issue para proponer un cambio, crea una rama, añade pruebas y asegúrate de que `python -m unittest discover -s tests` pasa.

## Licencia

Distribuido bajo la licencia **Apache-2.0**. Ver [`LICENSE`](LICENSE) y [`NOTICE`](NOTICE).

## Aviso ético y legal

VIGÍA-SOC es una herramienta **defensiva y educativa**. La recolección de telemetría y la finalización de procesos deben realizarse **solo sobre activos propios o con autorización expresa** del responsable; su uso sobre sistemas de terceros sin consentimiento puede constituir una infracción. La herramienta no automatiza bloqueos ni atribuye autoría, y presenta sus detecciones como hipótesis que requieren validación humana. Los datos de demostración son ficticios.

---

<div align="center"><sub>Hecho con 🛡️ para la comunidad de ciberseguridad.</sub></div>
