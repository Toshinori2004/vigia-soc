# Auditoría de seguridad de VIGÍA-SOC (visión de experto)

> Fecha: 2026-12-14 · Versión auditada: 0.3.0 · Alcance: capacidad de detección,
> cobertura de la Cyber Kill Chain, simulaciones y ejecución multiplataforma.
> Este informe es **honesto por diseño**: dice lo que el software ve y lo que
> **no** ve, para no generar una falsa sensación de seguridad.
>
> **Actualización v0.4 (misma fecha):** a raíz de esta auditoría se añadió
> **recolección de accesos en vivo** (R07/R08 ya no dependen de importar logs:
> leen el registro de Seguridad de Windows y `/var/log/auth.log`, con permisos),
> **fabricante por MAC (OUI)** y **presencia** de dispositivos (R16/R17). Las
> filas afectadas de la tabla de la sección 3 se marcan abajo.
>
> **Actualización v0.5 (misma fecha):** se añadieron los dos puntos prioritarios
> de la sección 6: **inteligencia de amenazas offline (IOC)** —marca IPs y hashes
> "malos conocidos" (R18/R19)— y **detección de persistencia en vivo** (R20:
> tareas programadas, claves de arranque, cron y autostart).
>
> **Actualización v0.6 (2026-12-16):** **telemetría avanzada de Windows por
> PowerShell**, que cubre parte de la "superficie" que una Kill Chain necesita
> para ver un troyano en acción: **procesos con descarga/ejecución en memoria**
> (R21), **PowerShell ofuscado** vía evento 4104 (R22), **cuentas nuevas o
> elevadas a administrador** vía 4720/4728/4732 (R23) y **antivirus/firewall de
> Windows desactivados** (R24); los **servicios recién instalados** (7045)
> alimentan R20. Verificado en vivo sobre el equipo real (617 eventos, 0
> inválidos; R22 afinado a indicios fuertes para evitar falsos positivos del
> editor de PowerShell). Quedan pendientes **MITRE ATT&CK**, **beaconing/C2 en
> vivo** y el **endurecimiento del panel/BD**; esta telemetría es específica de
> Windows (R22 exige *Script Block Logging*; R23 exige administrador).

> **Actualización v0.7 (2026-12-19):** **evasión, anti-forense y persistencia
> avanzada por PowerShell**: **borrado de registros de eventos** vía 1102/104
> (R25), **arranque automático sospechoso** en claves `Run`/`RunOnce` con filtro
> estrecho (R26), **exclusiones de Microsoft Defender** vía `Get-MpPreference`
> (R27, severidad media) y **persistencia por suscripción de eventos WMI** en
> `root\subscription`, omitiendo el consumidor por defecto de Windows (R28). Se
> añadió un **guion de demostración para clase** (`docs/GUION_DEMOSTRACION_CLASE.md`).
> 28 reglas, 73 pruebas. Siguen pendientes **MITRE ATT&CK**, **beaconing/C2 en
> vivo** y el **endurecimiento del panel/BD**. Notas honestas: R25 (Seguridad) y
> parte de R26/R28 rinden mejor con administrador; R27 puede ser una exclusión
> legítima configurada por el usuario.

---

## 1. Veredicto rápido

**¿Detecta un virus o un troyano?**

- **Como antivirus/EDR: NO.** VIGÍA-SOC no escanea archivos por firmas, no mira la
  memoria, no tiene heurística de malware ni inteligencia de amenazas. **No
  encontrará un virus "dormido" en el disco.**
- **Como SOC de comportamiento: SÍ, detecta la ACTIVIDAD de un troyano en marcha.**
  El ciclo de vida de un troyano (entrar, ejecutarse, persistir, llamar a casa,
  robar) deja un rastro de eventos, y las reglas de VIGÍA-SOC atrapan y clasifican
  ese rastro en las 7 fases de la Cyber Kill Chain.

**¿"Actúa bien" la Cyber Kill Chain?** Sí, pero entendiendo qué hace: es el marco
de **clasificación y triaje**. Ordena cada alerta en su fase (Reconocimiento →
Acciones sobre objetivos), añade una recomendación y trata la alerta como una
**hipótesis**, no como una acusación. La Kill Chain no "detecta" por sí sola:
detectan las **reglas** a partir de la **telemetría**. Su valor es que un troyano
se ve como una **historia ordenada** en lugar de alertas sueltas.

En una frase: **VIGÍA-SOC es un SIEM-ligero + monitor de red/puertos + FIM +
análisis estático, con humano en el bucle. No es un antivirus.** Y así es,
justamente, como trabaja un SOC real: el SOC vigila el comportamiento; el
antivirus/EDR vigila los archivos. Son capas complementarias.

---

## 2. Prueba con simulaciones

### 2.1 Simulación de troyano completo (comando `demo`)

Telemetría sintética que recorre las 7 fases. Resultado: **47 eventos → 11 alertas**,
**una por cada fase de la Kill Chain**:

| Fase | Regla | Qué detectó |
|---|---|---|
| 1 · Reconocimiento | R01 | Escaneo de múltiples puertos desde una IP |
| 2 · Armamento | R11 | Artefacto codificado con indicio de ejecución (análisis estático) |
| 3 · Entrega | R02 | Adjunto peligroso `factura_urgente.js` |
| 4 · Explotación | R03 | Word lanzando PowerShell con comando codificado |
| 4 · Explotación | R07 | Fallos de autenticación repetidos (fuerza bruta) |
| 4 · Explotación | R08 | Login correcto tras varios fallos |
| 5 · Instalación | R04 | Tarea programada de persistencia |
| 5 · Instalación | R09 | Cambio de integridad SHA-256 de un archivo |
| 6 · Comando y control | R05 | Conexiones periódicas compatibles con beaconing |
| 7 · Acciones | R06 | Cambios masivos de archivos |
| 7 · Acciones | R10 | Transferencia saliente de alto volumen (exfiltración) |

Y, de forma deliberada, el ruido legítimo (logins normales, tráfico HTTPS normal)
**no** generó alertas: no "cría lobos".

### 2.2 Simulación de backdoor (reglas de red v0.2)

Un troyano que abre una puerta trasera. Resultado: **4 eventos → 5 alertas**:

| Fase | Regla | Qué detectó |
|---|---|---|
| 1 · Reconocimiento | R12 | Dispositivo desconocido en la red (el atacante) |
| 5 · Instalación | R15 | Puerto nuevo a la escucha (Telnet 23 y backdoor 4444) |
| 6 · Comando y control | R13 | Servicio sensible expuesto (Telnet) |
| 7 · Acciones | R14 | Alguien conectado al puerto 4444 del equipo |

**Conclusión de las simulaciones:** las 15 reglas cubren la Kill Chain de punta a
punta y disparan donde deben, sin falsos positivos con tráfico normal.

---

## 3. Cobertura real: EN VIVO vs. requiere telemetría

Esto es lo más importante para no engañarse. VIGÍA-SOC **recolecta solo** parte de
la telemetría; el resto hay que **alimentárselo** (logs autorizados o FIM manual).

| Regla | Señal | ¿Se recolecta sola hoy? |
|---|---|---|
| R12 Dispositivo nuevo | Tabla ARP + barrido | ✅ EN VIVO (`escanear`/`vigilar`) |
| R13 Servicio expuesto | Puertos a la escucha | ✅ EN VIVO |
| R14 Conexión entrante | Conexiones del equipo | ✅ EN VIVO |
| R15 Puerto nuevo | Puertos a la escucha | ✅ EN VIVO |
| R03 Cadena de procesos | Procesos en ejecución | ⚠️ EN VIVO parcial (foto puntual; en vivo solo Windows) |
| R06/R09 FIM (integridad) | Hash de archivos | ⚠️ Bajo demanda (`fim-baseline` / `fim-check` sobre una carpeta) |
| R11 Artefacto codificado | Análisis estático | ⚠️ Bajo demanda (`inspect` de un archivo) |
| R01 Reconocimiento | Log de firewall | ❌ Requiere log importado |
| R02 Adjunto peligroso | Log de correo | ❌ Requiere log importado |
| R04 Persistencia | Tareas programadas / cron | ❌ Requiere log importado |
| R05 Beaconing C2 | Histórico de conexiones salientes | ❌ Requiere log importado |
| R07/R08 Autenticación | Log de accesos (4625/4624, auth.log) | ✅ EN VIVO desde v0.4 (requiere admin/root) |
| R10 Exfiltración (volumen) | Contabilidad de bytes salientes | ❌ Requiere log importado |

> Traducción: **en modo "en casa" (escanear/vigilar) hoy están activas de forma
> autónoma R12–R15 y una foto de procesos.** Las reglas de host más potentes están
> construidas y probadas, pero esperan que les llegue la telemetría. **Cerrar esa
> brecha es lo que más subiría la detección real.**

---

## 4. Límites honestos (lo que NO ve)

1. **No es antivirus:** sin firmas, sin heurística de malware, sin escaneo de
   memoria. No reconoce malware conocido por su archivo.
2. **Sin inteligencia de amenazas (IOCs):** no compara IPs/dominios/hashes contra
   listas de "malos conocidos".
3. **Procesos = foto, no película:** toma una instantánea; un proceso malicioso
   efímero (que arranca y muere entre escaneos) se escapa. Un EDR real usa ganchos
   de kernel (ETW/Sysmon, eBPF); VIGÍA-SOC muestrea.
4. **R03 en vivo solo en Windows** (la detección por `comando codificado` y
   `Office→PowerShell` depende del colector de Windows).
5. **Exfiltración:** ve la conexión, el puerto, la IP, el proceso y (con log) el
   volumen, pero **no el contenido** de lo que sale. No es DLP.
6. **Endurecimiento pendiente:** el panel no pide autenticación (mitigado: solo
   escucha en `localhost`) y la base de datos no está cifrada ni sellada.

---

## 5. ¿Ejecutable en Windows y Linux? SÍ — comprobado

| | Windows 11 | Linux (Kali WSL, Python 3.14) |
|---|---|---|
| Pruebas automáticas | ✅ 41/41 | ✅ 41/41 |
| Simulación de troyano (`demo`) | ✅ 11 alertas | ✅ 11 alertas |
| Sensor de red/puertos | ✅ (netstat + ARP) | ✅ (`/proc/net/tcp` + ARP) |
| Sensor de procesos | ✅ (PowerShell) | ✅ (`/proc`, 57 procesos leídos) |

Cero dependencias externas (solo biblioteca estándar de Python 3.10+), lo que lo
hace auditable y portátil.

---

## 6. Qué le falta (prioridad de experto) y hoja de ruta

Ordenado por **cuánto sube la detección real** frente al esfuerzo:

1. **Recolección de host EN VIVO (lo que más impacta).** Hacer que R04/R07/R08
   disparen solas, sin importar logs a mano:
   - *Windows:* leer el Registro de eventos (4625/4624 accesos, 4698 tareas, 7045
     servicios) y, si está, Sysmon (proceso/red/archivo).
   - *Linux:* `auth.log`, `crontab`, `ss` para conexiones, `auditd`/inotify.
2. **Inteligencia de amenazas offline (IOCs):** una lista local de IPs/dominios/
   hashes maliciosos para marcar conexiones y archivos "malos conocidos" (encaja
   con los *feeds offline* que ya manejas en otros proyectos).
3. **Presencia + fabricante por MAC (estilo NetAlertX) → v0.4:** saber quién entró,
   quién se fue, última vez visto, y el fabricante de cada dispositivo (OUI).
4. **Persistencia en vivo:** autoruns/registro/servicios/cron de forma continua.
5. **Beaconing en vivo:** llevar un histórico de conexiones salientes para que R05
   actúe sin logs.
6. **Endurecimiento:** token de acceso al panel, sellado/firma de la base de datos,
   rotación de la bitácora.
7. *(Opcional, cambia el alcance)* integrar un motor de firmas real (p. ej. ClamAV)
   si se quiere capacidad "antivirus" — pero introduce una dependencia pesada.

### Recomendación de alcance para la v0.4

Para no romper el principio "cero dependencias / fácil en casa", propongo una v0.4
en **dos frentes de alto valor**:

- **(A) Presencia y fabricante por MAC** (lo de NetAlertX): avisos de conexión/
  reconexión/desconexión, "última vez visto" y nombre del fabricante (base OUI
  offline). Es lo que más agradece el usuario de casa.
- **(B) Primer paso de "host en vivo":** recolección autónoma de accesos
  (R07/R08) en Windows y Linux, para que la fuerza bruta se detecte sola.

Dejar IOCs y persistencia-en-vivo para la v0.5.

**Esfuerzo recomendado:** **alto** (es una entrega técnica con detección real y
pruebas en dos sistemas). *Más esfuerzo no significa más rápido;* significa más
revisión por reglas, más pruebas y validación en vivo en Windows y en tu Kali.
