# Arquitectura

VIGÍA-SOC es un *pipeline* de responsabilidad única por módulo. Cada etapa recibe una entrada bien definida y entrega una salida verificable, lo que facilita las pruebas y el razonamiento sobre la seguridad del propio software.

<div align="center"><img src="img/arquitectura.png" width="460"></div>

## Flujo de datos

```
Recolector (Bash / PowerShell)
        │  JSONL (una línea = un evento)
        ▼
model.normalize()      → valida el contrato + calcula SHA-256 (deduplicación)
        ▼
storage  (SQLite WAL)  → tabla events
        ▼
detection.detect()     → reglas R01–R11 + correlación por ventana temporal
        ▼
alerta { fase, severidad, evidencia, recomendación }  → tabla alerts
        ▼
server (http.server, 127.0.0.1) + panel HTML/JS de solo lectura
```

## Módulos

| Módulo | Responsabilidad |
|---|---|
| `model.py` | Contrato de datos: valida tipos, longitudes, IP y zona horaria; identificador SHA-256. |
| `storage.py` | Persistencia SQLite (WAL); tablas `events` y `alerts`; lectura para el panel. |
| `detection.py` | Reglas R01–R11 y correlación por ventana; asigna la fase de la Kill Chain. |
| `response.py` | Playbooks de remediación guiada por regla (no ejecuta acciones). |
| `actions.py` | Contención manual: finaliza un proceso con protecciones y confirmación. |
| `static_analysis.py` | Análisis estático de artefactos (Base64/XOR/hex, entropía, AST, IOC). |
| `fim.py` | Línea base y verificación de integridad SHA-256 de archivos. |
| `demo.py` | Generador de telemetría sintética de laboratorio. |
| `server.py` | Servidor local de solo lectura y endpoints de acción confirmada. |
| `collectors/` | Recolectores Bash y PowerShell que emiten telemetría en JSONL. |

## Contrato del evento

Cada evento normalizado es un objeto con, al menos: `timestamp` (ISO-8601 con zona horaria), `kind`, `source`, `host`, y campos opcionales (`user`, `src_ip`, `dst_ip`, `dst_port`, `process`, `parent_process`, `file_path`, `attachment`, `bytes_out`, `simulated`, `details`). El `id` es el SHA-256 de la forma canónica del evento. Los `kind` y `source` admitidos están acotados por listas blancas en `model.py`.

## Correlación

`detection.windows()` agrupa eventos del mismo tipo por claves (p. ej. host + IP de origen) y recorre cada grupo con una ventana deslizante de *N* minutos, emitiendo una alerta cuando se cumple un mínimo de ocurrencias y un predicado. Sobre esta primitiva se construyen reglas como el escaneo de puertos (R01), los fallos de autenticación (R07/R08) o el *beaconing* (R05).

## Seguridad del diseño

- El servidor escucha solo en `127.0.0.1` (la opción `0.0.0.0` es exclusiva del contenedor).
- Content-Security-Policy estricta; los valores se insertan como texto, no como HTML.
- Las acciones con efecto exigen la cabecera anti-CSRF `X-Vigia`; los PID del sistema están protegidos.
- El análisis de artefactos usa `ast` y **nunca** `exec`/`eval`.
- Sin dependencias de terceros: toda la superficie es auditable.
