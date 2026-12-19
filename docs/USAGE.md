# Guía de uso

Requisito único: **Python 3.10+**. No hay dependencias que instalar.

## Comandos básicos

```bash
python -m vigia_soc demo       # telemetría sintética → 62 eventos, 20 alertas
python -m vigia_soc summary    # métricas en JSON
python -m vigia_soc serve      # panel en http://127.0.0.1:8765
```

Todos los comandos aceptan `--db <ruta>` para elegir la base SQLite (por defecto `data/vigia.db`).

## Ingesta de telemetría real (con autorización)

### Linux — auth.log (Bash)

```bash
# Muestra de laboratorio incluida:
bash collectors/linux_auth.sh --demo lab/auth.sample.log > data/linux.jsonl
# En un equipo autorizado:
bash collectors/linux_auth.sh /var/log/auth.log > data/linux.jsonl
python -m vigia_soc ingest data/linux.jsonl
```

El adaptador lee `sshd` en formato syslog clásico e **infiere el año y la zona horaria local**: revisa las marcas de tiempo antes de usarlas como evidencia.

### Windows — eventos (PowerShell)

```powershell
.\collectors\windows_events.ps1 -Hours 24 -MaxEvents 500 -OutputPath .\data\windows.jsonl
py -3 -m vigia_soc ingest data\windows.jsonl
```

Lee eventos 4624/4625/4688/4698. El script **no** cambia las políticas de auditoría y **no** exporta la línea de comandos completa (solo un indicador de codificación), para minimizar la exposición de datos.

## Análisis estático de un artefacto (sin ejecutarlo)

```bash
python -m vigia_soc inspect lab/muestra_codificada.b64.txt
```

Decodifica por capas, calcula SHA-256 y entropía, lee el código con `ast` para listar llamadas peligrosas (`exec`, `eval`, `__import__`) y extrae IOC. El contenido **nunca se ejecuta**. La muestra `lab/muestra_benigna.b64.txt` no genera alerta (control de falsos positivos).

## Integridad de archivos (FIM)

```bash
python -m vigia_soc fim-baseline lab/control
# ... tras un cambio ...
python -m vigia_soc fim-check lab/control
```

La línea base se guarda **fuera** de la carpeta vigilada y no se sobrescribe sola. Una diferencia produce una alerta R09.

## Plan de respuesta y exportación

```bash
python -m vigia_soc respond                 # genera data/plan_respuesta.md (no ejecuta nada)
python -m vigia_soc export data/alertas.csv # exporta alertas a CSV
```

## Panel y contención

```bash
python -m vigia_soc serve --port 8765
```

En el panel puedes:

- Ver métricas, el mapa de la Cyber Kill Chain, la severidad y la **consola de alertas con trazabilidad**.
- **Analizar ahora** (solo Windows): re-recolecta procesos del equipo en solo lectura.
- **Contención**: seleccionar un proceso y finalizarlo **con confirmación**. Los PID del sistema están protegidos. Es una acción real sobre el equipo; úsala solo sobre activos propios o autorizados.

## Docker

```bash
docker build -t vigia-soc .
docker run --rm -p 8765:8765 vigia-soc
docker run --rm vigia-soc python -m unittest discover -s tests
```

## Pruebas

```bash
python -m unittest discover -s tests -v
```
