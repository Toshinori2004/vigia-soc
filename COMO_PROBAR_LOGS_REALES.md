# Demo con logs REALES (no sintéticos)

La demo normal usa datos sintéticos de laboratorio. Esta guía te deja correr
VIGÍA-SOC sobre **eventos reales de autenticación** de tu propio equipo, para que
en la sustentación muestres telemetría genuina (el panel lo marca como
**"TELEMETRÍA NO SIMULADA"**, no como "MODO DEMOSTRACIÓN").

Los datos reales entran en una base **separada** (`data/real.db`); la demo
sintética (`data/vigia.db`) queda intacta.

---

## Linux / Kali (recomendado)

En Kali, el servicio SSH registra cada intento de acceso en `/var/log/auth.log`.
Vamos a generar unos intentos reales y detectarlos.

### Paso 1 — Generar eventos reales (opcional pero vistoso)

Si tienes el servicio SSH activo, provoca unos fallos de acceso reales desde el
propio equipo (te pedirá contraseña; escribe una incorrecta 3-4 veces y luego
entra bien una vez):

```
sudo systemctl start ssh          # arranca SSH si no está activo
ssh usuarioinexistente@localhost  # falla a propósito (repite 3-4 veces)
ssh TU_USUARIO@localhost          # entra bien una vez
```

Esos intentos quedan registrados de verdad en `/var/log/auth.log`.

### Paso 2 — Correr la demo real de un tirón

```
sudo bash collectors/demo_logs_reales.sh
```

El script lee `/var/log/auth.log` (solo lectura), ingiere los eventos en
`data/real.db`, muestra el resumen y abre el panel en
**http://127.0.0.1:8765**. Ciérralo con `Ctrl + C`.

En el panel verás el badge **"● TELEMETRÍA NO SIMULADA"** y, si hubo varios
fallos seguidos desde una misma IP, las alertas **R07** (fuerza bruta) y **R08**
(acceso correcto tras varios fallos) en la fase 4 (Explotación).

### Hacerlo paso a paso (en vez del script)

```
sudo bash collectors/linux_auth.sh /var/log/auth.log > data/datos_linux_reales.jsonl
python3 -m vigia_soc --db data/real.db ingest data/datos_linux_reales.jsonl
python3 -m vigia_soc --db data/real.db summary
python3 -m vigia_soc --db data/real.db respond --out data/plan_real.md
python3 -m vigia_soc --db data/real.db serve
```

> Si `/var/log/auth.log` no existe, tu Kali puede usar el journal. Exporta primero:
> `sudo journalctl -u ssh --no-pager > /tmp/auth.log` y pásale esa ruta al script.

---

## Windows (opcional, avanzado)

Windows Home **no audita** los inicios de sesión ni la creación de procesos por
defecto, así que el recolector no encontrará eventos hasta habilitar la auditoría.
Esto requiere una consola **como administrador**:

```
auditpol /set /subcategory:"Inicio de sesión" /success:enable /failure:enable
auditpol /set /subcategory:"Creación de procesos" /success:enable
```

Luego genera actividad (cierra y abre sesión, abre algún programa) y exporta:

```
.\collectors\windows_events.ps1 -Hours 24 -OutputPath .\data\windows_reales.jsonl
py -3 -m vigia_soc --db data\real.db ingest .\data\windows_reales.jsonl
py -3 -m vigia_soc --db data\real.db serve
```

Para dejarlo como estaba (desactivar la auditoría), repite los `auditpol` con
`/success:disable /failure:disable`.

---

## Volver a la demo sintética

No hay que deshacer nada: la demo vive en otra base. Para mostrarla de nuevo:

```
python3 -m vigia_soc serve          # usa data/vigia.db (62 eventos / 20 alertas)
```

---

## Qué decir en la sustentación

- "Estos eventos son **reales**, salieron de `/var/log/auth.log` de este equipo;
  el panel lo marca como telemetría no simulada."
- "El mismo motor que corre sobre datos de laboratorio corre sobre datos reales
  sin cambiar una línea: solo cambia la fuente."
- "Las alertas son **hipótesis** y la respuesta pasa por decisión humana; el
  sistema no bloqueó nada."
