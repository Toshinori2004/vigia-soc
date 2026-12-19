# Cómo ejecutar y probar VIGÍA-SOC

Guía corta para dejar el sistema funcionando y revisar cada parte. Sirve igual en
**Windows** y en **Linux/Kali**: el código usa solo la biblioteca estándar de
Python, no necesita `pip install` ni conexión a internet.

La única diferencia entre sistemas es cómo se llama a Python:

- Windows: `py -3 ...`  (o `python ...` si no tienes el lanzador `py`)
- Linux/Kali: `python3 ...`

En esta guía escribo `python`; reemplázalo por lo que corresponda a tu equipo.

---

## 0. Requisito

Comprueba que tienes Python 3.10 o superior y sitúate en la carpeta del proyecto:

```
cd VIGIA_SOC_PRO
python --version
```

Debe decir 3.10 o más. Si sale menos, actualiza Python.

---

## 1. Generar la telemetría y las alertas

```
python -m vigia_soc demo
```

Qué deberías ver: `Eventos nuevos: 47 | alertas nuevas: 11`.
(Si lo corres otra vez no duplica nada: la base es idempotente.)

```
python -m vigia_soc summary
```

Verás el resumen por fase y severidad: 7 fases con alertas (incluida la fase 2,
Armamento) y el reparto 6 ALTA / 5 MEDIA.

---

## 2. Analizar un artefacto codificado (Sesión 5)

```
python -m vigia_soc inspect lab/muestra_codificada.b64.txt
```

Decodifica el artefacto, saca su huella SHA-256, lo lee con `ast.parse` y marca
`exec`/`__import__`, extrae el dominio `demo.invalid` y termina con
`"hipotesis": "revisar"`. Lo importante: **nunca ejecuta el contenido**.

Para ver que un artefacto inofensivo NO genera alarma:

```
python -m vigia_soc inspect lab/muestra_benigna.b64.txt
```

---

## 3. Generar el plan de respuesta (remediación guiada)

```
python -m vigia_soc respond
```

Crea `data/plan_respuesta.md` con un plan por alerta (contención y seguimiento),
marcado "requiere aprobación humana". Ábrelo y léelo: el motor **no ejecuta**
ninguna de esas acciones, solo las sugiere.

---

## 4. Correr las pruebas automáticas

```
python -m unittest discover -s tests -v
```

Deben pasar las **119 pruebas** (`OK`). Incluyen una que demuestra, con un archivo
centinela, que el analizador nunca ejecuta el artefacto.

---

## 5. Abrir el panel web

```
python -m vigia_soc serve
```

Abre en el navegador: **http://127.0.0.1:8765**
(En Windows también puedes hacer doble clic en `iniciar_windows.bat`; en Linux,
`./iniciar_linux.sh`.)

En el panel:

- Arriba: 62 eventos, 20 alertas, 29 reglas.
- Cyber Kill Chain: las 7 fases con su conteo (la fase 2 ya cubierta).
- Baja hasta "Consola de alertas" y **haz clic en una fila** (por ejemplo la R08):
  se despliega la evidencia, la recomendación y el **plan de respuesta sugerido**.

Para cerrar el servidor: `Ctrl + C`.

---

## Analizar ESTA PC (Windows, datos reales)

Además de la demo, puedes correr el motor sobre la telemetría **real de tu propio
Windows**: todos los programas en ejecución, sus procesos padre, las conexiones de
red activas y las tareas sospechosas.

**Doble clic en `analizar_mi_pc.bat`** (o desde la terminal):

```
collectors\windows_scan.ps1  ->  lee tu PC (solo lectura, sin admin)
py -3 -m vigia_soc --db data\real.db ingest data\mi_pc.jsonl
py -3 -m vigia_soc --db data\real.db serve
```

El `.bat` hace todo y abre el navegador en http://127.0.0.1:8765. En el panel, baja
al **MÓDULO 06 / Registro de eventos**: ahí ves cada programa en ejecución como
`proceso ← proceso_padre`, y en **Conexión de red** a dónde habla tu equipo.

> Importante: una página web no puede leer tu PC por sí sola (está aislada). Por eso
> la recolección la hace el `.bat` una vez; de ahí, todo se ve en el navegador.
>
> En un PC sano lo normal es ver **0 alertas** — y eso es lo correcto, no un fallo.
> El sistema es de **solo lectura**: no bloquea ni modifica nada. Es una **foto del
> momento**, no vigilancia continua, y **no reemplaza** a tu antivirus.

## 6. Exportar evidencia (opcional)

```
python -m vigia_soc export data/alertas.csv
```

Genera un CSV con las alertas para adjuntar como evidencia.

---

## Nota honesta

Todos los datos son **sintéticos y de laboratorio**: sirven para demostrar el
flujo, no representan una red real ni tasas reales de detección. El sistema no
bloquea equipos, no confirma intrusiones y no atribuye autoría; las alertas son
hipótesis y la respuesta siempre pasa por decisión humana.
