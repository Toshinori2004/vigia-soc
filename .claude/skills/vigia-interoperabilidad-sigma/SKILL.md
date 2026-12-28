---
name: vigia-interoperabilidad-sigma
description: >-
  Método de VIGÍA-SOC para interoperar con un SOC profesional SIN añadir
  dependencias: exportar alertas a CEF/NDJSON, generar la capa del MITRE ATT&CK
  Navigator y ampliar el motor Sigma (campos, modificadores, condiciones).
  Úsala al añadir un formato de exportación, mapear un campo Sigma nuevo,
  soportar un modificador o logsource, o conectar un comando de interoperabilidad.
  Mantiene el límite honesto (una alerta es hipótesis, Sigma es por evento) y TDD.
---

# Interoperabilidad y Sigma en VIGÍA-SOC

Objetivo: que VIGÍA-SOC hable el idioma de un SOC real (SIEM, ATT&CK Navigator,
reglas Sigma) **sin romper sus dos principios**: cero dependencias en el núcleo y
honestidad (una alerta es una hipótesis a confirmar, no una atribución).

Módulos: [`vigia_soc/siem.py`](../../../vigia_soc/siem.py) (CEF/NDJSON/Navigator)
y [`vigia_soc/sigma.py`](../../../vigia_soc/sigma.py) (motor Sigma). Pruebas:
`tests/test_siem.py`, `tests/test_sigma.py`, y la CLI en `tests/test_cli.py`.

## Reglas de oro

1. **Solo biblioteca estándar.** Nada de PyYAML, `sigma-cli` ni SDKs de SIEM. Si
   hace falta YAML, se amplía el subset de `_yaml_min`, no se añade una dep.
2. **TDD siempre.** Primero la prueba (RED), luego el código mínimo (GREEN). Ver
   la skill `vigia-regla-deteccion` para el ciclo.
3. **Nunca descartar en silencio.** Una regla Sigma con un campo/modificador/
   agregado no soportado se marca «no soportada» con motivo (`soportada()` →
   `(False, motivo)`), y la CLI lo imprime. No se inventa una coincidencia ni se
   oculta la regla.
4. **El escapado es seguridad.** CEF usa `\`, `|`, `=` como separadores: toda
   extensión se escapa (`_cef_ext`). Un valor sin escapar rompe el parser del
   SIEM o inyecta campos. Hay prueba que lo verifica.
5. **Honestidad en los metadatos.** En la capa Navigator y en el NDJSON, el texto
   debe recordar que es una hipótesis. No subir el `score` a «confirmado».

## Añadir un formato de exportación (p. ej. syslog)

1. RED: en `tests/test_siem.py`, añade una clase con el formato esperado (cabecera,
   escapado, un campo ATT&CK) sobre la lista `ALERTAS` de muestra.
2. GREEN: función `to_<formato>(alertas, ...)` en `siem.py`. Reutiliza
   `_tecnicas_ids`/`mitre.enriquecer` para el mapeo ATT&CK.
3. CLI: añade el valor a `--formato` en `__main__.py` (subparser `export`) y una
   rama que escriba el archivo. Mensaje final honesto (qué SIEM lo ingiere).
4. Prueba de CLI en `tests/test_cli.py` (clase `ExportSiem`): `demo` → `export` →
   leer el archivo.

## Mapear un campo Sigma nuevo

1. ¿El dato existe en el evento de VIGÍA (`model.normalize`)? Si no, **no lo
   mapees**: declara el campo no soportado (es lo honesto). Un campo mapeado a un
   dato que no recolectamos daría falsos negativos silenciosos.
2. RED: prueba en `tests/test_sigma.py` con un evento `_proc(...)` y la regla que
   usa el campo.
3. GREEN: añade la entrada a `MAPEO_CAMPOS` (str = campo de primer nivel; tupla
   `('details','clave')` = dentro de `details`). `soportada()` ya valida que el
   campo esté en el mapa.

## Soportar un modificador o un logsource

- **Modificador** (`|lt`, `|gt`, `|base64`, …): añádelo a `_MOD_SOPORTADOS` y a
  `_coincide()`. Cuidado con el orden y con la insensibilidad a mayúsculas (Sigma
  es *case-insensitive* por defecto para cadenas). RED primero.
- **logsource**: añade `(category|service, valor) -> kind` a `_LOGSOURCE`. El
  `kind` debe existir en la telemetría (ver `model`/`detection`). Si no hay un
  `kind` equivalente, la regla queda no soportada (honesto).

## Condiciones Sigma

El evaluador (`_eval_condicion`) soporta `and`/`or`/`not`, paréntesis y
cuantificadores `N of …` / `all of …` con `them` o prefijo `sel_*`. Precedencia:
`not` > `and` > `or`. Para `count()`/`near` (correlación temporal) **no** se
amplía el evaluador: eso vive en `detection.py` (ventanas en Python). Déjalo como
«no soportado» y, si hace falta, implementa la correlación como una regla R-nativa.

## Límite honesto que debe seguir declarado

- Sigma en VIGÍA es **por evento individual**. Dilo en el `summary` de la alerta
  `SG:` y en la ayuda del comando. No prometas correlación que no hay.
- La capa Navigator pinta lo detectado, no lo «confirmado». El `description` de la
  capa ya lo dice; mantenlo.
- Antes de cerrar: `py -3 -m pytest -q` entero en verde y `py -3 -m compileall -q
  vigia_soc` sin errores. Actualiza README (tabla de comandos + hoja de ruta) y
  CHANGELOG `[Unreleased]`.
