---
name: vigia-regla-deteccion
description: >-
  Cómo añadir o modificar una REGLA DE DETECCIÓN (R01–R30…) de VIGÍA-SOC de punta
  a punta y de forma honesta: evento→regla→MITRE→playbook→confianza→prueba, sin
  falsos positivos ni afirmaciones que la señal no respalde. Úsala SIEMPRE que se
  cree una regla nueva, se ajuste un umbral, se cambie una severidad/confianza, se
  revise un mapeo MITRE o un colector deba alimentar una regla.
---

# Añadir o cambiar una regla de detección en VIGÍA-SOC

Toda regla vive en `vigia_soc/detection.py` y se apoya en el contrato de evento de
`vigia_soc/model.py` (campos normalizados; `details` con escalares). Trabaja con
TDD (ver [[vigia-regla-deteccion]] → pruebas en `tests/`).

## Checklist de una regla nueva `Rnn`
1. **TDD primero.** Crea/añade la prueba: construye eventos con `model.normalize`
   y afirma el `rule_id`, `severity`, `confianza` y `phase` resultantes, más un
   caso negativo (que NO dispare con telemetría benigna). Córrela: debe fallar.
2. **`RULES[Rnn]`** = `(fase 1–7, 'ALTA'|'MEDIA', título, recomendación)`. La fase
   orienta el triage (Cyber Kill Chain), no es verdad forense.
3. **Bloque de detección** dentro de `detect()`. Usa:
   - `windows(events, kind, group_keys, minutes, minimum, predicate, key_fn)` para
     reglas por ventana temporal;
   - `alert(rule, evidencia, summary, key=…, confianza=…)` para emitir. Pasa `key`
     estable para idempotencia (`INSERT OR IGNORE`).
   - Tokens poco comunes (como `_R21_TOKENS`, `_R30_FRASES`) para evitar FP;
     normaliza el espaciado de la línea de comandos (`' '.join(cmd.lower().split())`).
4. **Confianza base**: añade la regla a `_CONF_ALTA` o `_CONF_BAJA` según el
   «límite honesto». ALTA solo si el contenido es inequívoco o se corrobora por
   correlación (`_correlacionar`). Una señal benigna común (p. ej. «3 fallos + 1
   éxito») NO nace ALTA.
5. **MITRE** (`vigia_soc/mitre.py`): mapea a técnica/táctica REAL, o déjala vacía
   `()` si es informativa. No sobre-afirmes (ej.: puerto a la escucha ≠ C2 saliente;
   cambios masivos ≠ cifrado; dispositivo nuevo por DHCP ≠ adición de hardware).
   Subtécnicas con punto: `T1027.010` → enlaza a `/techniques/T1027/010`.
6. **Playbook** (`vigia_soc/response.py` `PLAYBOOKS[Rnn]`): `prioridad`, `contencion`
   (reversible, requiere aprobación humana) y `seguimiento`. Las reglas puramente
   informativas (R16/R17) NO llevan playbook, a propósito.
7. **Colector** (si la alimenta telemetría real): asegúrate de que el evento
   existe de verdad en producción, no solo en la demo (ver [[vigia-colector]]).

## Pruebas que NO debes romper
- `test_demo_hits_expected_rules`: `detect(generate())` debe dar EXACTAMENTE
  `EXPECTED_RULES`. Una regla nueva que no dispare en la demo deja el set igual
  (bien). Si tu regla SÍ dispara en la demo, actualiza `EXPECTED_RULES` y el
  mapeo de fases.
- `test_response_covers_all_rules`: toda regla de la demo tiene playbook; ningún
  playbook apunta a una regla inexistente; R16/R17 sin playbook.
- `test_toda_regla_tiene_entrada` (MITRE): cada clave de `RULES` debe estar en
  `mitre.TECNICAS` (aunque sea `()`).

## Medir falsos positivos (honesto)
Antes de subir una severidad, idealmente ingiere 24–72 h de telemetría benigna y
cuenta alertas por regla. No existe aún una medición empírica de FP en el repo: es
el siguiente paso para nivel mundial.
