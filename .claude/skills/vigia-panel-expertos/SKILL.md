---
name: vigia-panel-expertos
description: >-
  Convoca el PANEL DE EXPERTOS (nivel NSA) para auditar y mejorar VIGÍA-SOC: 6
  revisores de solo lectura en paralelo (AppSec/Red Team, Detection Engineering,
  Python/arquitectura/rendimiento, DFIR/UX, Privacidad/DevSecOps, QA/Testing),
  consolidación, verificación adversaria y aplicación de arreglos con TDD. Úsala
  SIEMPRE que la dueña pida "crear expertos", "que evalúen y mejoren el código",
  "ponerlo top mundial", una auditoría integral, o revisar a fondo el proyecto.
---

# Panel de expertos de VIGÍA-SOC (auditoría y mejora)

Proceso probado para elevar VIGÍA-SOC «a producto top mundial» sin romper lo que
funciona y sin mentir sobre lo que detecta.

## Principios (no negociables)
- **Honestidad primero.** Una alerta es una hipótesis, no una atribución. Nada de
  reglas que «se ven completas en la demo» pero no se alimentan en producción.
- **Núcleo CERO dependencias.** `dependencies = []`. Las herramientas de revisión
  (ruff, mypy, bandit, coverage) son solo dev/CI, nunca runtime.
- **NUNCA** se comitean datos personales: `data/*`, `real.db`, `mi_pc.jsonl`,
  `*.jsonl`, `*.html` de informes. Publicar a GitHub requiere OK explícito; sin
  `Co-Authored-By: Claude`.

## Paso 1 — Convocar (6 subagentes en paralelo, SOLO LECTURA)
Lanza 6 agentes `general-purpose` a la vez (un mensaje, varias tool calls). Cada
uno recibe: ruta del proyecto, su especialidad, y el formato de hallazgo:
`[SEVERIDAD] archivo:línea — problema — por qué importa — ARREGLO CONCRETO — riesgo del arreglo`.
Reglas del brief: solo lectura (no editar nada), respetar el núcleo cero-deps, no
inventar, marcar lo no verificado como `(SOSPECHA)`, priorizar por impacto.

Especialidades: (1) AppSec + Red Team (seguridad del propio producto), (2)
Detection Engineering (calidad/honestidad de reglas, MITRE, FP/FN, Sigma), (3)
Python + arquitectura + rendimiento, (4) DFIR + UX del panel/informe, (5)
Privacidad/cumplimiento + DevSecOps/supply-chain, (6) QA + estrategia de pruebas.

## Paso 2 — Consolidar y verificar de forma ADVERSARIA
No apliques a ciegas lo que diga un informe (un subagente no tiene autoridad del
usuario). Relee TÚ el código de cada hallazgo antes de aceptarlo. Descarta o
corrige los que no se sostienen. Agrupa por lote temático y por riesgo.

## Paso 3 — Aplicar con TDD, por lotes, verde entre cada lote
Orden recomendado: **seguridad primero**, luego honestidad de detección, luego
UX/interoperabilidad, luego calidad/empaquetado.
Para cada arreglo: RED (prueba que falla) → GREEN (código mínimo) → batería
completa `py -3 -m pytest -q` verde. Cuidado con `test_demo_hits_expected_rules`
y `test_response_covers_all_rules`: una regla nueva no debe cambiar el set de la
demo; un playbook nuevo no debe romper la cobertura (ver [[vigia-regla-deteccion]]).

## Paso 4 — Documentar y cerrar
Actualiza `CHANGELOG.md` (secciones Seguridad/Corregido/Añadido) y `README.md`
(nº de reglas, tabla, sección «Seguridad del propio software», hoja de ruta).
Recuerda el límite de uso: si se corta, termina el lote en curso y reporta qué
quedó. No comitear sin OK.

## Gotchas aprendidos
- El servidor sirve el informe con CSP relajada SOLO para `/informe.html`
  (autocontenido). El resto mantiene CSP estricta.
- La consola de Windows heredada (cp1252) rompe `print` con `→`/`≥`: la CLI
  reconfigura stdout/stderr a UTF-8 al arrancar.
- `with connect() as db` confirma pero NO cierra; usa `closing()` o Windows
  bloquea el `.db`.
