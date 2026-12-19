# Guía breve de sustentación — VIGÍA-SOC

**Problema:** Los registros aislados de distintas plataformas dificultan encontrar señales tempranas y asociarlas a la secuencia probable del ataque.

**Hipótesis académica:** Un motor de reglas deterministas que normalice telemetría y relacione eventos por tiempo, host e IP puede producir alertas explicables y organizarlas visualmente para el analista de SOC.

**Demostración, en orden:**

1. Abrir el dashboard y demostrar que se ejecuta en localhost.
2. Presentar las 62 entradas sintéticas y las 20 alertas, haciendo énfasis en que estos números pertenecen al laboratorio.
3. Abrir una alerta R08 (fallos seguidos por inicio exitoso); mostrar IDs de los eventos y no afirmar compromiso confirmado.
4. Identificar visualmente las siete fases; explicar que la fase 2 (Armamento) se cubre con el análisis estático de un artefacto capturado (R11), no con telemetría de red.
5. Ejecutar `python -m vigia_soc inspect lab/muestra_codificada.b64.txt`: decodificar el artefacto y leer el informe forense **sin ejecutarlo** (regla de oro, Sesión 5).
6. Abrir una alerta y mostrar el **plan de respuesta sugerido** (contención y seguimiento); recalcar que requiere aprobación humana y que el motor no ejecuta acciones. Ejecutar `python -m vigia_soc respond` para exportar `data/plan_respuesta.md`.
7. Enseñar el código `detection.py`, `static_analysis.py` y `response.py`, donde se ven las reglas, los umbrales, el uso de `ast.parse` y los playbooks.
8. Ejecutar `python -m unittest discover -s tests -v` (104 pruebas) y luego `python -m vigia_soc export data/alertas.csv`.
9. Mostrar `collectors/linux_auth.sh` y `collectors/windows_events.ps1` como interoperabilidad real de Bash, PowerShell y Python.

**Preguntas probables:**

- ¿Es un SIEM? No; es una prueba de concepto de ingesta, reglas y dashboard. No tiene escalabilidad, SOAR, control de identidad ni almacenamiento inmutable de un SIEM comercial.
- ¿Cómo evita falsos positivos? Las reglas emiten hipótesis; la fase y la severidad son etiquetas revisables, y el analista comprueba contexto. No existe un cálculo medido de precisión sin un dataset etiquetado.
- ¿Cómo correlaciona? Con ventanas temporales, IP, host, puerto, usuario y reglas observables; no es inteligencia artificial.
- ¿Cómo controla la integridad? SHA-256 detecta diferencias respecto a una línea base; no identifica causa ni autor.
- ¿Por qué no bloquea? Un falso positivo puede causar indisponibilidad; primero debe existir aprobación humana y posibilidad de reversión.
- ¿Cómo se analiza un artefacto sin riesgo? Se decodifica por capas y se lee con `ast.parse`; el contenido nunca se ejecuta (hay una prueba unitaria que lo demuestra empíricamente).
- ¿Qué falta? Conectores SIEM en vivo, monitorización continua, retención y auditoría robustas, sandbox dinámica para artefactos y evaluación con métricas de calidad sobre un dataset etiquetado.
