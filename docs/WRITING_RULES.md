# Cómo escribir una regla de detección

Las reglas viven en [`vigia_soc/detection.py`](../vigia_soc/detection.py). Una regla es una función de detección que, sobre la lista de eventos normalizados, emite una o más **alertas** con su evidencia.

## 1. Declara la regla

Añade una entrada al diccionario `RULES`. La tupla es `(fase, severidad, título, recomendación)`:

```python
RULES = {
    # ...
    'R12': (6, 'ALTA', 'Resolución DNS a dominio recién creado',
            'Contrastar con listas de reputación y el proceso responsable.'),
}
```

- **fase**: entero 1–7 según la Cyber Kill Chain (1 Reconocimiento … 7 Acciones sobre objetivos).
- **severidad**: `'ALTA'` o `'MEDIA'`.
- **título** y **recomendación**: texto honesto; recuerda que una alerta es una hipótesis.

## 2. Emite la alerta

Usa el ayudante `alert(rule, evidence, summary)`, que calcula el identificador, ordena la evidencia y marca `simulated` si todos los eventos lo son:

```python
for e in events:
    if e['kind'] == 'dns_query' and es_dominio_nuevo(e):
        result.append(alert('R12', [e],
            f'Consulta DNS a {e["details"].get("domain")} desde {e["host"]}.'))
```

## 3. Correlación por ventana (opcional)

Para patrones temporales usa `windows(events, kind, group_keys, minutes, minimum, predicate, key_fn)`, que agrupa por claves y aplica una ventana deslizante:

```python
for (host, ip), items in windows(events, 'auth_failure', ('host', 'src_ip'), 10, 5,
                                 lambda e: bool(e['src_ip'])):
    result.append(alert('R07', items, f'Cinco o más fallos desde {ip} en {host}.'))
```

## 4. Respeta el contrato del evento

Solo puedes leer campos definidos en `model.py` (`kind`, `source`, `host`, `src_ip`, `dst_port`, `details`, …). Si tu regla necesita un `kind` nuevo, añádelo a la lista blanca `KINDS` y documenta su forma.

## 5. Principios

- **Documenta el límite** de la regla: qué actividad legítima podría dispararla (falsos positivos).
- La detección **no atribuye autoría**; es una señal para el triage.
- **Nunca ejecutes** datos de entrada.

## 6. Añade una prueba

En `tests/test_rules.py`, crea eventos sintéticos que **deban** y que **no deban** disparar la regla, y comprueba la fase y la severidad resultantes. Ejecuta:

```bash
python -m unittest discover -s tests -v
```

Abre tu Pull Request siguiendo [`CONTRIBUTING.md`](../CONTRIBUTING.md). ¡Gracias por aportar!
