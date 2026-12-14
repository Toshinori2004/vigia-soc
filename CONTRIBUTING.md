# Guía de contribución

¡Gracias por tu interés en mejorar **VIGÍA-SOC**! Este proyecto crece con la comunidad y toda ayuda es bienvenida: reglas de detección, recolectores, documentación, pruebas, correcciones o ideas.

## Antes de empezar

- Lee el [Código de conducta](CODE_OF_CONDUCT.md).
- Para **vulnerabilidades de seguridad**, no abras un issue público: sigue [`SECURITY.md`](SECURITY.md).
- Revisa los *issues* abiertos para no duplicar trabajo; si tu idea es grande, abre un issue para conversarla antes de programar.

## Principios del proyecto

1. **Cero dependencias de terceros.** Solo la biblioteca estándar de Python. Es una decisión de auditabilidad, no un capricho.
2. **Honestidad.** Las alertas son hipótesis, no verdades. Documenta siempre los límites de cada regla.
3. **Nunca ejecutar contenido no confiable.** El análisis de artefactos usa `ast`; jamás `exec`/`eval`.
4. **Decisión humana.** Ninguna acción con efecto (contención) se automatiza sin confirmación.
5. **Código pequeño y legible.** Módulos cohesivos; funciones claras; nombres en español coherentes con el resto.

## Entorno de desarrollo

Requisito único: **Python 3.10+**.

```bash
git clone https://github.com/Toshinori2004/vigia-soc.git
cd vigia-soc
python -m vigia_soc demo
python -m vigia_soc serve        # http://127.0.0.1:8765
```

## Antes de abrir un Pull Request

1. **Las pruebas pasan:**
   ```bash
   python -m unittest discover -s tests -v
   ```
2. **Añade pruebas** para cualquier regla o comportamiento nuevo.
3. **Actualiza la documentación** afectada (README, `docs/`) y el [CHANGELOG](CHANGELOG.md), sección *Unreleased*.
4. Mantén el estilo del repositorio (biblioteca estándar, sin dependencias, mensajes claros).

## Proceso de Pull Request

1. Haz un *fork* y crea una rama descriptiva: `git checkout -b feature/mi-mejora`.
2. Commits pequeños y con mensaje claro (imperativo: «añade regla R12…»).
3. Abre el PR describiendo **qué** cambia y **por qué**. Enlaza el issue relacionado.
4. La CI (GitHub Actions) ejecutará las pruebas automáticamente.

## ¿Quieres añadir una regla de detección?

Lee [`docs/WRITING_RULES.md`](docs/WRITING_RULES.md): explica el contrato de eventos, la correlación por ventana y cómo declarar la fase, la severidad, la recomendación y la evidencia de una regla.

## Licencia de tus contribuciones

Al enviar una contribución aceptas que se publique bajo la licencia **Apache-2.0** del proyecto.
