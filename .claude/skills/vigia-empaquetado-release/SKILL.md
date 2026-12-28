---
name: vigia-empaquetado-release
description: >-
  Proceso de EMPAQUETADO Y PUBLICACIÓN de VIGÍA-SOC: versionado, CHANGELOG, batería
  de pruebas, endurecimiento del CI/supply-chain, ejecución simple (lanzadores,
  pip/pipx, PyInstaller firmado), Docker e interoperabilidad. Úsala SIEMPRE que se
  prepare una versión, se toque pyproject/CI/Docker, se vaya a publicar a GitHub o
  PyPI, o se pregunte "qué falta para dejarlo listo para entregar".
---

# Empaquetar y publicar VIGÍA-SOC

## Antes de nada
- **Núcleo cero-dependencias** (`dependencies = []`). Las herramientas de dev/CI
  (`ruff`, `mypy`, `coverage`, `bandit`) van en `[project.optional-dependencies]
  dev`, nunca en runtime.
- **Publicar a GitHub requiere OK explícito** de la dueña cada vez. Autor git =
  `VIGIA-SOC <368810613+Toshinori2004@users.noreply.github.com>`. **Sin**
  `Co-Authored-By: Claude` en este repo.
- **NUNCA** comitear datos: `data/*`, `real.db`, `mi_pc.jsonl`, `*.jsonl`,
  informes `*.html`. Verifica con `git status --short` antes de nada.

## Checklist de versión
1. Batería verde en limpio: `py -3 -m pytest -q` (y, si está, cobertura:
   `python -m coverage run --branch -m pytest && python -m coverage report`).
2. Sube `vigia_soc/__init__.py::__version__` (SemVer). Cierra la sección
   `[Unreleased]` del `CHANGELOG.md` en una versión con fecha; deja secciones
   Seguridad/Corregido/Añadido/Mantenimiento.
3. Actualiza `README.md`: nº de reglas, tabla de reglas, «Seguridad del propio
   software» y hoja de ruta. El contador de pruebas del README debe coincidir.
4. Humo de ejecución simple: `demo`, `summary`, `analyze`, `respond`, `informe`,
   `doctor` devuelven 0 y generan su artefacto (lo cubre `tests/test_cli.py`).

## Ejecución simple (lo que pide la dueña: «un clic»)
- Doble clic: `Iniciar-VIGIA-SOC.bat` → `VIGIA-SOC.ps1` (menú). `VIGIA-SOC.bat`
  es el menú clásico. No descargan nada.
- `pipx install vigia-soc` (script `vigia-soc` ya definido en `pyproject`).
- Ejecutable sin Python: PyInstaller `--onefile -m vigia_soc` + **firma
  Authenticode** (quita el SmartScreen «editor desconocido»). PyInstaller es
  dev-only, no viola cero-deps. Publica `SHA256SUMS`.

## Endurecimiento CI / supply-chain (gratis en repos públicos)
- `permissions: contents: read` en el workflow (privilegio mínimo). **Hecho.**
- `.github/dependabot.yml` para `github-actions` y `docker`. **Hecho.**
- Pendientes recomendados: anclar acciones por SHA; jobs de `bandit` (SAST),
  **CodeQL**, `pip-audit` (documenta «0 deps, 0 vulns»), SBOM CycloneDX, y firma
  de releases con Sigstore `cosign`/`gh attestation`. Añadir `macos-latest` a la
  matriz. Fijar la imagen base de Docker por `@sha256:…`.

## Docker
Usuario sin privilegios (`USER soc`). El contenedor es la frontera de aislamiento,
por eso enlaza a `0.0.0.0`; **fuera** de Docker el panel escucha solo en
`127.0.0.1` y aplica lista blanca de `Host` (anti-rebinding). Al publicar el
puerto, documenta `-p 127.0.0.1:8765:8765`.

## Interoperabilidad (diferenciadores premium, pendientes)
Export a **CEF/syslog** (ArcSight/Splunk/QRadar) y capa para **ATT&CK Navigator**
desde `mitre.cobertura()`; reglas declarativas estilo **Sigma** (runtime stdlib).
Todo en biblioteca estándar: no rompe el núcleo cero-dependencias.
