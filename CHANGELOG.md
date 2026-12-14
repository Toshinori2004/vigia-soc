# Changelog

Todos los cambios notables de este proyecto se documentan aquí.

El formato sigue [Keep a Changelog](https://keepachangelog.com/es/1.1.0/)
y el proyecto se adhiere al [Versionado Semántico](https://semver.org/lang/es/).

## [Unreleased]

- (añade aquí tus cambios en curso)

## [0.1.0] - 2026-12-14

Primera publicación abierta de VIGÍA-SOC.

### Añadido

- Motor de correlación con **11 reglas (R01–R11)** y ventana temporal.
- **Mapeo a las 7 fases de la Cyber Kill Chain** con evidencia trazable.
- Normalización estricta de eventos con identificador **SHA-256** (deduplicación).
- Persistencia en **SQLite (modo WAL)**.
- **Panel web local** de solo lectura (`127.0.0.1`): métricas, mapa de fases, severidad y consola de alertas con trazabilidad.
- **Contención manual** de procesos (*human-in-the-loop*) con PIDs del sistema protegidos y defensa anti-CSRF.
- **Análisis estático** de artefactos codificados (Base64/XOR/hex, entropía, AST sin ejecutar, IOC) — regla R11.
- Monitor de integridad de archivos (**FIM**) por SHA-256.
- Recolectores **Bash** (auth.log) y **PowerShell** (procesos, tareas, eventos).
- Interfaz de línea de comandos y módulo de respuesta/remediación guiada.
- **19 pruebas** automáticas (unittest), reproducibles en Windows, Linux y Docker.
- Empaquetado **Docker** y `pyproject.toml` (instalable con `pip`).
- Documentación: README, arquitectura, guía de uso y guía para escribir reglas.

### Seguridad

- Escucha solo en `127.0.0.1`; Content-Security-Policy estricta; valores del panel insertados como texto.
- El análisis de artefactos nunca ejecuta el contenido; sin dependencias de terceros.

[Unreleased]: https://github.com/Toshinori2004/vigia-soc/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Toshinori2004/vigia-soc/releases/tag/v0.1.0
