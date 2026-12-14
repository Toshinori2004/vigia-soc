# VIGIA-SOC — entorno reproducible.
# La herramienta usa solo la biblioteca estandar de Python: no hay dependencias
# que instalar (no requirements), por lo que la imagen es pequena y deterministica.
FROM python:3.12-slim

LABEL org.opencontainers.image.title="VIGIA-SOC"
LABEL org.opencontainers.image.description="SOC educativo: correlacion de telemetria y Cyber Kill Chain (solo biblioteca estandar de Python)."

WORKDIR /app

# Solo el codigo fuente; los datos y artefactos quedan fuera (ver .dockerignore).
COPY vigia_soc/ ./vigia_soc/
COPY collectors/ ./collectors/
COPY lab/ ./lab/
COPY tests/ ./tests/

# Usuario sin privilegios y carpeta de datos con permisos propios.
RUN useradd --create-home soc \
 && mkdir -p /app/data \
 && chown -R soc:soc /app
USER soc

EXPOSE 8765

# Verificacion reproducible: se puede correr la bateria de pruebas con
#   docker run --rm vigia-soc python -m unittest discover -s tests
# Por defecto genera la demo y publica el panel. Se enlaza a 0.0.0.0 solo
# porque el contenedor es la frontera de aislamiento; fuera de Docker el
# servidor escucha unicamente en 127.0.0.1.
CMD ["sh", "-c", "python -m vigia_soc --db /app/data/vigia.db demo && python -m vigia_soc --db /app/data/vigia.db serve --host 0.0.0.0 --port 8765"]
