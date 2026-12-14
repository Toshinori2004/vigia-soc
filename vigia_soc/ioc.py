# SPDX-License-Identifier: Apache-2.0
"""Inteligencia de amenazas OFFLINE (IOC): compara los eventos con una lista
local de indicadores 'malos conocidos' —IPs y hashes SHA-256— sin consultar
internet.

La base incluida es MÍNIMA y de ejemplo (el hash del archivo de prueba EICAR,
un estándar de la industria, inofensivo). Para que sea útil de verdad, añade tus
propios indicadores en `data/ioc.json`:

    {"ips": ["203.0.113.9"], "hashes": ["<sha256>"]}

También puedes volcar ahí un feed offline (listas de bloqueo que descargues por tu
cuenta). VIGÍA-SOC nunca descarga nada solo.
"""
import json
from pathlib import Path

# IPs de ejemplo. Vacío por defecto para no generar coincidencias falsas en una
# red doméstica real; añade las tuyas en data/ioc.json.
IPS_BASE = set()

# Hashes de ejemplo: EICAR, el archivo de PRUEBA de antivirus (inofensivo y
# reconocido por toda la industria). Sirve para comprobar que la función detecta.
HASHES_BASE = {
    '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',  # EICAR
}

_CACHE = None


def cargar(ruta='data/ioc.json', usar_base=True, forzar=False):
    """Carga los indicadores (base + los tuyos de data/ioc.json). Cachea el
    resultado; usa forzar=True para releer tras cambiar el archivo."""
    global _CACHE
    if _CACHE is not None and not forzar:
        return _CACHE
    ips = set(IPS_BASE) if usar_base else set()
    hashes = {h.lower() for h in HASHES_BASE} if usar_base else set()
    try:
        datos = json.loads(Path(ruta).read_text(encoding='utf-8'))
        ips |= {str(x).strip() for x in datos.get('ips', []) if str(x).strip()}
        hashes |= {str(x).strip().lower() for x in datos.get('hashes', []) if str(x).strip()}
    except (OSError, ValueError, TypeError):
        pass
    _CACHE = {'ips': ips, 'hashes': hashes}
    return _CACHE


def ips_de_evento(e):
    return {e.get('src_ip', ''), e.get('dst_ip', '')} - {''}


def hash_de_evento(e):
    d = e.get('details') or {}
    return (d.get('sha256') or d.get('hash') or '').lower()
