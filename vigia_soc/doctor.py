# SPDX-License-Identifier: Apache-2.0
"""Autodiagnóstico de VIGÍA-SOC (solo lectura).

Comprueba que este equipo puede ejecutar el sistema sin sorpresas: versión de
Python, permisos de la carpeta de datos, apertura de la base de datos, puerto
del panel libre y dependencias opcionales. No cambia nada: solo mira y explica
en lenguaje claro qué hacer si algo no está listo.
"""
import os
import platform
import socket
import sys
import tempfile
from contextlib import closing
from pathlib import Path

from . import __version__

MIN_PY = (3, 10)


def _ok(nombre, detalle):
    return {'nombre': nombre, 'estado': 'OK', 'detalle': detalle}


def _aviso(nombre, detalle):
    return {'nombre': nombre, 'estado': 'AVISO', 'detalle': detalle}


def _error(nombre, detalle):
    return {'nombre': nombre, 'estado': 'ERROR', 'detalle': detalle}


def _chequear_python():
    v = sys.version_info
    actual = f'{v.major}.{v.minor}.{v.micro}'
    if (v.major, v.minor) >= MIN_PY:
        return _ok('Python', f'versión {actual} (requiere {MIN_PY[0]}.{MIN_PY[1]} o superior).')
    return _error('Python', f'versión {actual}; VIGÍA-SOC necesita {MIN_PY[0]}.{MIN_PY[1]} o superior. '
                            'Instala una versión reciente desde python.org y marca «Add Python to PATH».')


def _chequear_sistema():
    return _ok('Sistema', f'{platform.system()} {platform.release()} ({os.name}).')


def _chequear_datos(db_path):
    carpeta = Path(db_path).resolve().parent
    try:
        carpeta.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=carpeta, delete=True):
            pass
        return _ok('Carpeta de datos', f'{carpeta} con permiso de escritura.')
    except OSError as ex:
        return _error('Carpeta de datos', f'no se puede escribir en {carpeta}: {ex}. '
                                          'Mueve el programa a una carpeta tuya (p. ej. Documentos).')


def _chequear_base(db_path):
    try:
        from .storage import connect
        with closing(connect(db_path)) as db:
            db.execute('SELECT 1').fetchone()
        return _ok('Base de datos', f'{db_path} abre correctamente (SQLite).')
    except Exception as ex:  # noqa: BLE001 — diagnóstico: reportar, no propagar
        return _error('Base de datos', f'no se pudo abrir {db_path}: {ex}.')


def _chequear_puerto(port):
    with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as s:
        s.settimeout(0.5)
        libre = s.connect_ex(('127.0.0.1', port)) != 0
    if libre:
        return _ok(f'Puerto {port}', 'libre: el panel podrá abrirse ahí.')
    return _aviso(f'Puerto {port}', f'ya hay algo escuchando en el {port}. Cierra la otra ventana de '
                                    'VIGÍA-SOC o usa «--port <otro número>».')


def _chequear_scapy():
    try:
        import scapy  # noqa: F401
        return _ok('Captura de paquetes (scapy)', 'disponible: el IDS opcional «captura» puede usarse.')
    except Exception:  # noqa: BLE001
        return _aviso('Captura de paquetes (scapy)', 'no instalada (opcional). El núcleo funciona sin ella; '
                                                     'solo hace falta para el comando «captura» (IDS).')


def _chequear_colectores():
    base = Path(__file__).resolve().parent.parent / 'collectors'
    if base.is_dir():
        n = len(list(base.glob('*.ps1'))) + len(list(base.glob('*.sh')))
        return _ok('Colectores', f'{n} script(s) en {base}.')
    return _aviso('Colectores', 'no se encontró la carpeta «collectors» (opcional para recolectar logs reales).')


def diagnosticos(db_path='data/vigia.db', port=8765):
    """Ejecuta todos los chequeos y devuelve una lista de resultados."""
    return [
        _chequear_python(),
        _chequear_sistema(),
        _chequear_datos(db_path),
        _chequear_base(db_path),
        _chequear_puerto(port),
        _chequear_scapy(),
        _chequear_colectores(),
    ]


def todo_ok(resultados):
    """True si no hay ningún ERROR (los AVISO son aceptables)."""
    return not any(r['estado'] == 'ERROR' for r in resultados)


def informe_texto(resultados):
    """Resumen legible para la consola."""
    marca = {'OK': '[OK]   ', 'AVISO': '[AVISO]', 'ERROR': '[ERROR]'}
    lineas = [f'VIGÍA-SOC · Autodiagnóstico (v{__version__})', '=' * 48]
    for r in resultados:
        lineas.append(f'{marca[r["estado"]]} {r["nombre"]}: {r["detalle"]}')
    lineas.append('-' * 48)
    if todo_ok(resultados):
        lineas.append('Listo: este equipo puede ejecutar VIGÍA-SOC. '
                      'Abre VIGIA-SOC.bat (Windows) o iniciar_linux.sh (Linux).')
    else:
        lineas.append('Hay algo por resolver (ver [ERROR] arriba) antes de ejecutar VIGÍA-SOC.')
    return '\n'.join(lineas)
