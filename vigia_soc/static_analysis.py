# SPDX-License-Identifier: Apache-2.0
"""Análisis estático de artefactos codificados (Sesión 5 · Ofuscación).

Regla de oro del análisis estático: el contenido NUNCA se ejecuta. Se usa
``ast.parse`` para leer la estructura del código, jamás ``exec`` ni ``eval``.
Las transformaciones soportadas (Base64, hexadecimal, ROT13, inversión y XOR
de un byte) son reversibles y públicas: ninguna aporta confidencialidad
criptográfica. Una recuperación es evidencia textual y una hipótesis para
revisión humana, no una prueba de malware, intención ni autoría.

Correspondencia con la Sesión 5 (Mg. Victor Hugo Chicoma):
 - SHA-256 como huella de la representación exacta (pág. 2, 30).
 - Base64/ROT13/inversión/hex/XOR como capas reversibles (pág. 4, 8, 10, 24).
 - Entropía de Shannon como indicio, nunca prueba (pág. 14).
 - ``ast.parse`` en lugar de ``exec``/``eval`` (pág. 6, 20, 26, 28).
 - Detección estática del runtime de PyArmor (pág. 22).
 - Extracción de IOC sin resolver ni contactar el dominio (pág. 24).
"""
from collections import Counter
from math import log2
import ast
import base64
import binascii
import codecs
import hashlib
import re

MAX_ARTIFACT_BYTES = 1_000_000   # 1 MiB: límite duro de entrada.
MAX_LAYERS = 6                   # Evita recursión no acotada de capas.
MAX_TEXT = 100_000               # Límite del texto que se analiza con AST.

# Indicios textuales (informativos); la señal fuerte es el AST y las llamadas.
EXEC_TOKENS = ('exec', 'eval', 'compile', '__import__', 'os.system',
               'subprocess', 'popen', 'base64', 'marshal', 'pickle', 'shellcode')
STRONG_EXEC = ('exec(', 'eval(', 'compile(', '__import__(')
DANGEROUS_CALLS = frozenset({'exec', 'eval', 'compile', '__import__',
                             'system', 'popen', 'Popen', 'call', 'run',
                             'loads', 'load', 'spawn'})

_IP_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
_URL_RE = re.compile(r'https?://[^\s"\'<>)]+')
_DOMAIN_RE = re.compile(r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b')


def sha256_hex(data):
    """Huella SHA-256 completa (hex). Identifica la representación exacta."""
    if isinstance(data, str):
        data = data.encode('utf-8')
    return hashlib.sha256(data).hexdigest()


def shannon_entropy(data):
    """Entropía de Shannon en bits/byte. Indicio barato, nunca prueba."""
    if isinstance(data, str):
        data = data.encode('utf-8', 'replace')
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * log2(c / n) for c in Counter(data).values())


def _as_text(blob):
    try:
        return blob.decode('utf-8')
    except (UnicodeDecodeError, AttributeError):
        return None


def _printable_ratio(text):
    if not text:
        return 0.0
    ok = sum(1 for ch in text if ch.isprintable() or ch in '\t\n\r')
    return ok / len(text)


def _looks_textual(blob):
    t = _as_text(blob)
    return t is not None and _printable_ratio(t) > 0.85


# --- Decodificadores de capa (devuelven bytes o None) -----------------------

def _decode_base64(blob):
    t = _as_text(blob)
    if t is None:
        return None
    s = t.strip()
    if len(s) < 8 or len(s) % 4 != 0:
        return None
    if not re.fullmatch(r'[A-Za-z0-9+/]+={0,2}', s):
        return None
    try:
        out = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None
    return out if out and out != blob else None


def _decode_hex(blob):
    t = _as_text(blob)
    if t is None:
        return None
    s = t.strip()
    if len(s) < 8 or len(s) % 2 != 0:
        return None
    if not re.fullmatch(r'[0-9a-fA-F]+', s):
        return None
    try:
        return bytes.fromhex(s)
    except ValueError:
        return None


def _decode_rot13(blob):
    t = _as_text(blob)
    if t is None:
        return None
    rotated = codecs.encode(t, 'rot_13')
    return rotated.encode('utf-8') if rotated != t else None


def _decode_reverse(blob):
    return blob[::-1] if blob and blob[::-1] != blob else None


# --- Análisis estructural (sin ejecución) -----------------------------------

def extract_iocs(text):
    """Extrae indicadores como texto, sin resolver ni contactar nada."""
    urls = sorted(set(_URL_RE.findall(text)))
    ips = sorted(set(_IP_RE.findall(text)))
    domains = sorted(set(_DOMAIN_RE.findall(text)))
    domains = [d for d in domains if not _IP_RE.fullmatch(d)]
    return {'urls': urls[:50], 'dominios': domains[:50], 'ips': ips[:50]}


def detect_pyarmor(text):
    """Reconoce la firma del runtime de PyArmor sin cargar el módulo."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return 'pyarmor_runtime_' in text
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and (node.module or '').startswith('pyarmor_runtime_'):
            return True
        if isinstance(node, ast.Import):
            if any(n.name.startswith('pyarmor_runtime_') for n in node.names):
                return True
    return 'pyarmor_runtime_' in text


def ast_findings(text):
    """Lista las funciones llamadas y marca las peligrosas. No ejecuta nada."""
    info = {'analizado': False, 'llamadas': [], 'peligrosas': []}
    if len(text) > MAX_TEXT:
        text = text[:MAX_TEXT]
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return info
    info['analizado'] = True
    llamadas = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                llamadas.append(func.id)
            elif isinstance(func, ast.Attribute):
                llamadas.append(func.attr)
    info['llamadas'] = sorted(set(llamadas))
    info['peligrosas'] = sorted({c for c in llamadas if c in DANGEROUS_CALLS})
    return info


def analyze_artifact(raw, name='artefacto', xor_key=None):
    """Produce un informe forense reproducible de un artefacto, sin ejecutarlo."""
    if isinstance(raw, str):
        raw = raw.encode('utf-8')
    if len(raw) > MAX_ARTIFACT_BYTES:
        raise ValueError('el artefacto supera el límite de 1 MiB de análisis')
    report = {
        'artefacto': name,
        'sha256': sha256_hex(raw),
        'tamano_bytes': len(raw),
        'entropia_bits_byte': round(shannon_entropy(raw), 2),
        'capas': [],
        'texto_recuperado': None,
        'ast': {'analizado': False, 'llamadas': [], 'peligrosas': []},
        'iocs': {'urls': [], 'dominios': [], 'ips': []},
        'pyarmor_runtime': False,
        'indicadores_ejecucion': [],
        'exec_token': False,
        'hipotesis': 'bajo',
        'limitaciones': [
            'Las transformaciones son reversibles y públicas: no confirman intención ni autoría.',
            'El contenido NO se ejecuta; se analiza su estructura con ast.parse.',
            'Una entropía alta también aparece en datos comprimidos o cifrados legítimos.',
            'Un AST válido no demuestra benignidad ni revela siempre todas las capas.',
        ],
    }

    # 1) Peeling iterativo de capas no ambiguas y validadas (Base64, hex).
    current = raw
    for _ in range(MAX_LAYERS):
        for metodo, fn in (('Base64', _decode_base64), ('Hexadecimal', _decode_hex)):
            out = fn(current)
            if out is not None:
                report['capas'].append({'metodo': metodo,
                                        'sha256_entrada': sha256_hex(current),
                                        'bytes_salida': len(out)})
                current = out
                break
        else:
            break

    # 2) Transformación de una sola capa (ROT13 / inversión), sin recursión.
    if not report['capas'] and not _looks_textual(current):
        for metodo, fn in (('ROT13', _decode_rot13), ('Inversión', _decode_reverse)):
            out = fn(current)
            if out is not None and _looks_textual(out):
                report['capas'].append({'metodo': metodo,
                                        'sha256_entrada': sha256_hex(current),
                                        'bytes_salida': len(out)})
                current = out
                break

    # 3) XOR de un byte, solo con clave conocida provista por el analista.
    if xor_key is not None and 0 <= xor_key <= 255 and not _looks_textual(current):
        out = bytes(b ^ xor_key for b in current)
        if _looks_textual(out):
            report['capas'].append({'metodo': f'XOR clave={xor_key}',
                                    'sha256_entrada': sha256_hex(current),
                                    'bytes_salida': len(out)})
            current = out

    # 4) Lectura del resultado como texto (sin ejecutarlo).
    texto = _as_text(current)
    if texto is not None and _printable_ratio(texto) > 0.6:
        report['texto_recuperado'] = texto[:MAX_TEXT]
        report['iocs'] = extract_iocs(texto)
        report['pyarmor_runtime'] = detect_pyarmor(texto)
        report['ast'] = ast_findings(texto)
        bajo = texto.lower()
        report['indicadores_ejecucion'] = sorted({t for t in EXEC_TOKENS if t in bajo})
        report['exec_token'] = bool(report['ast']['peligrosas']) or any(s in texto for s in STRONG_EXEC)

    # 5) Hipótesis: etiqueta revisable, NO veredicto.
    señales = sum([
        bool(report['ast']['peligrosas']),
        len(report['capas']) >= 2,
        bool(report['iocs']['urls'] or report['iocs']['dominios']),
        bool(report['pyarmor_runtime']),
        report['entropia_bits_byte'] >= 7.2,
    ])
    if (report['exec_token'] and report['capas']) or señales >= 2:
        report['hipotesis'] = 'revisar'
    return report


def artifact_event(report, host='LAB-WIN-01', source='email', timestamp=None, simulated=True):
    """Convierte un informe en un evento normalizable del pipeline (kind encoded_payload)."""
    from datetime import datetime, timezone
    from .model import normalize
    ts = timestamp or datetime.now(timezone.utc).isoformat()
    details = {
        'sha256': report['sha256'],
        'capas': len(report['capas']),
        'entropia': report['entropia_bits_byte'],
        'exec_token': bool(report['exec_token']),
        'pyarmor': bool(report['pyarmor_runtime']),
        'iocs': len(report['iocs']['urls']) + len(report['iocs']['dominios']) + len(report['iocs']['ips']),
        'hipotesis': report['hipotesis'],
    }
    return normalize({'timestamp': ts, 'kind': 'encoded_payload', 'source': source,
                      'host': host, 'attachment': report['artefacto'],
                      'simulated': simulated, 'details': details})
