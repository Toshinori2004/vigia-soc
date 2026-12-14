# SPDX-License-Identifier: Apache-2.0
"""Monitor de integridad por hash SHA-256 para carpetas explícitas de laboratorio."""
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import json
from .model import normalize

MAX_FILES = 5000
MAX_BYTES = 32 * 1024 * 1024

def hashes(folder):
    root = Path(folder).expanduser().resolve(strict=True)
    if not root.is_dir():
        raise ValueError('ruta de monitoreo debe ser una carpeta')
    result = {}
    for i, item in enumerate(sorted(root.rglob('*'))):
        if i > MAX_FILES:
            raise ValueError('se superó el límite de 5000 entradas')
        if not item.is_file() or item.is_symlink():
            continue
        if item.stat().st_size > MAX_BYTES:
            continue
        digest = hashlib.sha256()
        with item.open('rb') as h:
            for block in iter(lambda: h.read(65536), b''):
                digest.update(block)
        result[str(item.relative_to(root))] = digest.hexdigest()
    return str(root), result

def baseline(folder, path):
    root, listing = hashes(folder)
    p = Path(path).resolve()
    if p.is_relative_to(Path(root)):
        raise ValueError('guarda la línea base fuera de la carpeta monitoreada')
    p.parent.mkdir(parents=True, exist_ok=True)
    if p.exists():
        raise ValueError('la línea base ya existe; no se sobrescribe automáticamente')
    p.write_text(json.dumps({'root': root, 'sha256': listing}, indent=2), encoding='utf-8')
    return len(listing)

def compare(folder, path, host='LAB-FIM'):
    saved = json.loads(Path(path).read_text(encoding='utf-8'))
    root, new = hashes(folder)
    if saved['root'] != root:
        raise ValueError('el directorio no coincide con el de la línea base')
    old = saved['sha256']
    now = datetime.now(timezone.utc).isoformat()
    events = []
    for name in sorted(set(old) | set(new)):
        if old.get(name) == new.get(name):
            continue
        if name not in old:
            change = 'added'
        elif name not in new:
            change = 'removed'
        else:
            change = 'modified'
        events.append(normalize({'timestamp': now, 'kind': 'file_change', 'source': 'fim',
            'host': host, 'file_path': str(Path(root) / name),
            'details': {'integrity_changed': True, 'change_type': change,
                        'sha256': new.get(name, '')}}))
    return events
