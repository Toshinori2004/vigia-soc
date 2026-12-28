# SPDX-License-Identifier: Apache-2.0
"""Persistencia SQLite transaccional, sin ORM ni servicio externo."""
import json
import sqlite3
from pathlib import Path

SCHEMA = '''
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS events (
 id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, source TEXT NOT NULL,
 kind TEXT NOT NULL, host TEXT NOT NULL, simulated INTEGER NOT NULL,
 payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_time ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_kind ON events(kind);
CREATE TABLE IF NOT EXISTS alerts (
 id TEXT PRIMARY KEY, rule_id TEXT NOT NULL, phase INTEGER NOT NULL,
 severity TEXT NOT NULL, title TEXT NOT NULL, host TEXT NOT NULL,
 timestamp TEXT NOT NULL, summary TEXT NOT NULL, recommendation TEXT NOT NULL,
 evidence TEXT NOT NULL, simulated INTEGER NOT NULL,
 confianza TEXT NOT NULL DEFAULT 'MEDIA'
);
CREATE INDEX IF NOT EXISTS idx_alerts_phase ON alerts(phase);
CREATE INDEX IF NOT EXISTS idx_alerts_time ON alerts(timestamp);
'''

def connect(db):
    db = Path(db)
    db.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db), timeout=15)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    _migrar(conn)
    return conn

def _migrar(conn):
    """Añade columnas nuevas a bases de datos ya existentes (sin perder datos)."""
    cols = {r['name'] for r in conn.execute('PRAGMA table_info(alerts)')}
    if 'confianza' not in cols:
        with conn:
            conn.execute("ALTER TABLE alerts ADD COLUMN confianza TEXT NOT NULL DEFAULT 'MEDIA'")

def store_events(conn, events):
    total = 0
    with conn:
        for ev in events:
            before = conn.total_changes
            conn.execute('INSERT OR IGNORE INTO events VALUES (?,?,?,?,?,?,?)',
                (ev['id'], ev['timestamp'], ev['source'], ev['kind'], ev['host'],
                 int(ev['simulated']), json.dumps(ev, ensure_ascii=False)))
            total += conn.total_changes - before
    return total

def read_events(conn):
    rows = conn.execute('SELECT payload FROM events ORDER BY timestamp, id').fetchall()
    return [json.loads(row['payload']) for row in rows]

def read_events_table(conn, limit=600):
    """Eventos recientes para el panel: solo los campos que se muestran."""
    rows = conn.execute('SELECT payload FROM events ORDER BY timestamp DESC, id LIMIT ?', (limit,)).fetchall()
    fields = ('timestamp', 'kind', 'source', 'host', 'user', 'src_ip',
              'dst_ip', 'file_path', 'process', 'parent_process', 'attachment')
    out = []
    for row in rows:
        e = json.loads(row['payload'])
        rec = {k: e.get(k, '') for k in fields}
        rec['dst_port'] = e.get('dst_port', 0)
        rec['bytes_out'] = e.get('bytes_out', 0)
        rec['simulated'] = bool(e.get('simulated', False))
        det = e.get('details') or {}
        rec['cmdline'] = det.get('cmdline', '')
        rec['pid'] = det.get('pid', '')
        rec['mac'] = det.get('mac', '')
        rec['servicio'] = det.get('servicio', '')
        rec['etiqueta'] = det.get('etiqueta', '')
        rec['nuevo'] = bool(det.get('nuevo', False))
        rec['expuesto'] = bool(det.get('expuesto', False))
        rec['fabricante'] = det.get('fabricante', '')
        rec['estado'] = det.get('estado', '')
        rec['ultima_vez'] = det.get('ultima_vez', '')
        rec['tipo'] = det.get('tipo', '')
        rec['nombre'] = det.get('nombre', '')
        rec['texto'] = det.get('texto', '')
        rec['accion'] = det.get('accion', '')
        rec['grupo'] = det.get('grupo', '')
        rec['que'] = det.get('que', '')
        rec['desactivado'] = bool(det.get('desactivado', False))
        rec['registro'] = det.get('registro', '')
        rec['comando'] = det.get('comando', '')
        rec['ubicacion'] = det.get('ubicacion', '')
        rec['ruta'] = det.get('ruta', '')
        rec['sospechoso'] = bool(det.get('sospechoso', False))
        out.append(rec)
    return out

def store_alerts(conn, alerts):
    added = 0
    with conn:
        for a in alerts:
            before = conn.total_changes
            conn.execute('INSERT OR IGNORE INTO alerts VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                (a['id'], a['rule_id'], a['phase'], a['severity'], a['title'],
                 a['host'], a['timestamp'], a['summary'], a['recommendation'],
                 json.dumps(a['evidence']), int(a['simulated']),
                 a.get('confianza', 'MEDIA')))
            added += conn.total_changes - before
    return added

def read_alerts(conn, limit=200):
    rows = conn.execute('SELECT * FROM alerts ORDER BY timestamp DESC, id LIMIT ?', (limit,)).fetchall()
    return [{**dict(r), 'evidence': json.loads(r['evidence']), 'simulated': bool(r['simulated'])} for r in rows]

def stats(conn):
    phases = [dict(r) for r in conn.execute('SELECT phase,COUNT(*) n FROM alerts GROUP BY phase')]
    severities = [dict(r) for r in conn.execute('SELECT severity,COUNT(*) n FROM alerts GROUP BY severity')]
    confianzas = [dict(r) for r in conn.execute('SELECT confianza,COUNT(*) n FROM alerts GROUP BY confianza')]
    kinds = [dict(r) for r in conn.execute('SELECT kind,COUNT(*) n FROM events GROUP BY kind ORDER BY n DESC')]
    total_events = conn.execute('SELECT COUNT(*) FROM events').fetchone()[0]
    hosts = conn.execute('SELECT COUNT(DISTINCT host) FROM events').fetchone()[0]
    demo_count = conn.execute('SELECT COUNT(*) FROM events WHERE simulated=1').fetchone()[0]
    return {'events': total_events, 'alerts': sum(s['n'] for s in severities), 'hosts': hosts,
            'simulated_events': demo_count, 'phases': phases, 'severities': severities,
            'confianzas': confianzas, 'kinds': kinds}
