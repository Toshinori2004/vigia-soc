# SPDX-License-Identifier: Apache-2.0
"""CLI reproducible: python -m vigia_soc <comando>."""
from pathlib import Path
import argparse
import csv
import json
import sys
from . import __version__
from .model import normalize, ValidationError
from .demo import generate
from .storage import connect, store_events, store_alerts, read_events, read_alerts, stats
from .detection import detect
from .fim import baseline, compare
from .static_analysis import analyze_artifact, artifact_event
from .response import export_plan
from .server import serve

DEFAULT_DB = Path('data/vigia.db')

def ingestion(conn, events):
    created = store_events(conn, events)
    new_alerts = store_alerts(conn, detect(read_events(conn)))
    return created, new_alerts

def load_lines(path):
    with Path(path).open('r', encoding='utf-8-sig') as stream:
        for index, line in enumerate(stream, start=1):
            if not line.strip():
                continue
            if len(line) > 8192:
                raise ValidationError(f'línea {index}: más de 8192 caracteres')
            try:
                yield normalize(json.loads(line))
            except (ValueError, TypeError, json.JSONDecodeError) as ex:
                raise ValidationError(f'línea {index}: {ex}') from ex

def main(argv=None):
    parser = argparse.ArgumentParser(prog='vigia_soc', description='VIGÍA-SOC | Laboratorio defensivo')
    parser.add_argument('--db', type=Path, default=DEFAULT_DB, help='SQLite; valor: data/vigia.db')
    parser.add_argument('--version', action='version', version=__version__)
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('demo', help='Inserta telemetría sintética e identifica alertas')
    ingest = sub.add_parser('ingest', help='Importa eventos JSONL recolectados con autorización')
    ingest.add_argument('file', type=Path)
    sub.add_parser('analyze', help='Evalúa reglas sobre la base existente')
    sub.add_parser('summary', help='Resumen de métricas de la base')
    exp = sub.add_parser('export', help='Exporta alertas a CSV sin datos innecesarios')
    exp.add_argument('file', type=Path)
    server = sub.add_parser('serve', help='Dashboard local de solo lectura')
    server.add_argument('--port', type=int, default=8765)
    server.add_argument('--host', default='127.0.0.1', help='Interfaz de escucha; 0.0.0.0 solo para contenedor/laboratorio')
    fb = sub.add_parser('fim-baseline', help='Genera línea base SHA-256 para carpeta de laboratorio')
    fb.add_argument('folder', type=Path)
    fb.add_argument('--baseline', default='data/fim_baseline.json')
    fc = sub.add_parser('fim-check', help='Compara con línea base y registra los cambios')
    fc.add_argument('folder', type=Path)
    fc.add_argument('--baseline', default='data/fim_baseline.json')
    insp = sub.add_parser('inspect', help='Análisis estático de un artefacto codificado (Sesión 5); no ejecuta el contenido')
    insp.add_argument('file', type=Path)
    insp.add_argument('--xor', type=int, default=None, help='clave XOR de un byte (0-255) si es conocida')
    insp.add_argument('--source', default='email', help='origen del artefacto: email, lab, windows, network, fim, linux')
    insp.add_argument('--host', default='LAB-ANALISIS')
    resp = sub.add_parser('respond', help='Genera un plan de respuesta sugerido (remediación guiada; NO ejecuta acciones)')
    resp.add_argument('--out', type=Path, default=Path('data/plan_respuesta.md'))
    args = parser.parse_args(argv)
    try:
        if args.command == 'serve':
            serve(args.db, host=args.host, port=args.port)
            return 0
        if args.command == 'fim-baseline':
            n = baseline(args.folder, args.baseline)
            print(f'Línea base guardada: {n} archivos. Mantenerla protegida y fuera del directorio analizado.')
            return 0
        with connect(args.db) as db:
            if args.command == 'demo':
                e, a = ingestion(db, generate())
            elif args.command == 'ingest':
                e, a = ingestion(db, list(load_lines(args.file)))
            elif args.command == 'fim-check':
                changes = compare(args.folder, args.baseline)
                e, a = ingestion(db, changes)
            elif args.command == 'inspect':
                if args.file.stat().st_size > 1_000_000:
                    raise ValueError('el artefacto supera el límite de 1 MiB de análisis')
                report = analyze_artifact(args.file.read_bytes(), name=args.file.name, xor_key=args.xor)
                print(json.dumps(report, ensure_ascii=False, indent=2))
                e, a = ingestion(db, [artifact_event(report, host=args.host, source=args.source)])
            elif args.command == 'analyze':
                e, a = 0, store_alerts(db, detect(read_events(db)))
            elif args.command == 'summary':
                print(json.dumps(stats(db), ensure_ascii=False, indent=2))
                return 0
            elif args.command == 'respond':
                n = export_plan(read_alerts(db, limit=100000), args.out)
                print(f'Plan de respuesta exportado: {args.out} ({n} alertas). VIGÍA-SOC no ejecuta acciones; requieren aprobación humana.')
                return 0
            elif args.command == 'export':
                args.file.parent.mkdir(parents=True, exist_ok=True)
                with args.file.open('w', newline='', encoding='utf-8-sig') as f:
                    columns = ['timestamp', 'rule_id', 'phase', 'severity', 'title', 'host', 'summary', 'recommendation', 'simulated']
                    writer = csv.DictWriter(f, fieldnames=columns)
                    writer.writeheader()
                    for row in read_alerts(db, limit=100000):
                        writer.writerow({c: ("'" + str(row[c]) if isinstance(row[c], str) and row[c][:1] in ('=', '+', '-', '@') else row[c]) for c in columns})
                print(f'CSV exportado: {args.file}')
                return 0
            print(f'Eventos nuevos: {e} | alertas nuevas: {a}')
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as ex:
        print(f'ERROR: {ex}', file=sys.stderr)
        return 1

if __name__ == '__main__':
    sys.exit(main())
