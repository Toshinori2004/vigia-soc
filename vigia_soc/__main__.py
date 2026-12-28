# SPDX-License-Identifier: Apache-2.0
"""CLI reproducible: python -m vigia_soc <comando>."""
from pathlib import Path
from contextlib import closing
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
from .report import export_informe
from . import siem
from . import sigma as sigma_mod
from . import doctor as doctor_mod
from .server import serve
from . import sensors
from . import netcapture
from . import ips as ips_mod
from . import notify

DEFAULT_DB = Path('data/vigia.db')

def ingestion(conn, events):
    created = store_events(conn, events)
    new_alerts = store_alerts(conn, detect(read_events(conn)))
    return created, new_alerts

def _vigilar(db_path, intervalo, conocidos, panel, host, port, veces, barrido=True, avisos=None):
    """Bucle de vigilancia: revisa red y puertos cada 'intervalo' segundos,
    guarda, reevalúa reglas y avisa en lenguaje claro de lo NUEVO."""
    import threading, time, webbrowser
    from datetime import datetime
    if panel:
        threading.Thread(target=serve, args=(db_path,),
                         kwargs={'host': host, 'port': port}, daemon=True).start()
        url = f'http://{host}:{port}'
        print(f'Tablero abierto: {url}')
        try:
            webbrowser.open(url)
        except Exception:
            pass
    with connect(db_path) as db:
        vistos = {a['id'] for a in read_alerts(db, limit=100000)}
    print(f'Vigilancia activa: revisando cada {intervalo} s. Pulsa Ctrl+C para detener.')
    rondas = 0
    try:
        while True:
            eventos, resumen = sensors.tomar_foto(conocidos, barrido=barrido)
            eventos += sensors.leer_accesos()        # accesos en vivo (fuerza bruta)
            eventos += sensors.leer_persistencia()   # persistencia nueva
            with connect(db_path) as db:
                store_events(db, eventos)
                alertas = detect(read_events(db))
                store_alerts(db, alertas)
            print(f'[{datetime.now().strftime("%H:%M:%S")}] {resumen}')
            for a in alertas:
                if a['id'] not in vistos:
                    vistos.add(a['id'])
                    marca = '  [!] ' if a['severity'] == 'ALTA' else '   -  '
                    print(f'{marca}{a["title"]}: {a["summary"]}')
                    if avisos:
                        notify.enviar(a, avisos)
            rondas += 1
            if veces and rondas >= veces:
                break
            time.sleep(max(5, intervalo))
    except KeyboardInterrupt:
        print('\nVigilancia detenida. Hasta la próxima.')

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
    # Consola en UTF-8 cuando se pueda: evita que un carácter como «→» o «≥»
    # rompa un print en la consola heredada de Windows (cp1252).
    for _s in (sys.stdout, sys.stderr):
        try:
            _s.reconfigure(encoding='utf-8', errors='replace')
        except (AttributeError, ValueError):
            pass
    parser = argparse.ArgumentParser(prog='vigia_soc', description='VIGÍA-SOC | Laboratorio defensivo')
    parser.add_argument('--db', type=Path, default=DEFAULT_DB, help='SQLite; valor: data/vigia.db')
    parser.add_argument('--version', action='version', version=__version__)
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('demo', help='Inserta telemetría sintética e identifica alertas')
    ingest = sub.add_parser('ingest', help='Importa eventos JSONL recolectados con autorización')
    ingest.add_argument('file', type=Path)
    sub.add_parser('analyze', help='Evalúa reglas sobre la base existente')
    sub.add_parser('summary', help='Resumen de métricas de la base')
    exp = sub.add_parser('export', help='Exporta alertas: CSV, CEF (SIEM) o NDJSON enriquecido con ATT&CK')
    exp.add_argument('file', type=Path)
    exp.add_argument('--formato', choices=['csv', 'cef', 'ndjson'], default='csv',
                     help='csv (por defecto), cef (ArcSight/Splunk/QRadar) o ndjson (Elastic/Wazuh)')
    nav = sub.add_parser('navegador', help='Genera una capa para el MITRE ATT&CK Navigator (.json) a partir de las alertas')
    nav.add_argument('--out', type=Path, default=Path('data/attack_layer.json'))
    nav.add_argument('--nombre', default='VIGÍA-SOC')
    sg = sub.add_parser('sigma', help='Evalúa reglas Sigma (carpeta .yml/.yaml/.json) contra los eventos y guarda coincidencias (SG:)')
    sg.add_argument('carpeta', type=Path, help='carpeta con reglas Sigma')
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
    inf = sub.add_parser('informe', help='Genera un informe ejecutivo en HTML (ábrelo e «Imprime → Guardar como PDF»)')
    inf.add_argument('--out', type=Path, default=Path('data/informe.html'))
    inf.add_argument('--abrir', action='store_true', help='abre el informe en el navegador al terminar')
    doc = sub.add_parser('doctor', help='Autodiagnóstico: comprueba que este equipo puede ejecutar VIGÍA-SOC')
    doc.add_argument('--port', type=int, default=8765, help='puerto del panel a comprobar (por defecto 8765)')
    CONOCIDOS = 'data/red_conocida.json'
    esc = sub.add_parser('escanear', help='Toma una foto de este equipo: dispositivos de la red, puertos y procesos')
    esc.add_argument('--conocidos', default=CONOCIDOS, help='archivo donde se recuerda lo normal de tu red/equipo')
    esc.add_argument('--sin-procesos', action='store_true', help='solo red y puertos (más rápido)')
    esc.add_argument('--sin-barrido', action='store_true', help='no recorrer la red para descubrir equipos (más rápido)')
    vig = sub.add_parser('vigilar', help='Vigilancia continua: revisa tu red y tus puertos cada cierto tiempo y avisa')
    vig.add_argument('--intervalo', type=int, default=60, help='segundos entre revisiones (por defecto 60)')
    vig.add_argument('--conocidos', default=CONOCIDOS)
    vig.add_argument('--panel', action='store_true', help='abre también el tablero en el navegador')
    vig.add_argument('--port', type=int, default=8765)
    vig.add_argument('--veces', type=int, default=0, help='número de revisiones (0 = sin fin)')
    vig.add_argument('--sin-barrido', action='store_true', help='no recorrer la red para descubrir equipos')
    vig.add_argument('--sin-avisos', action='store_true', help='no mostrar notificaciones de escritorio')
    vig.add_argument('--webhook', default='', help='URL para recibir avisos también fuera de casa (p. ej. https://ntfy.sh/mi-tema)')
    vig.add_argument('--avisar-todo', action='store_true', help='avisar también de alertas MEDIA (no solo ALTA)')
    apr = sub.add_parser('aprender', help='Marca todo lo que hay ahora en tu red/equipo como "normal" (deja de avisar de ello)')
    apr.add_argument('--conocidos', default=CONOCIDOS)
    cap = sub.add_parser('captura', help='IDS opcional: observa el tráfico TCP y detecta escaneos (necesita scapy + privilegios). Solo observa, nunca bloquea.')
    cap.add_argument('--segundos', type=int, default=20, help='duración de la captura (por defecto 20)')
    cap.add_argument('--limite', type=int, default=2000, help='máximo de paquetes a observar (por defecto 2000)')
    ipb = sub.add_parser('ips-bloquear', help='IPS SUPERVISADO: bloquea una IP entrante en el firewall (reversible). Sin --si solo PREVISUALIZA; VIGÍA-SOC nunca bloquea solo.')
    ipb.add_argument('ip', help='IP a bloquear')
    ipb.add_argument('--si', action='store_true', help='CONFIRMA y aplica el bloqueo (necesita privilegios de administrador)')
    ipd = sub.add_parser('ips-desbloquear', help='Revierte un bloqueo del IPS. Sin --si solo previsualiza.')
    ipd.add_argument('ip', help='IP a desbloquear')
    ipd.add_argument('--si', action='store_true', help='CONFIRMA y revierte el bloqueo (necesita privilegios)')
    sub.add_parser('ips-listar', help='Muestra los bloqueos de firewall vigentes aplicados por VIGÍA-SOC')
    args = parser.parse_args(argv)
    try:
        if args.command == 'doctor':
            resultados = doctor_mod.diagnosticos(db_path=str(args.db), port=args.port)
            print(doctor_mod.informe_texto(resultados))
            return 0 if doctor_mod.todo_ok(resultados) else 1
        if args.command == 'serve':
            serve(args.db, host=args.host, port=args.port)
            return 0
        if args.command == 'fim-baseline':
            n = baseline(args.folder, args.baseline)
            print(f'Línea base guardada: {n} archivos. Mantenerla protegida y fuera del directorio analizado.')
            return 0
        if args.command == 'ips-listar':
            vigentes = ips_mod.listar()
            if not vigentes:
                print('Sin bloqueos activos. VIGÍA-SOC nunca bloquea solo; usa «ips-bloquear <IP> --si».')
            else:
                print(f'Bloqueos de firewall vigentes ({len(vigentes)}):')
                for b in vigentes:
                    print(f'  - {b["ip"]}  (desde {b.get("fecha", "?")}, {b.get("plataforma", "?")})')
            return 0
        if args.command in ('ips-bloquear', 'ips-desbloquear'):
            accion = ips_mod.bloquear if args.command == 'ips-bloquear' else ips_mod.desbloquear
            try:
                plan = accion(args.ip, confirmado=args.si)
            except ValueError as ex:
                print(f'ERROR: {ex}', file=sys.stderr)
                return 1
            print('Comando(s) de firewall:')
            for c in plan['comandos']:
                print('  ' + ' '.join(c))
            print(plan['mensaje'])
            if not plan['ejecutado'] and not args.si:
                print('(Añade --si para confirmar y aplicar. Requiere privilegios de administrador.)')
            return 0
        if args.command == 'aprender':
            Path(args.conocidos).unlink(missing_ok=True)
            _, resumen = sensors.tomar_foto(args.conocidos, barrido=True)
            print('Listo: ya aprendí qué es lo normal en tu red y tu equipo. ' + resumen)
            return 0
        if args.command == 'vigilar':
            avisos = notify.cargar_config()
            if args.sin_avisos:
                avisos['escritorio'] = False
            if args.webhook:
                avisos['webhook_url'] = args.webhook
            if args.avisar_todo:
                avisos['min_severidad'] = 'MEDIA'
            _vigilar(args.db, args.intervalo, args.conocidos, args.panel,
                     '127.0.0.1', args.port, args.veces, not args.sin_barrido, avisos)
            return 0
        with closing(connect(args.db)) as db:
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
            elif args.command == 'escanear':
                eventos, resumen = sensors.tomar_foto(args.conocidos, barrido=not args.sin_barrido)
                if not args.sin_procesos:
                    eventos += sensors.leer_procesos()
                eventos += sensors.leer_accesos()        # accesos en vivo (fuerza bruta)
                eventos += sensors.leer_persistencia()   # persistencia nueva
                print(resumen)
                e, a = ingestion(db, eventos)
            elif args.command == 'captura':
                eventos, mensaje = netcapture.capturar(segundos=args.segundos, limite=args.limite)
                if mensaje:
                    print(mensaje)
                if eventos:
                    print(f'Observados {len(eventos)} intentos de conexión entrantes.')
                    e, a = ingestion(db, eventos)
                else:
                    e, a = 0, store_alerts(db, detect(read_events(db)))
            elif args.command == 'analyze':
                e, a = 0, store_alerts(db, detect(read_events(db)))
            elif args.command == 'summary':
                print(json.dumps(stats(db), ensure_ascii=False, indent=2))
                return 0
            elif args.command == 'respond':
                n = export_plan(read_alerts(db, limit=100000), args.out)
                print(f'Plan de respuesta exportado: {args.out} ({n} alertas). VIGÍA-SOC no ejecuta acciones; requieren aprobación humana.')
                return 0
            elif args.command == 'informe':
                alertas = read_alerts(db, limit=100000)
                resumen = stats(db)
                hosts = {a['host'] for a in alertas if a.get('host')}
                host = next(iter(hosts)) if len(hosts) == 1 else None
                n = export_informe(resumen, alertas, args.out, host=host, version=__version__)
                print(f'Informe ejecutivo generado: {args.out} ({n} alertas). '
                      f'Ábrelo en el navegador y usa «Imprimir / Guardar como PDF».')
                if args.abrir:
                    import webbrowser
                    webbrowser.open(args.out.resolve().as_uri())
                return 0
            elif args.command == 'sigma':
                reglas, descartadas = sigma_mod.cargar_carpeta(args.carpeta)
                nuevas = sigma_mod.alertas_sigma(reglas, read_events(db))
                a = store_alerts(db, nuevas)
                print(f'Sigma: {len(reglas)} regla(s) soportada(s), {len(descartadas)} no soportada(s); '
                      f'{a} alerta(s) nueva(s) (SG:). Límite honesto: coincidencia por evento, sin correlación temporal.')
                for nombre, motivo in descartadas:
                    print(f'  - omitida {nombre}: {motivo}')
                return 0
            elif args.command == 'navegador':
                alertas = read_alerts(db, limit=100000)
                capa = siem.navigator_layer(alertas, nombre=args.nombre)
                args.out.parent.mkdir(parents=True, exist_ok=True)
                args.out.write_text(json.dumps(capa, ensure_ascii=False, indent=2), encoding='utf-8')
                print(f'Capa ATT&CK Navigator generada: {args.out} ({capa["techniques"] and len(capa["techniques"])} técnicas). '
                      f'Cárgala en https://mitre-attack.github.io/attack-navigator/ (Open Existing Layer).')
                return 0
            elif args.command == 'export':
                alertas = read_alerts(db, limit=100000)
                args.file.parent.mkdir(parents=True, exist_ok=True)
                if args.formato == 'cef':
                    args.file.write_text(siem.to_cef(alertas), encoding='utf-8')
                    print(f'CEF exportado: {args.file} ({len(alertas)} alertas). Ingerible por ArcSight/Splunk/QRadar.')
                    return 0
                if args.formato == 'ndjson':
                    args.file.write_text(siem.to_ndjson(alertas), encoding='utf-8')
                    print(f'NDJSON (con ATT&CK) exportado: {args.file} ({len(alertas)} alertas). Para Elastic/Wazuh/OpenSearch.')
                    return 0
                with args.file.open('w', newline='', encoding='utf-8-sig') as f:
                    columns = ['timestamp', 'rule_id', 'phase', 'severity', 'title', 'host', 'summary', 'recommendation', 'simulated']
                    writer = csv.DictWriter(f, fieldnames=columns)
                    writer.writeheader()
                    for row in alertas:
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
