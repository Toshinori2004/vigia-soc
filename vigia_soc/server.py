# SPDX-License-Identifier: Apache-2.0
"""Servidor local de solo lectura, sin frameworks ni dependencias externas."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit
import json, os, subprocess, tempfile
from . import __version__
from .model import normalize, ValidationError
from .storage import connect, stats, read_alerts, read_events_table, store_events, read_events, store_alerts
from .detection import PHASES, RULES, detect
from .response import PLAYBOOKS
from .actions import terminate_pid
from . import sensors

STATIC = Path(__file__).resolve().parent / 'static'
ROOT = Path(__file__).resolve().parent.parent
COLLECTORS = ROOT / 'collectors'

class Handler(BaseHTTPRequestHandler):
    db_path = None

    def write_headers(self, content_type):
        self.send_response(200)
        self.send_header('Content-Type', content_type)
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'")
        self.end_headers()

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == '/api/status':
            with closing(connect(self.db_path)) as db:
                payload = {'stats': stats(db), 'alerts': read_alerts(db),
                           'events': read_events_table(db),
                           'phase_names': list(PHASES),
                           'rules': [{'id': code, 'phase': info[0], 'severity': info[1], 'title': info[2]}
                                     for code, info in RULES.items()],
                           'playbooks': PLAYBOOKS,
                           'mode': 'LOCAL', 'os': os.name, 'version': __version__}
            data = json.dumps(payload, ensure_ascii=False).encode('utf-8')
            self.write_headers('application/json; charset=utf-8')
        elif path in ('/', '/index.html', '/dashboard.css', '/dashboard.js'):
            target = {'/': 'index.html', '/index.html': 'index.html',
                      '/dashboard.css': 'dashboard.css', '/dashboard.js': 'dashboard.js'}[path]
            data = (STATIC / target).read_bytes()
            mime = 'text/html' if target.endswith('html') else ('text/css' if target.endswith('css') else 'text/javascript')
            self.write_headers(f'{mime}; charset=utf-8')
        elif path.startswith('/brand/') and path.count('/') == 2 and path.endswith('.png'):
            fname = path[len('/brand/'):]
            fpath = STATIC / 'brand' / fname
            if fname and all(c.isalnum() or c == '-' for c in fname[:-4]) and fpath.is_file():
                data = fpath.read_bytes()
                self.write_headers('image/png')
            else:
                self.send_error(404, 'No encontrado')
                return
        else:
            self.send_error(404, 'No encontrado')
            return
        self.wfile.write(data)

    def _send_json(self, obj, code=200):
        data = json.dumps(obj, ensure_ascii=False).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        try:
            length = int(self.headers.get('Content-Length', 0))
        except (TypeError, ValueError):
            length = 0
        raw = self.rfile.read(length) if length > 0 else b''
        try:
            return json.loads(raw.decode('utf-8')) if raw else {}
        except (ValueError, UnicodeDecodeError):
            return {}

    def do_POST(self):
        path = urlsplit(self.path).path
        # Anti-CSRF: exige una cabecera propia. El navegador bloquea cabeceras
        # personalizadas en peticiones de otro origen sin CORS, así que solo
        # nuestro propio panel puede invocar estas acciones.
        if self.headers.get('X-Vigia') != '1':
            return self._send_json({'ok': False, 'error': 'Solicitud no autorizada.'}, 403)
        if path == '/api/scan':
            return self._do_scan()
        if path == '/api/kill':
            return self._do_kill(self._body())
        self.send_error(404, 'No encontrado')

    def _do_scan(self):
        """Re-recolecta telemetría de este equipo (solo lectura del sistema):
        dispositivos de la red, puertos y procesos; luego reevalúa reglas."""
        try:
            eventos, _ = sensors.tomar_foto(barrido=True)       # red + puertos (multiplataforma)
            eventos += sensors.leer_procesos()                   # procesos (Windows y Linux)
            eventos += sensors.leer_accesos()                    # accesos en vivo (fuerza bruta)
            eventos += sensors.leer_persistencia()               # persistencia nueva
            with closing(connect(self.db_path)) as db:
                created = store_events(db, eventos)
                store_alerts(db, detect(read_events(db)))
            return self._send_json({'ok': True, 'created': created})
        except (OSError, ValueError, ValidationError, json.JSONDecodeError) as ex:
            return self._send_json({'ok': False, 'error': f'No se pudo escanear: {ex}'}, 500)

    def _do_kill(self, body):
        """Contención manual: finaliza un proceso que el operador eligió y confirmó."""
        ok, msg = terminate_pid((body or {}).get('pid'))
        return self._send_json({'ok': True, 'message': msg} if ok else {'ok': False, 'error': msg})

    def log_message(self, fmt, *args):
        # No registra datos del cuerpo; el servidor no permite modificar registros.
        super().log_message(fmt, *args)

def serve(db, host='127.0.0.1', port=8765):
    if host not in ('127.0.0.1', '::1', 'localhost', '0.0.0.0'):
        raise ValueError('solo se permite acceso local; usa túnel SSH para acceso remoto autorizado')
    if host == '0.0.0.0':
        print('ADVERTENCIA: enlazado a 0.0.0.0 (todas las interfaces). Uso previsto: contenedor o laboratorio aislado.')
    class LocalHandler(Handler):
        db_path = str(db)
    server = ThreadingHTTPServer((host, port), LocalHandler)
    print(f'Panel VIGÍA-SOC: http://{host}:{port}  (Ctrl+C para salir)')
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
