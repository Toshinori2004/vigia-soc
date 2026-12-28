# SPDX-License-Identifier: Apache-2.0
"""Servidor local de solo lectura, sin frameworks ni dependencias externas."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit
import hmac, json, os, secrets, threading
from . import __version__
from .model import normalize, ValidationError
from .storage import connect, stats, read_alerts, read_events_table, store_events, read_events, store_alerts
from .detection import PHASES, RULES, detect
from .response import PLAYBOOKS
from . import mitre
from . import report
from .actions import terminate_pid
from . import sensors

STATIC = Path(__file__).resolve().parent / 'static'
ROOT = Path(__file__).resolve().parent.parent
COLLECTORS = ROOT / 'collectors'

# Cerrojo global: evita escaneos concurrentes (un /api/scan dispara un barrido
# ARP y procesos; repetirlo amplificaría red y subprocesos).
_scan_lock = threading.Lock()
_MAX_BODY = 65536  # 64 KiB: los cuerpos legítimos ({"pid": N}) son de pocos bytes.

class Handler(BaseHTTPRequestHandler):
    db_path = None
    # None = sin restricción (laboratorio / enlace a 0.0.0.0). Un conjunto de
    # nombres = lista blanca de la cabecera Host (defensa anti DNS-rebinding).
    allowed_hosts = None
    # Token de sesión para acciones POST (escanear/contener). None = modo de
    # compatibilidad (pruebas): se acepta la cabecera anti-CSRF simple '1'.
    # serve() genera uno aleatorio y lo inyecta en el panel.
    token = None

    def _token_esperado(self):
        return self.token if self.token is not None else '1'

    def _host_ok(self):
        allowed = self.allowed_hosts
        if allowed is None:
            return True
        host = (self.headers.get('Host') or '').rsplit(':', 1)[0].strip('[]').lower()
        return host in allowed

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
        if not self._host_ok():
            self.send_error(403, 'Host no permitido')
            return
        path = urlsplit(self.path).path
        if path == '/api/status':
            with closing(connect(self.db_path)) as db:
                alertas = read_alerts(db)
                payload = {'stats': stats(db), 'alerts': mitre.enriquecer(alertas),
                           'events': read_events_table(db),
                           'phase_names': list(PHASES),
                           'rules': [{'id': code, 'phase': info[0], 'severity': info[1],
                                      'title': info[2], 'mitre': mitre.tecnicas(code)}
                                     for code, info in RULES.items()],
                           'mitre': mitre.cobertura(alertas),
                           'playbooks': PLAYBOOKS,
                           'mode': 'LOCAL', 'os': os.name, 'version': __version__}
            data = json.dumps(payload, ensure_ascii=False).encode('utf-8')
            self.write_headers('application/json; charset=utf-8')
        elif path == '/informe.html':
            with closing(connect(self.db_path)) as db:
                html = report.informe_html(stats(db), read_alerts(db), version=__version__)
            data = html.encode('utf-8')
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('X-Frame-Options', 'DENY')
            self.send_header('Referrer-Policy', 'no-referrer')
            # El informe es autocontenido: sus estilos y su botón de impresión
            # van en línea (es un único .html que también se abre como archivo).
            # Se le permite inline SOLO a su propia página; no contacta la red.
            self.send_header('Content-Security-Policy',
                             "default-src 'none'; style-src 'unsafe-inline'; "
                             "script-src 'unsafe-inline'; img-src 'self' data:")
            self.end_headers()
            self.wfile.write(data)
            return
        elif path in ('/', '/index.html', '/dashboard.css', '/dashboard.js'):
            target = {'/': 'index.html', '/index.html': 'index.html',
                      '/dashboard.css': 'dashboard.css', '/dashboard.js': 'dashboard.js'}[path]
            data = (STATIC / target).read_bytes()
            # Inyecta el token de sesión en el panel para que dashboard.js lo
            # envíe en las acciones POST (el token nunca viaja por la URL).
            if target == 'index.html' and self.token:
                data = data.decode('utf-8').replace(
                    '</head>', f'<meta name="vigia-token" content="{self.token}"/></head>', 1).encode('utf-8')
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
        if length > _MAX_BODY:
            return {}
        raw = self.rfile.read(length) if length > 0 else b''
        try:
            return json.loads(raw.decode('utf-8')) if raw else {}
        except (ValueError, UnicodeDecodeError, RecursionError):
            return {}

    def do_POST(self):
        if not self._host_ok():
            self.send_error(403, 'Host no permitido')
            return
        path = urlsplit(self.path).path
        # Doble defensa de las acciones: (1) anti-CSRF por cabecera propia —el
        # navegador bloquea cabeceras personalizadas de otro origen sin CORS— y
        # (2) token de sesión inyectado en el panel, comparado en tiempo
        # constante. Solo quien cargó este panel local puede ejecutar acciones.
        enviado = self.headers.get('X-Vigia') or ''
        if not hmac.compare_digest(enviado, self._token_esperado()):
            return self._send_json({'ok': False, 'error': 'Solicitud no autorizada.'}, 403)
        try:
            length = int(self.headers.get('Content-Length', 0) or 0)
        except (TypeError, ValueError):
            length = 0
        if length > _MAX_BODY:
            return self._send_json({'ok': False, 'error': 'Cuerpo demasiado grande.'}, 413)
        if path == '/api/scan':
            return self._do_scan()
        if path == '/api/kill':
            return self._do_kill(self._body())
        self.send_error(404, 'No encontrado')

    def _do_scan(self):
        """Re-recolecta telemetría de este equipo (solo lectura del sistema):
        dispositivos de la red, puertos y procesos; luego reevalúa reglas.
        Un cerrojo no bloqueante evita barridos concurrentes (amplificación)."""
        if not _scan_lock.acquire(blocking=False):
            return self._send_json({'ok': False, 'error': 'Ya hay un escaneo en curso.'}, 429)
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
        finally:
            _scan_lock.release()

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
    # Lista blanca de Host (defensa anti DNS-rebinding) cuando el enlace es local.
    # En 0.0.0.0 (laboratorio) no se puede acotar por Host: queda None.
    permitidos = None if host == '0.0.0.0' else {'127.0.0.1', 'localhost', '::1'}
    token_sesion = secrets.token_urlsafe(16)
    class LocalHandler(Handler):
        db_path = str(db)
        allowed_hosts = permitidos
        token = token_sesion
    server = ThreadingHTTPServer((host, port), LocalHandler)
    print(f'Panel VIGÍA-SOC: http://{host}:{port}  (Ctrl+C para salir)')
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
