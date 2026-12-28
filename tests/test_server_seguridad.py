# SPDX-License-Identifier: Apache-2.0
"""Endurecimiento del servidor local (hallazgos del panel AppSec/Red Team):
cabecera Host (anti DNS-rebinding), límite de cuerpo, cerrojo de escaneo y
que la guarda anti-path-traversal de /brand/ bloquea la salida del directorio."""
import json
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from http.server import ThreadingHTTPServer
from threading import Thread
from urllib.request import urlopen, Request
from urllib.error import HTTPError

from vigia_soc import server as server_mod
from vigia_soc.server import Handler
from vigia_soc.demo import generate
from vigia_soc.detection import detect
from vigia_soc.storage import connect, store_events, store_alerts


class _Base(unittest.TestCase):
    def _arrancar(self, **extra):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        loc = Path(td.name) / 'd.db'
        with closing(connect(loc)) as db:
            store_events(db, generate())
            store_alerts(db, detect(generate()))
        attrs = {'db_path': str(loc), 'log_message': lambda *a, **k: None}
        attrs.update(extra)
        Local = type('Local', (Handler,), attrs)
        srv = ThreadingHTTPServer(('127.0.0.1', 0), Local)
        worker = Thread(target=srv.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 2)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv.server_port

    def _get(self, port, path, headers=None):
        try:
            with urlopen(Request(f'http://127.0.0.1:{port}{path}', headers=headers or {})) as r:
                return r.status, r.read()
        except HTTPError as ex:
            return ex.code, ex.read()


class HostAllowlistTests(_Base):
    def test_host_forjado_se_rechaza(self):
        """Con lista blanca de Host, una cabecera Host ajena (rebinding) da 403."""
        port = self._arrancar(allowed_hosts={'127.0.0.1', 'localhost'})
        code, _ = self._get(port, '/api/status', {'Host': 'atacante.example'})
        self.assertEqual(code, 403)

    def test_host_local_se_acepta(self):
        port = self._arrancar(allowed_hosts={'127.0.0.1', 'localhost'})
        code, body = self._get(port, '/api/status', {'Host': f'127.0.0.1:{port}'})
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)['mode'], 'LOCAL')

    def test_sin_lista_no_restringe(self):
        """allowed_hosts=None (laboratorio/0.0.0.0): no se aplica la restricción."""
        port = self._arrancar()  # Handler.allowed_hosts por defecto = None
        code, _ = self._get(port, '/api/status', {'Host': 'cualquiera'})
        self.assertEqual(code, 200)


class CuerpoYCerrojoTests(_Base):
    def test_cuerpo_demasiado_grande_da_413(self):
        port = self._arrancar()
        big = b'{"pid":1,"relleno":"' + b'A' * 70000 + b'"}'
        try:
            urlopen(Request(f'http://127.0.0.1:{port}/api/kill', data=big, method='POST',
                            headers={'X-Vigia': '1', 'Content-Type': 'application/json'}))
            code = 200
        except HTTPError as ex:
            code = ex.code
        self.assertEqual(code, 413)

    def test_escaneo_en_curso_da_429(self):
        """Si ya hay un escaneo (cerrojo tomado), un segundo /api/scan responde 429
        sin tocar los sensores."""
        port = self._arrancar()
        llamadas = []
        orig = server_mod.sensors.tomar_foto
        server_mod.sensors.tomar_foto = lambda *a, **k: (llamadas.append(1), ([], ''))[1]
        self.addCleanup(setattr, server_mod.sensors, 'tomar_foto', orig)
        self.assertTrue(server_mod._scan_lock.acquire(blocking=False))
        self.addCleanup(lambda: server_mod._scan_lock.locked() and server_mod._scan_lock.release())
        try:
            req = Request(f'http://127.0.0.1:{port}/api/scan', data=b'{}', method='POST',
                          headers={'X-Vigia': '1'})
            try:
                urlopen(req)
                code = 200
            except HTTPError as ex:
                code = ex.code
        finally:
            server_mod._scan_lock.release()
        self.assertEqual(code, 429)
        self.assertEqual(llamadas, [])  # no se llamó a los sensores


class TokenSesionTests(_Base):
    def _post(self, port, path, xvigia):
        req = Request(f'http://127.0.0.1:{port}{path}', data=b'{}', method='POST',
                      headers={'X-Vigia': xvigia, 'Content-Type': 'application/json'})
        try:
            with urlopen(req) as r:
                return r.status
        except HTTPError as ex:
            return ex.code

    def test_token_incorrecto_da_403(self):
        port = self._arrancar(token='secreto-correcto')
        self.assertEqual(self._post(port, '/api/kill', 'secreto-incorrecto'), 403)
        self.assertEqual(self._post(port, '/api/kill', '1'), 403)

    def test_token_correcto_pasa_la_guarda(self):
        """Con el token válido, /api/kill llega al manejador (no 403). El pid 0
        no existe → responde ok:false 200, pero ya pasó la autenticación."""
        port = self._arrancar(token='secreto-correcto')
        self.assertEqual(self._post(port, '/api/kill', 'secreto-correcto'), 200)

    def test_token_inyectado_en_el_panel(self):
        port = self._arrancar(token='secreto-correcto')
        code, body = self._get(port, '/index.html')
        self.assertEqual(code, 200)
        self.assertIn('<meta name="vigia-token" content="secreto-correcto"/>', body.decode('utf-8'))

    def test_sin_token_mantiene_compatibilidad(self):
        """token=None (pruebas): la cabecera anti-CSRF simple '1' sigue valiendo."""
        port = self._arrancar()
        self.assertEqual(self._post(port, '/api/kill', '1'), 200)
        self.assertEqual(self._post(port, '/api/kill', 'otra'), 403)


class BrandTraversalTests(_Base):
    def test_archivo_legitimo_se_sirve(self):
        port = self._arrancar()
        code, body = self._get(port, '/brand/phase-1.png')
        self.assertEqual(code, 200)
        self.assertTrue(body[:4] == b'\x89PNG')

    def test_traversal_bloqueado(self):
        port = self._arrancar()
        for mal in ('/brand/..%2f..%2fmodel.png', '/brand/sub/x.png', '/brand/.png',
                    '/brand/__init__.png'):
            code, _ = self._get(port, mal)
            self.assertEqual(code, 404, mal)


class InformePanelTests(_Base):
    def test_informe_html_servido(self):
        """El informe ejecutivo se sirve desde el panel (no solo por CLI)."""
        port = self._arrancar()
        code, body = self._get(port, '/informe.html')
        self.assertEqual(code, 200)
        texto = body.decode('utf-8')
        self.assertIn('<!doctype html>', texto.lower())
        self.assertIn('VIGÍA-SOC', texto)

    def test_informe_respeta_lista_de_host(self):
        port = self._arrancar(allowed_hosts={'127.0.0.1', 'localhost'})
        code, _ = self._get(port, '/informe.html', {'Host': 'atacante.example'})
        self.assertEqual(code, 403)


if __name__ == '__main__':
    unittest.main()
