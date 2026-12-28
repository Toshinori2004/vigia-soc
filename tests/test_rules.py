# SPDX-License-Identifier: Apache-2.0
import base64
import json
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from http.server import ThreadingHTTPServer
from threading import Thread
from urllib.request import urlopen
from vigia_soc.server import Handler
from vigia_soc.demo import generate
from vigia_soc.model import normalize, ValidationError
from vigia_soc.detection import detect
from vigia_soc.storage import connect, store_events, store_alerts, read_events, stats
from vigia_soc.fim import baseline, compare
from vigia_soc import static_analysis as sa
from vigia_soc import response as resp

EXPECTED_RULES = {'R01', 'R02', 'R03', 'R04', 'R05', 'R06', 'R07', 'R08', 'R09', 'R10', 'R11',
                  'R21', 'R22', 'R23', 'R24', 'R25', 'R26', 'R27', 'R28', 'R29'}


class SafetyAndDetectionTests(unittest.TestCase):
    def setUp(self):
        self.events = generate()

    def test_demo_hits_expected_rules(self):
        ids = {a['rule_id'] for a in detect(self.events)}
        self.assertEqual(ids, EXPECTED_RULES)

    def test_mapping_phases_covers_all_seven(self):
        phases = {a['phase'] for a in detect(self.events)}
        self.assertEqual(phases, {1, 2, 3, 4, 5, 6, 7})
        self.assertIn(2, phases)  # Fase 2 cubierta por análisis estático (R11).

    def test_validation_rejects_unsafe_fields(self):
        base = {'timestamp': '2026-10-20T15:00:00Z', 'source': 'linux', 'kind': 'auth_failure', 'host': 'LAB'}
        for bad in ({**base, 'timestamp': 'ayer'}, {**base, 'src_ip': 'not-ip'},
                    {**base, 'details': {'object': ['disallowed']}}, {**base, 'host': 'x' * 301}):
            with self.assertRaises(ValidationError):
                normalize(bad)

    def test_event_and_alert_idempotency(self):
        with tempfile.TemporaryDirectory() as td:
            with closing(connect(Path(td) / 'vigia.db')) as db:
                self.assertEqual(store_events(db, self.events), len(self.events))
                self.assertEqual(store_events(db, self.events), 0)
                alerts = detect(read_events(db))
                self.assertEqual(store_alerts(db, alerts), len(alerts))
                self.assertEqual(store_alerts(db, alerts), 0)
                self.assertEqual(stats(db)['alerts'], len(alerts))

    def test_fim_changes_are_visible_and_not_attributed(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / 'monitored'
            root.mkdir()
            f = root / 'demo.txt'
            f.write_text('original')
            path = Path(td) / 'baseline.json'
            baseline(root, path)
            f.write_text('cambiado')
            alerts = detect(compare(root, path))
            self.assertEqual([a['rule_id'] for a in alerts], ['R09'])
            self.assertIn('hash', alerts[0]['recommendation'])

    def test_dashboard_api_and_security_headers(self):
        with tempfile.TemporaryDirectory() as td:
            location = Path(td) / 'dashboard.db'
            with closing(connect(location)) as db:
                store_events(db, self.events)
                store_alerts(db, detect(self.events))
            class Local(Handler):
                db_path = str(location)
                def log_message(self, fmt, *args):
                    pass
            srv = ThreadingHTTPServer(('127.0.0.1', 0), Local)
            worker = Thread(target=srv.serve_forever, daemon=True)
            worker.start()
            try:
                with urlopen(f'http://127.0.0.1:{srv.server_port}/api/status') as r:
                    result = json.load(r)
                    self.assertEqual(result['stats']['alerts'], len(EXPECTED_RULES))
                    self.assertEqual(r.headers['X-Frame-Options'], 'DENY')
                    self.assertEqual(result['mode'], 'LOCAL')
                with urlopen(f'http://127.0.0.1:{srv.server_port}/dashboard.js') as r:
                    self.assertIn(b'renderAlerts', r.read())
                # Las acciones (escaneo/contención) exigen cabecera propia: sin ella, 403 (anti-CSRF)
                from urllib.request import Request
                from urllib.error import HTTPError
                code = None
                try:
                    urlopen(Request(f'http://127.0.0.1:{srv.server_port}/api/kill',
                                    data=b'{"pid":4}', method='POST',
                                    headers={'Content-Type': 'application/json'}))
                except HTTPError as ex:
                    code = ex.code
                self.assertEqual(code, 403)
            finally:
                srv.shutdown()
                srv.server_close()
                worker.join(timeout=2)

    def test_no_c2_with_irregular_traffic(self):
        ev = [e for e in self.events if e['kind'] != 'net_connection']
        self.assertNotIn('R05', {a['rule_id'] for a in detect(ev)})

    # --- Módulo de análisis estático (Sesión 5) ------------------------------

    def test_static_decodes_without_execution(self):
        blob = base64.b64encode(b"exec(__import__('base64'))  # c2: https://demo.invalid/x")
        rep = sa.analyze_artifact(blob, name='muestra.b64')
        self.assertTrue(rep['capas'])                     # se revirtió al menos una capa
        self.assertIn('exec', rep['ast']['peligrosas'])   # el AST marca exec sin ejecutarlo
        self.assertTrue(rep['exec_token'])
        self.assertIn('demo.invalid', rep['iocs']['dominios'])
        self.assertEqual(rep['hipotesis'], 'revisar')

    def test_static_benign_payload_raises_no_alert(self):
        rep = sa.analyze_artifact(base64.b64encode(b'Hola, clase'), name='benigno.b64')
        self.assertFalse(rep['exec_token'])
        event = sa.artifact_event(rep)
        self.assertEqual([a['rule_id'] for a in detect([event])], [])

    def test_static_entropy_bounds(self):
        self.assertEqual(round(sa.shannon_entropy(b'A' * 256), 2), 0.0)
        self.assertEqual(round(sa.shannon_entropy(bytes(range(256))), 2), 8.0)

    def test_static_invalid_base64_is_safe(self):
        rep = sa.analyze_artifact(b'esto no es base64 @@@@', name='ruido')
        self.assertEqual(rep['capas'], [])
        self.assertFalse(rep['exec_token'])

    def test_static_never_executes_the_payload(self):
        # Un payload que, DE EJECUTARSE, crearía un archivo centinela.
        # El analizador debe leerlo como texto y nunca crear el archivo.
        with tempfile.TemporaryDirectory() as td:
            centinela = (Path(td) / 'ejecutado.flag').as_posix()
            fuente = f"open({centinela!r}, 'w').write('x')".encode('utf-8')
            rep = sa.analyze_artifact(base64.b64encode(fuente), name='centinela.b64')
            self.assertIn('open', rep['ast']['llamadas'])
            self.assertFalse(Path(centinela).exists())   # jamás se ejecutó

    # --- Módulo de respuesta / remediación guiada ----------------------------

    def test_response_covers_all_rules(self):
        from vigia_soc.detection import RULES
        # Toda regla de la demo debe tener playbook...
        self.assertTrue(EXPECTED_RULES <= set(resp.PLAYBOOKS),
                        f'reglas de demo sin playbook: {EXPECTED_RULES - set(resp.PLAYBOOKS)}')
        # ...y ningún playbook debe apuntar a una regla inexistente.
        self.assertTrue(set(resp.PLAYBOOKS) <= set(RULES),
                        f'playbooks de reglas inexistentes: {set(resp.PLAYBOOKS) - set(RULES)}')
        # R16/R17 son informativas (equipo conocido que vuelve/se va): sin playbook a propósito.
        self.assertNotIn('R16', resp.PLAYBOOKS)
        self.assertNotIn('R17', resp.PLAYBOOKS)

    def test_response_plan_has_steps_for_every_alert(self):
        for a in detect(self.events):
            plan = resp.build_plan(a)
            self.assertTrue(plan['contencion'], f'sin contención para {a["rule_id"]}')
            self.assertTrue(plan['seguimiento'], f'sin seguimiento para {a["rule_id"]}')
            self.assertIn('APROBACIÓN HUMANA', plan['nota'])

    def test_response_markdown_states_no_execution(self):
        md = resp.response_markdown(detect(self.events))
        self.assertIn('APROBACIÓN HUMANA', md)
        self.assertIn('no ejecuta', md)

    def test_response_export_writes_file(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / 'plan.md'
            n = resp.export_plan(detect(self.events), out)
            self.assertEqual(n, len(EXPECTED_RULES))
            self.assertTrue(out.exists())


if __name__ == '__main__':
    unittest.main()
