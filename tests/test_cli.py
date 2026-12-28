# SPDX-License-Identifier: Apache-2.0
"""Pruebas de la CLI y de dos defensas que estaban sin cobertura (panel QA):
la neutralización de inyección de fórmulas en el CSV y la validación de host
del servidor. También un humo de los subcomandos de «ejecución simple»."""
import csv
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from vigia_soc.__main__ import main
from vigia_soc.storage import connect, store_alerts
from vigia_soc.server import serve


class ExportCsvInjection(unittest.TestCase):
    def test_neutraliza_formula_en_celdas(self):
        """Una alerta cuyo texto empieza por =,+,-,@ debe exportarse con un
        apóstrofo delante para que Excel NO ejecute la fórmula."""
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / 'v.db'
            alerta = {'id': 'a' * 20, 'rule_id': 'R25', 'phase': 7, 'severity': 'ALTA',
                      'title': '=cmd|calc', 'host': 'PC', 'timestamp': '2026-12-25T10:00:00+00:00',
                      'summary': '+SUM(A1)', 'recommendation': '-2+3', 'confianza': 'ALTA',
                      'evidence': [], 'simulated': False}
            with closing(connect(db)) as conn:
                store_alerts(conn, [alerta])
            out = Path(d) / 'salida.csv'
            self.assertEqual(main(['--db', str(db), 'export', str(out)]), 0)
            with out.open(encoding='utf-8-sig', newline='') as f:
                fila = next(r for r in csv.DictReader(f))
            self.assertTrue(fila['title'].startswith("'="))
            self.assertTrue(fila['summary'].startswith("'+"))
            self.assertTrue(fila['recommendation'].startswith("'-"))


class ServeHostValidation(unittest.TestCase):
    def test_rechaza_host_no_local(self):
        with tempfile.TemporaryDirectory() as d:
            for host in ('8.8.8.8', 'example.com', '0.0.0.0.0'):
                with self.assertRaises(ValueError):
                    serve(Path(d) / 'v.db', host=host, port=0)


class CliHumo(unittest.TestCase):
    def test_subcomandos_basicos_devuelven_cero(self):
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / 'v.db'
            self.assertEqual(main(['--db', str(db), 'demo']), 0)
            self.assertEqual(main(['--db', str(db), 'summary']), 0)
            self.assertEqual(main(['--db', str(db), 'analyze']), 0)
            plan = Path(d) / 'plan.md'
            self.assertEqual(main(['--db', str(db), 'respond', '--out', str(plan)]), 0)
            self.assertTrue(plan.exists())
            inf = Path(d) / 'informe.html'
            self.assertEqual(main(['--db', str(db), 'informe', '--out', str(inf)]), 0)
            self.assertTrue(inf.exists())
            self.assertIn('VIGÍA-SOC', inf.read_text(encoding='utf-8'))


class SigmaCli(unittest.TestCase):
    def test_sigma_guarda_coincidencias(self):
        import json as _json
        from vigia_soc.storage import read_alerts
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / 'v.db'
            # Un evento real con vssadmin.
            jsonl = Path(d) / 'ev.jsonl'
            jsonl.write_text(_json.dumps({'timestamp': '2026-10-20T15:00:00Z', 'source': 'windows',
                'kind': 'process_start', 'host': 'PC', 'process': 'cmd.exe',
                'details': {'cmdline': 'vssadmin delete shadows /all'}}) + '\n', encoding='utf-8')
            self.assertEqual(main(['--db', str(db), 'ingest', str(jsonl)]), 0)
            reglas = Path(d) / 'reglas'
            reglas.mkdir()
            (reglas / 'vss.json').write_text(_json.dumps({
                'title': 'Vssadmin Delete Shadows', 'id': 'r1', 'level': 'high',
                'logsource': {'category': 'process_creation'},
                'detection': {'selection': {'CommandLine|contains|all': ['delete', 'shadows']},
                              'condition': 'selection'},
                'tags': ['attack.impact', 'attack.t1490']}), encoding='utf-8')
            self.assertEqual(main(['--db', str(db), 'sigma', str(reglas)]), 0)
            with closing(connect(db)) as conn:
                ruleids = {a['rule_id'] for a in read_alerts(conn)}
            self.assertIn('SG:r1', ruleids)


class ExportSiem(unittest.TestCase):
    def test_cef_ndjson_y_navegador(self):
        import json as _json
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / 'v.db'
            self.assertEqual(main(['--db', str(db), 'demo']), 0)
            cef = Path(d) / 's.cef'
            self.assertEqual(main(['--db', str(db), 'export', str(cef), '--formato', 'cef']), 0)
            self.assertTrue(cef.read_text(encoding='utf-8').startswith('CEF:0|VIGIA-SOC|'))
            nd = Path(d) / 's.ndjson'
            self.assertEqual(main(['--db', str(db), 'export', str(nd), '--formato', 'ndjson']), 0)
            primera = nd.read_text(encoding='utf-8').splitlines()[0]
            self.assertIn('mitre', _json.loads(primera))
            layer = Path(d) / 'capa.json'
            self.assertEqual(main(['--db', str(db), 'navegador', '--out', str(layer)]), 0)
            capa = _json.loads(layer.read_text(encoding='utf-8'))
            self.assertEqual(capa['domain'], 'enterprise-attack')
            self.assertTrue(capa['techniques'])


if __name__ == '__main__':
    unittest.main()
