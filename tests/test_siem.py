# SPDX-License-Identifier: Apache-2.0
"""Interoperabilidad SIEM (hallazgo del panel de Detection Engineering):
exportación a CEF (ArcSight/Splunk/QRadar), NDJSON enriquecido con ATT&CK y una
capa para el MITRE ATT&CK Navigator. Todo con biblioteca estándar (cero deps)."""
import json
import unittest

from vigia_soc import siem

ALERTAS = [
    {'rule_id': 'R30', 'phase': 7, 'severity': 'ALTA', 'title': 'Inhibición de recuperación',
     'host': 'PC-01', 'timestamp': '2026-12-25T10:00:00+00:00',
     'summary': 'vssadmin delete shadows | ruta=c:\\x', 'recommendation': 'Aislar',
     'confianza': 'ALTA', 'simulated': False, 'evidence': ['a1', 'a2']},
    {'rule_id': 'R07', 'phase': 4, 'severity': 'MEDIA', 'title': 'Fuerza bruta',
     'host': 'PC-02', 'timestamp': '2026-12-25T09:00:00+00:00',
     'summary': 'cinco fallos', 'recommendation': 'Revisar',
     'confianza': 'MEDIA', 'simulated': False, 'evidence': ['b1']},
]


class CEF(unittest.TestCase):
    def test_cabecera_cef(self):
        out = siem.to_cef(ALERTAS, version='0.9.0')
        lineas = out.strip().splitlines()
        self.assertEqual(len(lineas), 2)
        self.assertTrue(lineas[0].startswith('CEF:0|VIGIA-SOC|VIGIA-SOC|0.9.0|R30|'))

    def test_severidad_mapeada(self):
        alta = siem.to_cef([ALERTAS[0]]).splitlines()[0]
        media = siem.to_cef([ALERTAS[1]]).splitlines()[0]
        # CEF severity 0-10: ALTA alto, MEDIA medio.
        self.assertIn('|9|', alta)
        self.assertIn('|5|', media)

    def test_escapa_pipe_y_igual_en_extension(self):
        linea = siem.to_cef([ALERTAS[0]]).splitlines()[0]
        # El resumen trae '|' y '=' y '\\'; en la extensión deben ir escapados.
        self.assertIn('\\|', linea)
        self.assertIn('\\=', linea)
        self.assertNotIn('\n', linea)

    def test_incluye_tecnica_mitre(self):
        linea = siem.to_cef([ALERTAS[0]]).splitlines()[0]
        self.assertIn('T1490', linea)


class NDJSON(unittest.TestCase):
    def test_una_linea_json_por_alerta_con_mitre(self):
        out = siem.to_ndjson(ALERTAS)
        lineas = out.strip().splitlines()
        self.assertEqual(len(lineas), 2)
        obj = json.loads(lineas[0])
        self.assertEqual(obj['rule_id'], 'R30')
        self.assertIn('mitre', obj)
        self.assertTrue(any(t['id'] == 'T1490' for t in obj['mitre']))


class NavigatorLayer(unittest.TestCase):
    def test_capa_valida(self):
        capa = siem.navigator_layer(ALERTAS, nombre='Prueba')
        self.assertEqual(capa['domain'], 'enterprise-attack')
        self.assertEqual(capa['name'], 'Prueba')
        self.assertIn('versions', capa)
        ids = {t['techniqueID']: t for t in capa['techniques']}
        self.assertIn('T1490', ids)
        self.assertGreaterEqual(ids['T1490']['score'], 1)
        self.assertIn('R30', ids['T1490']['comment'])

    def test_serializable_a_json(self):
        capa = siem.navigator_layer(ALERTAS)
        json.dumps(capa)  # no debe lanzar


if __name__ == '__main__':
    unittest.main()
