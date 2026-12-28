# SPDX-License-Identifier: Apache-2.0
"""Informe ejecutivo en HTML autocontenido (listo para imprimir a PDF).

El informe resume el estado de seguridad para una persona que decide: totales,
severidad, confianza, fase de la Cyber Kill Chain y cobertura MITRE ATT&CK, con
el alcance honesto (una alerta es una hipótesis; VIGÍA-SOC no ejecuta acciones).
"""
import unittest

from vigia_soc import report

STATS = {
    'events': 42, 'alerts': 2, 'hosts': 1, 'simulated_events': 0,
    'phases': [{'phase': 7, 'n': 1}, {'phase': 5, 'n': 1}],
    'severities': [{'severity': 'ALTA', 'n': 1}, {'severity': 'MEDIA', 'n': 1}],
    'confianzas': [{'confianza': 'ALTA', 'n': 1}, {'confianza': 'MEDIA', 'n': 1}],
    'kinds': [{'kind': 'process_start', 'n': 10}],
}
ALERTAS = [
    {'rule_id': 'R25', 'phase': 7, 'severity': 'ALTA', 'title': 'Borrado de registros',
     'host': 'PC-01', 'timestamp': '2026-12-25T10:00:00+00:00',
     'summary': 'Se borró <script>alert(1)</script> el registro', 'recommendation': 'Revisar',
     'confianza': 'ALTA', 'simulated': False, 'evidence': []},
    {'rule_id': 'R15', 'phase': 5, 'severity': 'MEDIA', 'title': 'Puerto nuevo',
     'host': 'PC-01', 'timestamp': '2026-12-25T09:00:00+00:00',
     'summary': 'Puerto 8080 a la escucha', 'recommendation': 'Verificar programa',
     'confianza': 'MEDIA', 'simulated': False, 'evidence': []},
]


class InformeHTML(unittest.TestCase):
    def setUp(self):
        self.html = report.informe_html(STATS, ALERTAS, host='PC-01', version='0.9.0')

    def test_es_documento_html(self):
        self.assertTrue(self.html.lstrip().startswith('<!DOCTYPE html>'))
        self.assertIn('<html lang="es"', self.html)
        self.assertIn('VIGÍA-SOC', self.html)

    def test_incluye_titulo_y_host_de_alerta(self):
        self.assertIn('Borrado de registros', self.html)
        self.assertIn('PC-01', self.html)

    def test_escapa_html_malicioso_del_resumen(self):
        # El resumen puede contener texto del sistema; NUNCA debe inyectar HTML.
        self.assertNotIn('<script>alert(1)</script>', self.html)
        self.assertIn('&lt;script&gt;', self.html)

    def test_incluye_tecnica_mitre_de_la_regla(self):
        # R25 mapea a T1070.001; debe aparecer en la sección ATT&CK.
        self.assertIn('T1070.001', self.html)
        self.assertIn('attack.mitre.org', self.html)

    def test_incluye_totales(self):
        # Anclado a la tarjeta real (no a un "2" cualquiera del documento).
        self.assertIn('<div class="card-num">42</div>', self.html)   # eventos
        self.assertIn('<div class="card-num">2</div>', self.html)    # alertas
        self.assertIn('Alertas', self.html)

    def test_escapa_html_en_todos_los_campos(self):
        # No solo el resumen: título, host y recomendación también se escapan.
        alerta = {'rule_id': 'R25', 'phase': 7, 'severity': 'ALTA',
                  'title': '<script>t()</script>', 'host': '<b>h</b>',
                  'timestamp': '2026-12-25T10:00:00+00:00', 'summary': 'ok',
                  'recommendation': '<img src=x onerror=r()>', 'confianza': 'ALTA',
                  'simulated': False, 'evidence': []}
        html = report.informe_html(STATS, [alerta], host='PC-01', version='0.9.0')
        self.assertNotIn('<script>t()</script>', html)
        self.assertNotIn('<img src=x onerror=r()>', html)
        self.assertNotIn('<b>h</b>', html)
        self.assertIn('&lt;script&gt;', html)

    def test_incluye_alcance_honesto(self):
        bajo = self.html.lower()
        self.assertIn('hipótesis', bajo)
        self.assertIn('no ejecuta', bajo)

    def test_boton_imprimir_no_sale_en_pdf(self):
        # Hay un botón de imprimir y una regla @media print que lo oculta.
        self.assertIn('print()', self.html)
        self.assertIn('@media print', self.html)

    def test_sin_alertas_no_rompe(self):
        html = report.informe_html({'events': 0, 'alerts': 0, 'hosts': 0,
                                    'simulated_events': 0, 'phases': [],
                                    'severities': [], 'confianzas': [], 'kinds': []}, [])
        self.assertTrue(html.lstrip().startswith('<!DOCTYPE html>'))
        self.assertIn('Sin alertas', html)


class Exportar(unittest.TestCase):
    def test_export_informe_escribe_archivo(self):
        import tempfile, os
        with tempfile.TemporaryDirectory() as d:
            ruta = os.path.join(d, 'sub', 'informe.html')
            n = report.export_informe(STATS, ALERTAS, ruta, host='PC-01', version='0.9.0')
            self.assertEqual(n, 2)
            with open(ruta, encoding='utf-8') as f:
                self.assertIn('Borrado de registros', f.read())


if __name__ == '__main__':
    unittest.main()
