# SPDX-License-Identifier: Apache-2.0
"""R31 — Amenaza detectada por el antivirus (Microsoft Defender).

Hallazgo del panel de telemetría Windows: Defender/Operational 1116/1117 es la
señal de MÁS ALTA confianza disponible — un producto de seguridad independiente
identificó malware de forma positiva. VIGÍA-SOC la eleva a alerta propia (no la
deja enterrada en un log del sistema) para que el analista confirme el origen y
que la amenaza quedó contenida. No sustituye al antivirus: lo correlaciona."""
import unittest
from vigia_soc.model import normalize
from vigia_soc.detection import detect


def _amenaza(details, host='PC-CASA'):
    return normalize({'timestamp': '2026-10-20T15:00:00Z', 'source': 'windows',
                      'kind': 'threat_detected', 'host': host, 'details': details})


class R31Tests(unittest.TestCase):
    def _reglas(self, eventos):
        return {a['rule_id'] for a in detect(eventos)}

    def test_defender_detecta_amenaza(self):
        ev = _amenaza({'amenaza': 'Trojan:Win32/Emotet.A',
                       'ruta': 'C:\\Users\\casa\\Downloads\\factura.exe',
                       'accion': 'Cuarentena', 'severidad': 'Grave'})
        self.assertIn('R31', self._reglas([ev]))

    def test_amenaza_sin_accion_registrada(self):
        # Aunque Defender no reporte la acción, la detección sigue siendo alerta.
        ev = _amenaza({'amenaza': 'Behavior:Win32/Rozena'})
        self.assertIn('R31', self._reglas([ev]))

    def test_r31_es_alta_confianza_alta_fase_instalacion(self):
        alertas = [a for a in detect([_amenaza({'amenaza': 'PUA:Win32/Presenoker'})])
                   if a['rule_id'] == 'R31']
        self.assertEqual(len(alertas), 1)
        self.assertEqual(alertas[0]['severity'], 'ALTA')
        self.assertEqual(alertas[0]['confianza'], 'ALTA')
        self.assertEqual(alertas[0]['phase'], 5)

    def test_nombre_de_amenaza_en_el_resumen(self):
        alertas = [a for a in detect([_amenaza({'amenaza': 'Ransom:Win32/LockBit'})])
                   if a['rule_id'] == 'R31']
        self.assertIn('LockBit', alertas[0]['summary'])


if __name__ == '__main__':
    unittest.main()
