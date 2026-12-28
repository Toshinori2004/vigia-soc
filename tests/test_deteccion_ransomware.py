# SPDX-License-Identifier: Apache-2.0
"""R30 — Inhibición de recuperación del sistema (precursor de ransomware).

Hallazgo del panel de Detection Engineering: con la telemetría ya existente
(línea de comandos de 4688) se puede detectar el borrado de shadow copies y la
desactivación de la recuperación, la señal más accionable ANTES del cifrado."""
import unittest
from vigia_soc.model import normalize
from vigia_soc.detection import detect


def _proc(cmdline, host='PC-CASA'):
    return normalize({'timestamp': '2026-10-20T15:00:00Z', 'source': 'windows',
                      'kind': 'process_start', 'host': host, 'process': 'cmd.exe',
                      'parent_process': 'explorer.exe', 'details': {'cmdline': cmdline}})


class R30Tests(unittest.TestCase):
    def _reglas(self, eventos):
        return {a['rule_id'] for a in detect(eventos)}

    def test_vssadmin_delete_shadows(self):
        ev = _proc('vssadmin.exe delete shadows /all /quiet')
        self.assertIn('R30', self._reglas([ev]))

    def test_wmic_shadowcopy_delete(self):
        ev = _proc('wmic shadowcopy delete')
        self.assertIn('R30', self._reglas([ev]))

    def test_wbadmin_delete_catalog(self):
        ev = _proc('wbadmin delete catalog -quiet')
        self.assertIn('R30', self._reglas([ev]))

    def test_bcdedit_desactiva_recuperacion(self):
        ev = _proc('bcdedit /set {default} recoveryenabled no')
        self.assertIn('R30', self._reglas([ev]))

    def test_proceso_normal_no_dispara(self):
        ev = _proc('notepad.exe C:\\Users\\casa\\notas.txt')
        self.assertNotIn('R30', self._reglas([ev]))

    def test_r30_es_alta_y_confianza_alta(self):
        alertas = [a for a in detect([_proc('vssadmin delete shadows /all')]) if a['rule_id'] == 'R30']
        self.assertEqual(len(alertas), 1)
        self.assertEqual(alertas[0]['severity'], 'ALTA')
        self.assertEqual(alertas[0]['confianza'], 'ALTA')
        self.assertEqual(alertas[0]['phase'], 7)


if __name__ == '__main__':
    unittest.main()
