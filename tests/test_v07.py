# SPDX-License-Identifier: Apache-2.0
"""Pruebas de la v0.7: evasión, anti-forense y persistencia avanzada por PowerShell.

Reglas nuevas mapeadas a la Cyber Kill Chain:
  R25 borrado de registros de eventos (anti-forense) ·
  R26 arranque automático sospechoso (persistencia) ·
  R27 exclusión de antivirus (evasión) ·
  R28 persistencia por suscripción de eventos WMI.
Se prueba la LÓGICA de detección con eventos sintéticos (sin ejecutar PowerShell)
y que la demostración incluye las reglas nuevas.
"""
import unittest
from datetime import datetime, timezone

from vigia_soc.model import normalize, KINDS
from vigia_soc.detection import detect
from vigia_soc.demo import generate

AHORA = datetime.now(timezone.utc).isoformat(timespec='seconds')


def _ev(kind, **extras):
    base = {'timestamp': AHORA, 'kind': kind, 'source': 'windows', 'host': 'PC'}
    base.update(extras)
    return normalize(base)


def _reglas(eventos):
    return {a['rule_id'] for a in detect(eventos, iocs={'ips': set(), 'hashes': set()})}


class TiposNuevosV07(unittest.TestCase):
    def test_kinds_registrados(self):
        for k in ('log_cleared', 'autorun', 'av_exclusion', 'wmi_persistence'):
            self.assertIn(k, KINDS)
            self.assertEqual(_ev(k, details={})['kind'], k)


class R25BorradoLogs(unittest.TestCase):
    def test_log_borrado_dispara_R25(self):
        ev = _ev('log_cleared', details={'registro': 'Security', 'ev': 1102})
        self.assertIn('R25', _reglas([ev]))


class R26Arranque(unittest.TestCase):
    def test_arranque_sospechoso_dispara_R26(self):
        ev = _ev('autorun', details={'nombre': 'X', 'comando': 'powershell -enc AAAA',
                                      'ubicacion': 'HKCU\\...\\Run', 'sospechoso': True})
        self.assertIn('R26', _reglas([ev]))

    def test_arranque_no_sospechoso_no_dispara(self):
        ev = _ev('autorun', details={'nombre': 'OneDrive', 'comando': 'C:\\Program Files\\OneDrive.exe',
                                      'ubicacion': 'HKCU\\...\\Run', 'sospechoso': False})
        self.assertNotIn('R26', _reglas([ev]))


class R27Exclusion(unittest.TestCase):
    def test_exclusion_dispara_R27(self):
        ev = _ev('av_exclusion', details={'tipo': 'ruta', 'ruta': 'C:\\Users\\Public\\tmp'})
        self.assertIn('R27', _reglas([ev]))


class R28WMI(unittest.TestCase):
    def test_wmi_dispara_R28(self):
        ev = _ev('wmi_persistence', details={'nombre': 'EvilConsumer',
                                             'comando': 'powershell -nop -c IEX(...)',
                                             'clase': 'CommandLineEventConsumer'})
        self.assertIn('R28', _reglas([ev]))


class DemoIncluyeV07(unittest.TestCase):
    def test_demo_muestra_reglas_nuevas(self):
        reglas = {a['rule_id'] for a in detect(generate())}
        for r in ('R25', 'R26', 'R27', 'R28'):
            self.assertIn(r, reglas, f'la demostración debería incluir {r}')


if __name__ == '__main__':
    unittest.main()
