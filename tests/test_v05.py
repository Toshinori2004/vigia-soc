# SPDX-License-Identifier: Apache-2.0
"""Pruebas de la v0.5: inteligencia de amenazas (IOC, R18/R19) y persistencia
en vivo (parsers + R20 con patrón aprender-y-avisar)."""
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from vigia_soc import sensors
from vigia_soc.model import normalize
from vigia_soc.detection import detect

EICAR = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f'
AHORA = datetime.now(timezone.utc).isoformat(timespec='seconds')


class IOC(unittest.TestCase):
    def test_ip_mala_dispara_R18(self):
        ev = normalize({'timestamp': AHORA, 'kind': 'inbound_connection', 'source': 'network',
                        'host': 'PC', 'src_ip': '203.0.113.9', 'dst_port': 4444, 'details': {}})
        al = detect([ev], iocs={'ips': {'203.0.113.9'}, 'hashes': set()})
        self.assertTrue(any(a['rule_id'] == 'R18' for a in al))

    def test_hash_malo_dispara_R19(self):
        ev = normalize({'timestamp': AHORA, 'kind': 'file_change', 'source': 'fim', 'host': 'PC',
                        'file_path': '/tmp/x', 'details': {'integrity_changed': True, 'sha256': EICAR}})
        al = detect([ev], iocs={'ips': set(), 'hashes': {EICAR}})
        self.assertTrue(any(a['rule_id'] == 'R19' for a in al))

    def test_sin_coincidencia_no_alerta(self):
        ev = normalize({'timestamp': AHORA, 'kind': 'inbound_connection', 'source': 'network',
                        'host': 'PC', 'src_ip': '192.168.1.5', 'dst_port': 80, 'details': {}})
        reglas = {a['rule_id'] for a in detect([ev], iocs={'ips': {'203.0.113.9'}, 'hashes': set()})}
        self.assertNotIn('R18', reglas)


class PersistenciaParsers(unittest.TestCase):
    def test_crontab(self):
        texto = ('# comentario\nPATH=/usr/bin\n'
                 '0 3 * * * /usr/local/bin/backup.sh\n'
                 '@reboot /opt/malo/run\n')
        items = sensors.parse_crontab(texto)
        self.assertEqual(len(items), 2)
        self.assertIn('backup.sh', items[0]['comando'])

    def test_autostart(self):
        d = '[Desktop Entry]\nType=Application\nExec=/home/u/.cfg/agente --silencioso\n'
        it = sensors.parse_autostart(d, 'agente.desktop')
        self.assertEqual(it[0]['tipo'], 'arranque automático')
        self.assertIn('agente', it[0]['comando'])

    def test_windows_json(self):
        txt = ('{"Tipo":"tarea programada","Nombre":"\\\\Updater","Comando":"C:\\\\u.exe"}\n'
               '{"Tipo":"arranque automatico","Nombre":"OneDrive","Comando":"C:\\\\od.exe"}\n')
        items = sensors.parse_persistencia_json(txt)
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]['nombre'], '\\Updater')


class PersistenciaAprenderAvisar(unittest.TestCase):
    def _leer(self, ruta, items):
        with mock.patch.object(sensors, '_es_windows', return_value=False), \
             mock.patch.object(sensors, '_persistencia_linux', return_value=items):
            return sensors.leer_persistencia(ruta=str(ruta))

    def test_solo_avisa_lo_nuevo(self):
        base = [{'tipo': 'cron', 'nombre': 'cron de usuario', 'comando': '/usr/bin/legit'}]
        nuevo = base + [{'tipo': 'tarea programada', 'nombre': 'raro', 'comando': '/tmp/puerta'}]
        with tempfile.TemporaryDirectory() as d:
            ruta = Path(d) / 'persist.json'
            self.assertEqual(detect(self._leer(ruta, base)), [])          # 1) aprende, sin R20
            al = detect(self._leer(ruta, nuevo))                          # 2) aparece uno nuevo
            r20 = [a for a in al if a['rule_id'] == 'R20']
            self.assertTrue(r20, 'debe avisar de persistencia nueva')
            self.assertIn('raro', r20[0]['summary'])


if __name__ == '__main__':
    unittest.main()
