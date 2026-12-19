# SPDX-License-Identifier: Apache-2.0
"""Pruebas de la v0.4: fabricante (OUI), presencia (reconexión/desconexión) y
accesos en vivo (parsers de auth.log y del registro de Seguridad de Windows)."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from vigia_soc import oui, sensors
from vigia_soc.detection import detect


class Fabricante(unittest.TestCase):
    def test_prefijo_conocido(self):
        self.assertEqual(oui.fabricante('b8:27:eb:11:22:33'), 'Raspberry Pi')
        self.assertEqual(oui.fabricante('00-50-56-aa-bb-cc'), 'VMware')  # con guiones

    def test_mac_aleatoria_privacidad(self):
        # Segundo nibble del primer byte con el bit 0x02 => administrada localmente.
        self.assertIn('aleatoria', oui.fabricante('a2:00:11:22:33:44').lower())

    def test_desconocido_y_basura(self):
        # Un OUI global SIN asignar en la IEEE sigue siendo desconocido.
        self.assertEqual(oui.fabricante('fc:ff:ff:11:22:33'), 'Desconocido')
        self.assertEqual(oui.fabricante('xx'), '')

    def test_base_ieee_completa(self):
        # Un fabricante que NO está en la tabla curada se resuelve por la base
        # IEEE completa empaquetada (cobertura tipo WiFi Guard).
        self.assertIn('Cisco', oui.fabricante('00:00:0c:ab:cd:ef'))
        self.assertIn('Skyworth', oui.fabricante('30:f9:47:de:ad:01'))


class AuthLogLinux(unittest.TestCase):
    TEXTO = (
        'Dec 14 16:40:01 host sshd[111]: Failed password for invalid user admin from 192.0.2.5 port 22 ssh2\n'
        'Dec 14 16:40:03 host sshd[111]: Failed password for root from 192.0.2.5 port 22 ssh2\n'
        'Dec 14 16:41:00 host sshd[112]: Accepted password for ester from 192.0.2.5 port 22 ssh2\n'
        'Dec 14 16:41:10 host CRON[9]: pam_unix(cron:session): session opened\n'
    )

    def test_extrae_fallos_y_exito(self):
        ev = sensors.parse_auth_log(self.TEXTO, anio=2026)
        self.assertEqual(len(ev), 3)
        self.assertEqual(ev[0]['kind'], 'auth_failure')
        self.assertEqual(ev[0]['user'], 'admin')
        self.assertEqual(ev[0]['src_ip'], '192.0.2.5')
        self.assertEqual(ev[2]['kind'], 'auth_success')
        self.assertEqual(ev[2]['user'], 'ester')
        self.assertTrue(ev[0]['timestamp'].startswith('2026-12-14T16:40:01'))


class WinEventAccesos(unittest.TestCase):
    def test_4625_falla_4624_red_ok(self):
        lineas = (
            '{"Id":4625,"Time":"2026-12-14T16:40:01.0+00:00","Ip":"192.0.2.9","User":"admin","Type":"3"}\n'
            '{"Id":4624,"Time":"2026-12-14T16:41:00.0+00:00","Ip":"192.0.2.9","User":"ester","Type":"3"}\n'
            '{"Id":4624,"Time":"2026-12-14T16:42:00.0+00:00","Ip":"192.0.2.9","User":"svc","Type":"2"}\n'   # local, se ignora
            '{"Id":4624,"Time":"2026-12-14T16:43:00.0+00:00","Ip":"127.0.0.1","User":"x","Type":"3"}\n'      # loopback, se ignora
        )
        ev = sensors.parse_winevent_accesos(lineas)
        self.assertEqual([e['kind'] for e in ev], ['auth_failure', 'auth_success'])
        self.assertEqual(ev[0]['src_ip'], '192.0.2.9')


class FuerzaBrutaEnVivo(unittest.TestCase):
    def test_auth_log_dispara_R07_R08(self):
        text = '\n'.join(
            f'Dec 14 16:4{i}:0{i} host sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2'
            for i in range(6))
        text += '\nDec 14 16:46:00 host sshd[1]: Accepted password for root from 203.0.113.9 port 22 ssh2'
        ev = sensors._norm_accesos(sensors.parse_auth_log(text, anio=2026), 'linux', 'PC')
        reglas = {a['rule_id'] for a in detect(ev)}
        self.assertIn('R07', reglas)   # fuerza bruta
        self.assertIn('R08', reglas)   # acceso correcto tras los fallos


class Presencia(unittest.TestCase):
    def _foto(self, ruta, dispositivos):
        with mock.patch.object(sensors, 'leer_dispositivos', return_value=dispositivos), \
             mock.patch.object(sensors, 'leer_conexiones', return_value=([], [])), \
             mock.patch.object(sensors, 'leer_accesos', return_value=[]):
            ev, _ = sensors.tomar_foto(ruta_conocidos=str(ruta), barrido=False)
        return ev

    def test_desconexion_y_reconexion(self):
        A = {'ip': '192.168.1.10', 'mac': 'b8:27:eb:aa:bb:cc', 'hostname': 'pi'}
        with tempfile.TemporaryDirectory() as d:
            ruta = Path(d) / 'red.json'
            self._foto(ruta, [A])                 # 1) primera vez: aprende, sin alertas
            self.assertEqual(detect(self._foto(ruta, [A])), [])   # 2) presente: nada

            ev_fuera = self._foto(ruta, [])        # 3) A desaparece -> desconectado
            al = detect(ev_fuera)
            self.assertTrue(any(a['rule_id'] == 'R17' for a in al), 'debe avisar desconexión')

            ev_vuelve = self._foto(ruta, [A])      # 4) A vuelve -> reconectado
            al = detect(ev_vuelve)
            self.assertTrue(any(a['rule_id'] == 'R16' for a in al), 'debe avisar reconexión')
            # Y el fabricante viajó en el evento del dispositivo.
            disp = [e for e in ev_vuelve if e['kind'] == 'net_device']
            self.assertEqual(disp[0]['details']['fabricante'], 'Raspberry Pi')


if __name__ == '__main__':
    unittest.main()
