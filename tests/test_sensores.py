# SPDX-License-Identifier: Apache-2.0
"""Pruebas de los sensores de red/puertos y de las reglas R12–R15."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from vigia_soc import sensors
from vigia_soc.model import normalize
from vigia_soc.detection import detect

ARP_WIN = '''Interface: 192.168.1.10 --- 0x5
  Internet Address      Physical Address      Type
  192.168.1.1           a4-2b-8c-00-11-22     dynamic
  192.168.1.23          b8-27-eb-aa-bb-cc     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static'''

ARP_LIN = '''router.lan (192.168.1.1) at a4:2b:8c:00:11:22 [ether] on wlan0
? (192.168.1.44) at b8:27:eb:11:22:33 [ether] on wlan0'''

NETSTAT = '''  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:23             0.0.0.0:0              LISTENING       1200
  TCP    192.168.1.10:445       192.168.1.77:50122     ESTABLISHED     4
  TCP    127.0.0.1:8765         0.0.0.0:0              LISTENING       999
  TCP    192.168.1.10:51000     93.184.216.34:443     ESTABLISHED     700'''


def _ev(**campos):
    base = {'timestamp': '2026-12-14T10:00:00+00:00', 'host': 'PC'}
    base.update(campos)
    return normalize(base)


class ParsersArp(unittest.TestCase):
    def test_windows_y_linux(self):
        win = sensors.parse_arp(ARP_WIN)
        self.assertEqual({d['mac'] for d in win},
                         {'a4:2b:8c:00:11:22', 'b8:27:eb:aa:bb:cc'})
        lin = sensors.parse_arp(ARP_LIN)
        router = next(d for d in lin if d['ip'] == '192.168.1.1')
        self.assertEqual(router['hostname'], 'router.lan')

    def test_filtra_difusion_y_multicast(self):
        macs = {d['mac'] for d in sensors.parse_arp(ARP_WIN)}
        self.assertNotIn('ff:ff:ff:ff:ff:ff', macs)
        self.assertNotIn('01:00:5e:00:00:16', macs)


class ParsersPuertos(unittest.TestCase):
    def test_netstat_escucha_y_entrante(self):
        conns = sensors.parse_netstat(NETSTAT)
        esc, entr = sensors.clasificar_conexiones(conns)
        puertos = {p['port'] for p in esc}
        self.assertEqual(puertos, {23, 8765})
        self.assertTrue(next(p for p in esc if p['port'] == 23)['expuesto'])
        self.assertFalse(next(p for p in esc if p['port'] == 8765)['expuesto'])
        # 445 no está a la escucha en esta muestra → no hay entrante
        self.assertEqual(entr, [])

    def test_entrante_detecta_conexion_a_servicio_propio(self):
        texto = NETSTAT + '\n  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4'
        esc, entr = sensors.clasificar_conexiones(sensors.parse_netstat(texto))
        self.assertEqual(len(entr), 1)
        self.assertEqual(entr[0]['remote_ip'], '192.168.1.77')
        self.assertEqual(entr[0]['local_port'], 445)

    def test_proc_net_tcp_hex(self):
        proc = ('  sl local rem st\n'
                '  0: 0100007F:1F90 00000000:0000 0A 0 0\n'
                '  1: 0A01A8C0:01BD 4D01A8C0:C3AA 01 0 0')
        filas = sensors.parse_proc_net_tcp(proc)
        escucha = next(f for f in filas if f['state'] == 'LISTEN')
        self.assertEqual((escucha['local_ip'], escucha['local_port']), ('127.0.0.1', 8080))
        est = next(f for f in filas if f['state'] == 'ESTABLISHED')
        self.assertEqual(est['remote_ip'], '192.168.1.77')

    def test_servicio_sensible(self):
        self.assertIn('Telnet', sensors.servicio_de(23))
        self.assertEqual(sensors.servicio_de(54321), '')


class ReglasNuevas(unittest.TestCase):
    def test_R12_dispositivo_nuevo(self):
        e = _ev(kind='net_device', source='network', src_ip='192.168.1.44',
                details={'mac': 'b8:27:eb:11:22:33', 'hostname': '', 'etiqueta': '', 'nuevo': True})
        reglas = {a['rule_id'] for a in detect([e])}
        self.assertIn('R12', reglas)

    def test_R12_no_dispara_si_conocido(self):
        e = _ev(kind='net_device', source='network', src_ip='192.168.1.44',
                details={'mac': 'b8:27:eb:11:22:33', 'nuevo': False})
        self.assertNotIn('R12', {a['rule_id'] for a in detect([e])})

    def test_R13_servicio_expuesto(self):
        e = _ev(kind='port_listening', source='windows', dst_port=23,
                details={'servicio': 'Telnet (acceso remoto inseguro)', 'expuesto': True, 'nuevo': False})
        self.assertIn('R13', {a['rule_id'] for a in detect([e])})

    def test_R13_no_dispara_si_solo_local(self):
        e = _ev(kind='port_listening', source='windows', dst_port=23,
                details={'servicio': 'Telnet (acceso remoto inseguro)', 'expuesto': False, 'nuevo': False})
        self.assertNotIn('R13', {a['rule_id'] for a in detect([e])})

    def test_R14_conexion_entrante(self):
        e = _ev(kind='inbound_connection', source='windows', src_ip='192.168.1.77',
                dst_port=445, details={'servicio': 'SMB'})
        self.assertIn('R14', {a['rule_id'] for a in detect([e])})

    def test_R15_puerto_nuevo(self):
        e = _ev(kind='port_listening', source='linux', dst_port=8080,
                details={'servicio': '', 'expuesto': False, 'nuevo': True})
        self.assertIn('R15', {a['rule_id'] for a in detect([e])})


class MemoriaYFoto(unittest.TestCase):
    def test_guardar_y_cargar_conocidos(self):
        with tempfile.TemporaryDirectory() as d:
            ruta = Path(d) / 'conocida.json'
            sensors.guardar_conocidos(ruta, {'devices': {'aa:bb:cc:dd:ee:ff': 'Mi PC'}, 'ports': {22, 80}})
            datos = sensors.cargar_conocidos(ruta)
            self.assertEqual(datos['devices'], {'aa:bb:cc:dd:ee:ff': 'Mi PC'})
            self.assertEqual(datos['ports'], {22, 80})

    def test_primera_vez_aprende_sin_alertas(self):
        disp = [{'ip': '192.168.1.5', 'mac': 'aa:bb:cc:dd:ee:ff', 'hostname': 'tele'}]
        puertos = [{'port': 23, 'pid': '1', 'expuesto': True}]
        with tempfile.TemporaryDirectory() as d:
            ruta = Path(d) / 'c.json'
            with mock.patch.object(sensors, 'leer_dispositivos', return_value=disp), \
                 mock.patch.object(sensors, 'leer_conexiones', return_value=(puertos, [])):
                eventos, resumen = sensors.tomar_foto(ruta)
                # La primera vez NO marca nada como nuevo (aprende lo normal).
                self.assertFalse(any(e['details'].get('nuevo') for e in eventos))
                self.assertIn('aprend', resumen.lower())
                # Segunda foto con un dispositivo extra → ese sí es nuevo.
                disp2 = disp + [{'ip': '192.168.1.9', 'mac': '11:22:33:44:55:66', 'hostname': ''}]
                with mock.patch.object(sensors, 'leer_dispositivos', return_value=disp2), \
                     mock.patch.object(sensors, 'leer_conexiones', return_value=(puertos, [])):
                    eventos2, _ = sensors.tomar_foto(ruta)
                nuevos = [e for e in eventos2 if e['kind'] == 'net_device' and e['details'].get('nuevo')]
                self.assertEqual(len(nuevos), 1)
                self.assertEqual(nuevos[0]['details']['mac'], '11:22:33:44:55:66')


if __name__ == '__main__':
    unittest.main()
