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


NBTSTAT_WIN = '''
Interface: 192.168.1.10

        NetBIOS Remote Machine Name Table

   Name               Type         Status
   ---------------------------------------------
   DESKTOP-9A7KPLZ<00>  UNIQUE      Registered
   WORKGROUP      <00>  GROUP       Registered
   DESKTOP-9A7KPLZ<20>  UNIQUE      Registered

   MAC Address = 50-BB-B5-00-11-22
'''

NBTSTAT_ES = '''
        Tabla de nombres NetBIOS de equipo remoto

   Nombre             Tipo         Estado
   ---------------------------------------------
   LAPTOP-OFICINA <00>  ÚNICO       Registrado
   GRUPO_TRABAJO  <00>  GRUPO       Registrado
'''

NMBLOOKUP_LIN = '''Looking up status of 192.168.1.23
\tRASPBERRYPI    <00> -         M <ACTIVE>
\tWORKGROUP      <00> - <GROUP> M <ACTIVE>
'''

IPCONFIG_ES = '''
Adaptador de LAN inalámbrica Wi-Fi:

   Sufijo DNS específico para la conexión. . : lan
   Dirección IPv4. . . . . . . . . . . . . . : 192.168.1.10
   Máscara de subred . . . . . . . . . . . . : 255.255.255.0
   Puerta de enlace predeterminada . . . . . : 192.168.1.1
'''

IPCONFIG_EN = '''
   IPv4 Address. . . . . . . . . . . : 192.168.1.10
   Default Gateway . . . . . . . . . : 192.168.1.254
'''

IP_ROUTE = '''default via 192.168.1.1 dev wlan0 proto dhcp metric 600
192.168.1.0/24 dev wlan0 proto kernel scope link src 192.168.1.10'''

# Caso real de Windows en español: el IPv4 del router va en la línea de
# continuación (con sangría), debajo de la puerta de enlace IPv6.
IPCONFIG_ES_V6 = '''
Adaptador de LAN inalámbrica Wi-Fi:

   Dirección IPv4. . . . . . . . . . . . . . : 192.168.1.7
   Máscara de subred . . . . . . . . . . . . : 255.255.255.0
   Puerta de enlace predeterminada . . . . . : fe80::1%7
                                               192.168.1.1

Adaptador de Ethernet:
   Puerta de enlace predeterminada . . . . . :
'''


IPCONFIG_ALL = '''
Adaptador de Ethernet vEthernet (Hyper-V):
   Dirección física. . . . . . . . . . . . . : 00-15-5D-01-02-03
   Dirección IPv4. . . . . . . . . . . . . . : 172.20.1.1(Preferido)

Adaptador de LAN inalámbrica Wi-Fi:
   Dirección física. . . . . . . . . . . . . : 50-BB-B5-00-11-22
   DHCP habilitado . . . . . . . . . . . . . : sí
   Dirección IPv4. . . . . . . . . . . . . . : 192.168.1.7(Preferido)
   Puerta de enlace predeterminada . . . . . : 192.168.1.1
'''


class ResolucionNombres(unittest.TestCase):
    def test_mac_de_ip_elige_el_adaptador_correcto(self):
        self.assertEqual(sensors.mac_de_ip(IPCONFIG_ALL, '192.168.1.7'), '50:bb:b5:00:11:22')
        self.assertEqual(sensors.mac_de_ip(IPCONFIG_ALL, '172.20.1.1'), '00:15:5d:01:02:03')

    def test_mac_de_ip_sin_coincidencia(self):
        self.assertEqual(sensors.mac_de_ip(IPCONFIG_ALL, '10.0.0.9'), '')

    def test_oui_reconoce_router_y_tv_de_isp(self):
        from vigia_soc import oui
        self.assertIn('MitraStar', oui.fabricante('44:3b:14:00:11:22'))
        self.assertIn('Skyworth', oui.fabricante('30:f9:47:00:11:22'))

    def test_nbtstat_windows_toma_el_nombre_unique(self):
        self.assertEqual(sensors.nombre_desde_nbtstat(NBTSTAT_WIN), 'DESKTOP-9A7KPLZ')

    def test_nbtstat_ignora_el_grupo_de_trabajo(self):
        self.assertEqual(sensors.nombre_desde_nbtstat(NBTSTAT_ES), 'LAPTOP-OFICINA')

    def test_nmblookup_linux(self):
        self.assertEqual(sensors.nombre_desde_nbtstat(NMBLOOKUP_LIN), 'RASPBERRYPI')

    def test_nbtstat_sin_tabla_devuelve_vacio(self):
        self.assertEqual(sensors.nombre_desde_nbtstat('Host not found.'), '')
        self.assertEqual(sensors.nombre_desde_nbtstat(''), '')

    def test_gateway_ipconfig_espanol(self):
        self.assertEqual(sensors.gateway_desde_ipconfig(IPCONFIG_ES), '192.168.1.1')

    def test_gateway_ipconfig_ingles(self):
        self.assertEqual(sensors.gateway_desde_ipconfig(IPCONFIG_EN), '192.168.1.254')

    def test_gateway_ipconfig_ipv4_en_linea_de_continuacion(self):
        self.assertEqual(sensors.gateway_desde_ipconfig(IPCONFIG_ES_V6), '192.168.1.1')

    def test_gateway_ip_route_linux(self):
        self.assertEqual(sensors.gateway_desde_ip_route(IP_ROUTE), '192.168.1.1')

    def test_mac_desde_entero_formatea(self):
        self.assertEqual(sensors.mac_desde_entero(0x8c3bad2e1f04), '8c:3b:ad:2e:1f:04')

    def test_mac_desde_entero_aleatoria_es_vacia(self):
        # uuid.getnode() con el bit multicast = dirección inventada, no física.
        self.assertEqual(sensors.mac_desde_entero(0x010000000000), '')

    def test_host_corto_quita_dominio(self):
        self.assertEqual(sensors.host_corto('android-de-sala.lan.'), 'android-de-sala')
        self.assertEqual(sensors.host_corto('DESKTOP'), 'DESKTOP')

    def test_host_corto_rechaza_una_ip(self):
        self.assertEqual(sensors.host_corto('192.168.1.5'), '')
        self.assertEqual(sensors.host_corto(''), '')


if __name__ == '__main__':
    unittest.main()
