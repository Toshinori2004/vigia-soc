# SPDX-License-Identifier: Apache-2.0
"""Fase 3 — Captura opcional de paquetes (IDS, nunca inline).

El núcleo sigue siendo CERO dependencias: la captura usa `scapy` SOLO si está
instalado y se ejecuta con privilegios. Si no, el módulo degrada con un mensaje
claro y el resto de VIGÍA-SOC funciona igual.

La transformación paquete→evento es una función PURA (sin scapy ni privilegios),
así que se puede probar en cualquier máquina: convierte observaciones de la red
en eventos `inbound_connection` que alimentan la detección por flujos (R29).
"""
import unittest
from datetime import datetime, timezone

from vigia_soc import netcapture
from vigia_soc.model import normalize
from vigia_soc.detection import detect

AHORA = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)
SIN_IOC = {'ips': set(), 'hashes': set()}


def _obs(src, dst_port, syn=True, ack=False):
    return {'src_ip': src, 'dst_ip': '10.0.0.5', 'dst_port': dst_port, 'syn': syn, 'ack': ack}


class TransformacionPura(unittest.TestCase):
    def test_syn_media_abierta_genera_inbound_connection(self):
        obs = [_obs('203.0.113.9', 20 + i) for i in range(6)]
        eventos = netcapture.eventos_desde_observaciones(obs, host='PC', ahora=AHORA)
        self.assertEqual(len(eventos), 6)
        self.assertTrue(all(e['kind'] == 'inbound_connection' for e in eventos))
        self.assertTrue(all(e['source'] in ('linux', 'windows', 'network') for e in eventos))
        self.assertEqual(eventos[0]['src_ip'], '203.0.113.9')

    def test_eventos_validos_y_detectan_escaneo_r29(self):
        obs = [_obs('203.0.113.9', 20 + i) for i in range(6)]
        eventos = [normalize(e) for e in netcapture.eventos_desde_observaciones(obs, host='PC', ahora=AHORA)]
        ids = {a['rule_id'] for a in detect(eventos, iocs=SIN_IOC, allowlist={})}
        self.assertIn('R29', ids)

    def test_ignora_respuestas_syn_ack(self):
        # SYN+ACK es la respuesta de un servicio nuestro, no un intento entrante.
        obs = [_obs('203.0.113.9', 20 + i, syn=True, ack=True) for i in range(6)]
        eventos = netcapture.eventos_desde_observaciones(obs, host='PC', ahora=AHORA)
        self.assertEqual(eventos, [])

    def test_marca_origen_captura_en_detalle(self):
        eventos = netcapture.eventos_desde_observaciones([_obs('203.0.113.9', 22)], host='PC', ahora=AHORA)
        self.assertEqual(eventos[0]['details'].get('origen'), 'captura')


class DegradacionSinScapy(unittest.TestCase):
    def test_disponible_devuelve_bool(self):
        self.assertIsInstance(netcapture.disponible(), bool)

    def test_capturar_sin_scapy_no_revienta(self):
        if netcapture.disponible():
            self.skipTest('scapy instalado; esta prueba cubre su ausencia')
        eventos, mensaje = netcapture.capturar(segundos=1, host='PC')
        self.assertEqual(eventos, [])
        self.assertIn('scapy', mensaje.lower())


if __name__ == '__main__':
    unittest.main()
