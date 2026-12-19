# SPDX-License-Identifier: Apache-2.0
"""Fase 2 — Sensor pasivo de red por flujos (NIDS honesto, sin capturar paquetes).

Trabaja sobre los eventos que el sensor pasivo ya produce (tabla de conexiones
del sistema), acumulados en el tiempo por el modo de vigilancia continua.

R29 — Escaneo de puertos ENTRANTE: un mismo origen externo toca ≥6 puertos
distintos de TU equipo en 5 minutos. Es un patrón de reconocimiento contra el
host, distinto de R14 (una sola conexión entrante). Multiplataforma.
"""
import unittest
from datetime import datetime, timezone, timedelta

from vigia_soc.model import normalize
from vigia_soc.detection import detect

T0 = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)
SIN_IOC = {'ips': set(), 'hashes': set()}


def _t(seg=0):
    return (T0 + timedelta(seconds=seg)).isoformat(timespec='seconds')


def _entrante(src, port, seg=0, host='PC'):
    return normalize({'timestamp': _t(seg), 'kind': 'inbound_connection',
                      'source': 'linux', 'host': host, 'src_ip': src,
                      'dst_port': port, 'details': {'servicio': ''}})


def _detect(eventos, allowlist=None):
    return detect(eventos, iocs=SIN_IOC, allowlist=allowlist or {})


def _por_regla(alertas, regla):
    return next((a for a in alertas if a['rule_id'] == regla), None)


class EscaneoEntrante(unittest.TestCase):
    def test_r29_dispara_con_seis_puertos(self):
        eventos = [_entrante('203.0.113.7', 20 + i, seg=i * 10) for i in range(6)]
        a = _por_regla(_detect(eventos), 'R29')
        self.assertIsNotNone(a, 'R29 debería dispararse con 6 puertos distintos')
        self.assertEqual(a['phase'], 1)

    def test_r29_no_dispara_con_cinco_puertos(self):
        eventos = [_entrante('203.0.113.7', 20 + i, seg=i * 10) for i in range(5)]
        self.assertIsNone(_por_regla(_detect(eventos), 'R29'))

    def test_r29_requiere_mismo_origen(self):
        # Seis puertos, pero cada uno desde un origen distinto: NO es un escaneo.
        eventos = [_entrante(f'203.0.113.{i}', 20 + i, seg=i * 10) for i in range(6)]
        self.assertIsNone(_por_regla(_detect(eventos), 'R29'))

    def test_r29_confianza_media_sola(self):
        eventos = [_entrante('203.0.113.7', 20 + i, seg=i * 10) for i in range(6)]
        self.assertEqual(_por_regla(_detect(eventos), 'R29')['confianza'], 'MEDIA')

    def test_r29_sube_a_alta_con_corroboracion(self):
        eventos = [_entrante('203.0.113.7', 20 + i, seg=i * 10) for i in range(6)]
        eventos.append(normalize({'timestamp': _t(120), 'kind': 'persistence',
                                  'source': 'linux', 'host': 'PC',
                                  'details': {'nuevo': True, 'tipo': 'cron',
                                              'nombre': 'x', 'comando': '/tmp/m'}}))
        self.assertEqual(_por_regla(_detect(eventos), 'R29')['confianza'], 'ALTA')

    def test_r29_allowlist_escaner_se_queda_baja(self):
        eventos = [_entrante('192.168.1.10', 20 + i, seg=i * 10) for i in range(6)]
        eventos.append(normalize({'timestamp': _t(120), 'kind': 'persistence',
                                  'source': 'linux', 'host': 'PC',
                                  'details': {'nuevo': True, 'tipo': 'cron',
                                              'nombre': 'x', 'comando': '/tmp/m'}}))
        allow = {'escaneres_autorizados': ['192.168.1.10']}
        self.assertEqual(_por_regla(_detect(eventos, allowlist=allow), 'R29')['confianza'], 'BAJA')

    def test_r29_corrobora_servicio_expuesto(self):
        eventos = [_entrante('203.0.113.7', 20 + i, seg=i * 10) for i in range(6)]
        eventos.append(normalize({'timestamp': _t(60), 'kind': 'port_listening',
                                  'source': 'linux', 'host': 'PC', 'dst_port': 3389,
                                  'details': {'servicio': 'RDP', 'expuesto': True}}))
        alertas = _detect(eventos)
        self.assertEqual(_por_regla(alertas, 'R13')['confianza'], 'ALTA')


class DemoFase2(unittest.TestCase):
    def test_demo_incluye_r29(self):
        from vigia_soc.demo import generate
        self.assertIn('R29', {a['rule_id'] for a in detect(generate())})


if __name__ == '__main__':
    unittest.main()
