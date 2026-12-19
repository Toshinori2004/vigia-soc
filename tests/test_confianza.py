# SPDX-License-Identifier: Apache-2.0
"""Fase 1 — Confianza y correlación.

Cada alerta lleva un nivel de confianza (ALTA/MEDIA/BAJA) que ACOTA el «límite
honesto» de la regla sin sobre-afirmar:

  - BAJA  : la señal sola suele ser benigna (un escaneo autorizado, un invitado).
  - MEDIA : indicio razonable, sin corroborar.
  - ALTA  : varias señales se corroboran, o el contenido es inequívoco.

La confianza NO inventa certeza: sube solo con correlación real y baja con
listas de permitidos (escáneres/gestión/equipos conocidos). Así el límite se
encoge cuando hay evidencia, y se mantiene honesto cuando no la hay.
"""
import unittest
from datetime import datetime, timezone, timedelta

from vigia_soc.model import normalize
from vigia_soc.detection import detect, CONFIANZA_NIVELES

T0 = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)
SIN_IOC = {'ips': set(), 'hashes': set()}


def _t(offset_seg=0):
    return (T0 + timedelta(seconds=offset_seg)).isoformat(timespec='seconds')


def _ev(kind, source='windows', ts=None, **extras):
    base = {'timestamp': ts or _t(), 'kind': kind, 'source': source, 'host': 'PC'}
    base.update(extras)
    return normalize(base)


def _detect(eventos, allowlist=None):
    return detect(eventos, iocs=SIN_IOC, allowlist=allowlist or {})


def _por_regla(alertas, regla):
    return next((a for a in alertas if a['rule_id'] == regla), None)


def _escaneo(src='203.0.113.9', n=6, base_seg=0):
    return [_ev('port_probe', source='network', ts=_t(base_seg + i),
                src_ip=src, dst_port=1000 + i) for i in range(n)]


class ConfianzaBasica(unittest.TestCase):
    def test_toda_alerta_tiene_confianza_valida(self):
        from vigia_soc.demo import generate
        alertas = detect(generate())
        self.assertTrue(alertas)
        for a in alertas:
            self.assertIn('confianza', a, a['rule_id'])
            self.assertIn(a['confianza'], CONFIANZA_NIVELES, a['rule_id'])

    def test_niveles_son_los_esperados(self):
        self.assertEqual(set(CONFIANZA_NIVELES), {'ALTA', 'MEDIA', 'BAJA'})


class ConfianzaReglas(unittest.TestCase):
    def test_r01_escaneo_solo_es_baja(self):
        a = _por_regla(_detect(_escaneo()), 'R01')
        self.assertIsNotNone(a)
        self.assertEqual(a['confianza'], 'BAJA')

    def test_r01_corroborado_por_auth_sube_a_alta(self):
        eventos = _escaneo(src='203.0.113.9')
        eventos += [_ev('auth_failure', source='linux', ts=_t(60 + i * 10),
                        src_ip='203.0.113.9', user='root') for i in range(5)]
        a = _por_regla(_detect(eventos), 'R01')
        self.assertEqual(a['confianza'], 'ALTA')

    def test_r03_powershell_codificado_es_alta(self):
        ev = _ev('process_start', process='powershell.exe',
                 parent_process='explorer.exe', details={'encoded_command': True})
        self.assertEqual(_por_regla(_detect([ev]), 'R03')['confianza'], 'ALTA')

    def test_r03_office_sin_indicio_es_media(self):
        ev = _ev('process_start', process='powershell.exe',
                 parent_process='WINWORD.EXE')
        self.assertEqual(_por_regla(_detect([ev]), 'R03')['confianza'], 'MEDIA')

    def test_r13_expuesto_mas_r14_entrante_suben_a_alta(self):
        eventos = [
            _ev('port_listening', source='network', dst_port=3389,
                details={'servicio': 'RDP', 'expuesto': True}),
            _ev('inbound_connection', source='network', dst_port=3389,
                src_ip='203.0.113.50', details={'servicio': 'RDP'}),
        ]
        alertas = _detect(eventos)
        self.assertEqual(_por_regla(alertas, 'R13')['confianza'], 'ALTA')
        self.assertEqual(_por_regla(alertas, 'R14')['confianza'], 'ALTA')

    def test_regla_de_senal_fuerte_nace_alta(self):
        ev = _ev('persistence', details={'nuevo': True, 'tipo': 'servicio',
                                         'nombre': 'x', 'comando': 'c:\\m.exe'})
        self.assertEqual(_por_regla(_detect([ev]), 'R20')['confianza'], 'ALTA')


class ConfianzaAllowlist(unittest.TestCase):
    def test_escaner_autorizado_no_sube_con_correlacion(self):
        eventos = _escaneo(src='192.168.1.10')
        eventos += [_ev('auth_failure', source='linux', ts=_t(60 + i * 10),
                        src_ip='192.168.1.10', user='root') for i in range(5)]
        allow = {'escaneres_autorizados': ['192.168.1.10']}
        a = _por_regla(_detect(eventos, allowlist=allow), 'R01')
        self.assertEqual(a['confianza'], 'BAJA')


if __name__ == '__main__':
    unittest.main()
