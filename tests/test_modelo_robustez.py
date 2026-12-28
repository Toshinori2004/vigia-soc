# SPDX-License-Identifier: Apache-2.0
"""Robustez de model.normalize (panel QA): determinismo del id (base de toda la
idempotencia / INSERT OR IGNORE) y que ningún dato malformado rompe el pipeline
con una excepción inesperada: o normaliza limpio, o lanza ValidationError."""
import random
import unittest

from vigia_soc.model import normalize, ValidationError

BASE = {'timestamp': '2026-10-20T15:00:00Z', 'source': 'linux',
        'kind': 'auth_failure', 'host': 'LAB', 'src_ip': '10.0.0.5', 'user': 'ana'}


class IdDeterminista(unittest.TestCase):
    def test_mismo_evento_mismo_id(self):
        self.assertEqual(normalize(dict(BASE))['id'], normalize(dict(BASE))['id'])

    def test_id_no_depende_del_orden_de_claves(self):
        a = normalize({k: BASE[k] for k in BASE})
        b = normalize({k: BASE[k] for k in reversed(list(BASE))})
        self.assertEqual(a['id'], b['id'])

    def test_eventos_distintos_ids_distintos(self):
        ids = set()
        for ip in ('10.0.0.1', '10.0.0.2', '10.0.0.3'):
            ids.add(normalize({**BASE, 'src_ip': ip})['id'])
        self.assertEqual(len(ids), 3)


class FuzzValidacion(unittest.TestCase):
    def test_basura_nunca_rompe_el_pipeline(self):
        rnd = random.Random(1234)  # semilla fija: reproducible
        kinds = ['auth_failure', 'process_start', 'net_connection', 'no_existe', '', 123]
        for _ in range(400):
            ev = {
                'timestamp': rnd.choice(['2026-10-20T15:00:00Z', 'ayer', '', 'x' * 60, None]),
                'source': rnd.choice(['linux', 'windows', 'marte', '', None]),
                'kind': rnd.choice(kinds),
                'host': rnd.choice(['LAB', 'x' * 400, '', None]),
                'dst_port': rnd.choice([80, -1, 999999, True, 'puerto']),
                'bytes_out': rnd.choice([0, -5, 10 ** 18, 'mucho']),
                'simulated': rnd.choice([True, False, 'si', 1]),
                'details': rnd.choice([{}, {'a': [1, 2]}, {'k' * 3: 'v'},
                                       {str(i): i for i in range(30)}, {'big': 'z' * 3000}]),
            }
            try:
                salida = normalize(ev)
            except ValidationError:
                continue  # rechazo esperado
            # Si normalizó, debe tener un id reproducible.
            self.assertIn('id', salida)
            self.assertEqual(salida['id'], normalize(dict(ev))['id'])


if __name__ == '__main__':
    unittest.main()
