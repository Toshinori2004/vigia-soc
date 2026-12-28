# SPDX-License-Identifier: Apache-2.0
"""Mapeo de cada regla a técnicas de MITRE ATT&CK.

El mapeo es orientativo y educativo: ubica la señal de la regla dentro del marco
ATT&CK (táctica + técnica). NO afirma que un ataque ocurrió; una alerta sigue
siendo una hipótesis que un analista debe confirmar.
"""
import unittest

from vigia_soc.detection import RULES
from vigia_soc import mitre


class Catalogo(unittest.TestCase):
    def test_toda_regla_tiene_entrada(self):
        # Cada regla R01..R29 debe estar contemplada en el mapeo (aunque sea vacía
        # para las puramente informativas), para que no quede ninguna sin revisar.
        faltan = [r for r in RULES if r not in mitre.TECNICAS]
        self.assertEqual(faltan, [], f'reglas sin mapeo ATT&CK: {faltan}')

    def test_tecnicas_devuelve_estructura(self):
        tecs = mitre.tecnicas('R25')  # Borrado de logs
        self.assertTrue(tecs, 'R25 debería mapear al menos una técnica')
        t = tecs[0]
        self.assertEqual(set(t), {'id', 'nombre', 'tactica', 'url'})
        self.assertEqual(t['id'], 'T1070.001')
        self.assertIn('attack.mitre.org', t['url'])

    def test_url_de_subtecnica(self):
        # Una subtécnica T1546.003 enlaza a /techniques/T1546/003.
        self.assertTrue(mitre.url('T1546.003').endswith('/techniques/T1546/003'))

    def test_url_de_tecnica_simple(self):
        self.assertTrue(mitre.url('T1110').endswith('/techniques/T1110'))

    def test_regla_desconocida_no_rompe(self):
        self.assertEqual(mitre.tecnicas('NO_EXISTE'), [])


class Enriquecer(unittest.TestCase):
    def test_agrega_mitre_sin_mutar_original(self):
        alerta = {'rule_id': 'R24', 'title': 'x'}
        salida = mitre.enriquecer([alerta])
        self.assertIn('mitre', salida[0])
        self.assertTrue(any(t['id'] == 'T1562.001' for t in salida[0]['mitre']))
        self.assertNotIn('mitre', alerta, 'no debe mutar la alerta de entrada')


class Cobertura(unittest.TestCase):
    def test_agrupa_tecnicas_unicas_y_tacticas(self):
        alertas = [{'rule_id': 'R07'}, {'rule_id': 'R08'}, {'rule_id': 'R25'}]
        cob = mitre.cobertura(alertas)
        ids = {t['id'] for t in cob['tecnicas']}
        # R07 y R08 comparten T1110 (fuerza bruta): debe contarse una sola vez.
        self.assertIn('T1110', ids)
        self.assertIn('T1070.001', ids)
        self.assertIn('Acceso a credenciales', cob['tacticas'])
        self.assertEqual(len([t for t in cob['tecnicas'] if t['id'] == 'T1110']), 1)


class CorreccionesHonestidad(unittest.TestCase):
    """Correcciones de mapeo señaladas por el panel de Detection Engineering:
    no sobre-afirmar la técnica cuando la señal no la respalda."""

    def test_r12_dispositivo_nuevo_sin_tecnica(self):
        # Un equipo nuevo por DHCP no es T1200 (adiciones de hardware). Vacío.
        self.assertEqual(mitre.tecnicas('R12'), [])

    def test_r15_puerto_a_la_escucha_no_es_c2(self):
        # Un puerto nuevo a la ESCUCHA no es T1571 (C2 saliente por puerto raro).
        ids = {t['id'] for t in mitre.tecnicas('R15')}
        self.assertNotIn('T1571', ids)
        self.assertIn('T1543', ids)

    def test_r06_cambios_masivos_no_afirma_cifrado(self):
        # Cambios masivos de archivos no prueban cifrado (T1486); se usa T1485.
        ids = {t['id'] for t in mitre.tecnicas('R06')}
        self.assertNotIn('T1486', ids)
        self.assertIn('T1485', ids)

    def test_r22_incluye_ofuscacion_de_comandos(self):
        ids = {t['id'] for t in mitre.tecnicas('R22')}
        self.assertIn('T1027.010', ids)

    def test_r30_inhibicion_de_recuperacion(self):
        ids = {t['id'] for t in mitre.tecnicas('R30')}
        self.assertEqual(ids, {'T1490'})


if __name__ == '__main__':
    unittest.main()
