# SPDX-License-Identifier: Apache-2.0
"""Fase 4 — IPS por regla de firewall: APAGADO por defecto y SUPERVISADO.

VIGÍA-SOC NUNCA bloquea solo. El IPS son comandos manuales, explícitos y
reversibles:

* No hay ningún camino automático de la detección al bloqueo (apagado por
  defecto): bloquear exige invocar el comando a propósito.
* Supervisado: sin confirmación explícita solo PREVISUALIZA el comando; no
  ejecuta nada.
* Reversible: cada bloqueo aplicado queda registrado para poder deshacerlo.
* Seguro: la IP se valida (sin shell, argumentos como lista) — nada de
  inyección de comandos.

Los constructores de comandos son funciones PURAS, testeables sin privilegios.
"""
import os
import json
import tempfile
import unittest
from pathlib import Path

from vigia_soc import ips


class ComandosPuros(unittest.TestCase):
    def test_bloquear_construye_comando_de_la_plataforma(self):
        cmds = ips.comandos_bloquear('203.0.113.5')
        self.assertTrue(cmds)
        plano = ' '.join(' '.join(c) for c in cmds)
        self.assertIn('203.0.113.5', plano)
        if os.name == 'nt':
            self.assertIn('netsh', plano)
            self.assertIn('block', plano.lower())
        else:
            self.assertIn('iptables', plano)
            self.assertIn('DROP', plano)

    def test_desbloquear_es_el_inverso(self):
        plano = ' '.join(' '.join(c) for c in ips.comandos_desbloquear('203.0.113.5'))
        if os.name == 'nt':
            self.assertIn('delete', plano.lower())
        else:
            self.assertIn('-D', plano)

    def test_ip_invalida_se_rechaza(self):
        for mala in ('no-es-ip', '203.0.113.5; rm -rf /', '', '999.999.1.1'):
            with self.assertRaises(ValueError):
                ips.comandos_bloquear(mala)

    def test_sin_shell_argumentos_como_lista(self):
        # Cada comando es una lista de argumentos (no una cadena para el shell).
        for c in ips.comandos_bloquear('203.0.113.5'):
            self.assertIsInstance(c, list)


class Supervisado(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp()) / 'bloqueos.json'

    def test_sin_confirmar_no_ejecuta_nada(self):
        llamadas = []
        plan = ips.bloquear('203.0.113.5', confirmado=False,
                            ruta=self.tmp, ejecutor=lambda c: llamadas.append(c) or 0)
        self.assertFalse(plan['ejecutado'])
        self.assertEqual(llamadas, [])          # NO tocó el sistema
        self.assertTrue(plan['comandos'])       # pero muestra qué haría
        self.assertFalse(self.tmp.exists())     # no registró nada

    def test_confirmado_ejecuta_y_registra(self):
        llamadas = []
        plan = ips.bloquear('203.0.113.5', confirmado=True,
                            ruta=self.tmp, ejecutor=lambda c: llamadas.append(c) or 0)
        self.assertTrue(plan['ejecutado'])
        self.assertTrue(llamadas)               # ejecutó el comando
        registro = json.loads(self.tmp.read_text(encoding='utf-8'))
        self.assertIn('203.0.113.5', [b['ip'] for b in registro])

    def test_desbloquear_quita_del_registro(self):
        ips.bloquear('203.0.113.5', confirmado=True, ruta=self.tmp, ejecutor=lambda c: 0)
        ips.desbloquear('203.0.113.5', confirmado=True, ruta=self.tmp, ejecutor=lambda c: 0)
        registro = json.loads(self.tmp.read_text(encoding='utf-8'))
        self.assertNotIn('203.0.113.5', [b['ip'] for b in registro])

    def test_listar_devuelve_los_bloqueos_vigentes(self):
        ips.bloquear('203.0.113.5', confirmado=True, ruta=self.tmp, ejecutor=lambda c: 0)
        ips.bloquear('198.51.100.9', confirmado=True, ruta=self.tmp, ejecutor=lambda c: 0)
        vigentes = {b['ip'] for b in ips.listar(ruta=self.tmp)}
        self.assertEqual(vigentes, {'203.0.113.5', '198.51.100.9'})

    def test_fallo_del_ejecutor_no_registra(self):
        # Si el comando del firewall falla (p. ej. sin privilegios), no se marca
        # como bloqueado ni se registra.
        plan = ips.bloquear('203.0.113.5', confirmado=True, ruta=self.tmp,
                            ejecutor=lambda c: 1)   # returncode != 0
        self.assertFalse(plan['ejecutado'])
        self.assertFalse(self.tmp.exists())


if __name__ == '__main__':
    unittest.main()
