# SPDX-License-Identifier: Apache-2.0
"""Pruebas de la contención manual (finalizar proceso) con un proceso canario.

El "canario" es un proceso hijo inofensivo (Python durmiendo) que se crea solo
para la prueba y se finaliza con la MISMA función que usa el panel. Así se
verifica el kill de punta a punta sin tocar procesos reales del equipo.
"""
import os
import subprocess
import sys
import time
import unittest

from vigia_soc.actions import terminate_pid


class ContencionTests(unittest.TestCase):
    def _canario(self):
        # Proceso canario: duerme y no hace nada; marca en argv para identificarlo.
        return subprocess.Popen([sys.executable, '-c',
                                 'import time;time.sleep(60)  # VIGIA-CANARIO'])

    def test_finaliza_proceso_canario(self):
        p = self._canario()
        try:
            self.assertIsNone(p.poll(), 'el canario debería estar vivo antes del kill')
            ok, msg = terminate_pid(p.pid)
            self.assertTrue(ok, f'el kill debería tener éxito: {msg}')
            for _ in range(50):           # espera hasta ~5 s a que el SO lo retire
                if p.poll() is not None:
                    break
                time.sleep(0.1)
            self.assertIsNotNone(p.poll(), 'el canario debería estar terminado')
        finally:
            if p.poll() is None:
                p.kill()

    def test_rechaza_pid_protegido(self):
        ok, _ = terminate_pid(4)                 # PID de sistema
        self.assertFalse(ok)
        ok_self, _ = terminate_pid(os.getpid())  # el propio proceso
        self.assertFalse(ok_self)

    def test_rechaza_pid_invalido(self):
        self.assertFalse(terminate_pid('no-es-pid')[0])
        self.assertFalse(terminate_pid(None)[0])


if __name__ == '__main__':
    unittest.main()
