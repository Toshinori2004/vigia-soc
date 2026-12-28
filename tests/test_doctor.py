# SPDX-License-Identifier: Apache-2.0
"""Autodiagnóstico: comprueba que el equipo puede ejecutar VIGÍA-SOC.

Hace la «ejecución simple» a prueba de fallos: revisa Python, permisos de la
carpeta de datos, que la base de datos abre, que el puerto del panel está libre
y las dependencias opcionales. Nunca cambia nada del sistema: solo mira.
"""
import socket
import tempfile
import unittest

from vigia_soc import doctor

ESTADOS = {'OK', 'AVISO', 'ERROR'}


class Diagnostico(unittest.TestCase):
    def test_estructura_de_cada_chequeo(self):
        res = doctor.diagnosticos()
        self.assertTrue(res)
        for r in res:
            self.assertEqual(set(r), {'nombre', 'estado', 'detalle'})
            self.assertIn(r['estado'], ESTADOS)

    def test_incluye_chequeo_de_python_ok(self):
        res = doctor.diagnosticos()
        py = next((r for r in res if r['nombre'] == 'Python'), None)
        self.assertIsNotNone(py)
        self.assertEqual(py['estado'], 'OK')  # la suite corre en >=3.10

    def test_puerto_ocupado_se_reporta(self):
        # Ocupamos un puerto y pedimos que lo revise: debe avisar, no romper.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(('127.0.0.1', 0))
            s.listen(1)
            puerto = s.getsockname()[1]
            res = doctor.diagnosticos(port=puerto)
            chequeo = next(r for r in res if r['nombre'].startswith('Puerto'))
            self.assertEqual(chequeo['estado'], 'AVISO')

    def test_puerto_libre_ok(self):
        # Un puerto efímero libre: OK.
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(('127.0.0.1', 0))
        libre = s.getsockname()[1]
        s.close()
        res = doctor.diagnosticos(port=libre)
        chequeo = next(r for r in res if r['nombre'].startswith('Puerto'))
        self.assertEqual(chequeo['estado'], 'OK')

    def test_base_de_datos_abrible_ok(self):
        with tempfile.TemporaryDirectory() as d:
            res = doctor.diagnosticos(db_path=f'{d}/vigia.db')
            bd = next(r for r in res if r['nombre'].startswith('Base de datos'))
            self.assertEqual(bd['estado'], 'OK')

    def test_todo_ok_sin_errores(self):
        # Sin ERROR, todo_ok es True (puede haber AVISO por dependencias opcionales).
        res = [{'nombre': 'a', 'estado': 'OK', 'detalle': ''},
               {'nombre': 'b', 'estado': 'AVISO', 'detalle': ''}]
        self.assertTrue(doctor.todo_ok(res))
        res.append({'nombre': 'c', 'estado': 'ERROR', 'detalle': ''})
        self.assertFalse(doctor.todo_ok(res))

    def test_informe_texto_es_cadena(self):
        txt = doctor.informe_texto(doctor.diagnosticos())
        self.assertIsInstance(txt, str)
        self.assertIn('VIGÍA-SOC', txt)


if __name__ == '__main__':
    unittest.main()
