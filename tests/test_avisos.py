# SPDX-License-Identifier: Apache-2.0
"""Pruebas del módulo de avisos (escritorio + webhook)."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from vigia_soc import notify

ALERTA_ALTA = {'severity': 'ALTA', 'title': 'Servicio sensible expuesto', 'summary': 'Telnet abierto'}
ALERTA_MEDIA = {'severity': 'MEDIA', 'title': 'Dispositivo nuevo', 'summary': 'MAC desconocida'}


class Configuracion(unittest.TestCase):
    def test_sin_archivo_usa_defectos(self):
        cfg = notify.cargar_config('no/existe.json')
        self.assertEqual(cfg, notify.DEFECTO)
        self.assertTrue(cfg['escritorio'])
        self.assertEqual(cfg['webhook_url'], '')

    def test_archivo_fusiona_con_defectos(self):
        with tempfile.TemporaryDirectory() as d:
            ruta = Path(d) / 'n.json'
            ruta.write_text(json.dumps({'webhook_url': 'https://ntfy.sh/casa'}), encoding='utf-8')
            cfg = notify.cargar_config(ruta)
            self.assertEqual(cfg['webhook_url'], 'https://ntfy.sh/casa')
            self.assertTrue(cfg['escritorio'])            # se conserva el defecto


class Umbral(unittest.TestCase):
    def test_umbral(self):
        self.assertTrue(notify.supera_umbral('ALTA', 'ALTA'))
        self.assertFalse(notify.supera_umbral('MEDIA', 'ALTA'))
        self.assertTrue(notify.supera_umbral('MEDIA', 'MEDIA'))


class Webhook(unittest.TestCase):
    def test_ntfy_texto_plano_con_titulo(self):
        cuerpo, headers = notify.payload_webhook('https://ntfy.sh/casa', 'Título', 'cuerpo del aviso')
        self.assertEqual(cuerpo, 'cuerpo del aviso'.encode('utf-8'))
        self.assertIn('Title', headers)

    def test_generico_es_json(self):
        cuerpo, headers = notify.payload_webhook('https://hooks.slack.com/x', 'T', 'M')
        self.assertEqual(headers['Content-Type'], 'application/json')
        datos = json.loads(cuerpo.decode('utf-8'))
        self.assertIn('T', datos['text'])


class Despacho(unittest.TestCase):
    def test_enviar_alta_usa_los_canales(self):
        cfg = {'escritorio': True, 'webhook_url': 'https://ntfy.sh/casa', 'min_severidad': 'ALTA'}
        with mock.patch.object(notify, 'notificar_escritorio', return_value=True) as esc, \
             mock.patch.object(notify, 'enviar_webhook', return_value=True) as web:
            self.assertTrue(notify.enviar(ALERTA_ALTA, cfg))
            esc.assert_called_once()
            web.assert_called_once()

    def test_media_no_avisa_si_umbral_es_alta(self):
        cfg = {'escritorio': True, 'webhook_url': '', 'min_severidad': 'ALTA'}
        with mock.patch.object(notify, 'notificar_escritorio', return_value=True) as esc:
            self.assertFalse(notify.enviar(ALERTA_MEDIA, cfg))
            esc.assert_not_called()

    def test_webhook_solo_si_url_valida(self):
        cfg = {'escritorio': False, 'webhook_url': 'no-es-url', 'min_severidad': 'ALTA'}
        with mock.patch.object(notify, 'enviar_webhook', return_value=True) as web:
            notify.enviar(ALERTA_ALTA, cfg)
            web.assert_not_called()


if __name__ == '__main__':
    unittest.main()
