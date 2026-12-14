# SPDX-License-Identifier: Apache-2.0
"""Avisos cuando salta una alerta, aunque el panel esté cerrado.

Dos vías, ambas sin dependencias:
- **Escritorio** (local y privado): una notificación en tu propia pantalla.
- **Webhook** (opcional, lo eliges tú): envía el aviso a una URL que tú indiques
  —por ejemplo un tema de ntfy.sh para recibirlo en el celular, o un webhook de
  Telegram/Discord/Slack—. Está **apagado** por defecto; si lo activas, el texto
  del aviso (título y resumen, que puede incluir IP/MAC) viaja a ESE servicio que
  tú escogiste. Nada se envía a ningún sitio salvo que tú pongas la URL.
"""
import json
import os
import shutil
import subprocess
import urllib.request
from pathlib import Path

SEVERIDAD_ORDEN = {'ALTA': 2, 'MEDIA': 1}
DEFECTO = {'escritorio': True, 'webhook_url': '', 'min_severidad': 'ALTA'}


def cargar_config(ruta='data/notificaciones.json'):
    """Carga la configuración de avisos; si no existe, usa valores por defecto."""
    try:
        datos = json.loads(Path(ruta).read_text(encoding='utf-8'))
        if not isinstance(datos, dict):
            return dict(DEFECTO)
        return {**DEFECTO, **datos}
    except (OSError, ValueError, TypeError):
        return dict(DEFECTO)


def supera_umbral(severidad, minimo):
    return SEVERIDAD_ORDEN.get(severidad, 0) >= SEVERIDAD_ORDEN.get(minimo, 2)


def payload_webhook(url, titulo, mensaje):
    """Arma (cuerpo, cabeceras) según el destino.

    ntfy.sh espera texto plano con la cabecera 'Title'; cualquier otro destino
    recibe JSON con 'text' y 'content' (compatible con Slack/Discord/genéricos).
    """
    if 'ntfy' in url:
        return mensaje.encode('utf-8'), {'Title': _ascii(titulo), 'Priority': 'high'}
    texto = f'{titulo}\n{mensaje}'
    return json.dumps({'text': texto, 'content': texto}, ensure_ascii=False).encode('utf-8'), \
        {'Content-Type': 'application/json'}


def enviar_webhook(url, titulo, mensaje, timeout=8):
    data, headers = payload_webhook(url, titulo, mensaje)
    req = urllib.request.Request(url, data=data, headers=headers, method='POST')
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= resp.status < 300
    except Exception:
        return False


def notificar_escritorio(titulo, mensaje):
    """Muestra una notificación en la pantalla de este equipo. Nunca falla."""
    try:
        if os.name == 'nt':
            ps = (
                'Add-Type -AssemblyName System.Windows.Forms,System.Drawing;'
                '$n=New-Object System.Windows.Forms.NotifyIcon;'
                '$n.Icon=[System.Drawing.SystemIcons]::Shield;$n.Visible=$true;'
                f'$n.ShowBalloonTip(9000,{_ps(titulo)},{_ps(mensaje)},'
                '[System.Windows.Forms.ToolTipIcon]::Warning);'
                'Start-Sleep -Seconds 10;$n.Dispose()'
            )
            subprocess.Popen(['powershell', '-NoProfile', '-WindowStyle', 'Hidden', '-Command', ps],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
        if shutil.which('notify-send'):
            subprocess.Popen(['notify-send', '-u', 'critical', titulo, mensaje],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
        if shutil.which('osascript'):
            subprocess.Popen(['osascript', '-e',
                              f'display notification {_osa(mensaje)} with title {_osa(titulo)}'],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
    except Exception:
        pass
    return False


def enviar(alerta, config):
    """Despacha un aviso por los canales activos si la alerta supera el umbral."""
    if not supera_umbral(alerta.get('severity', ''), config.get('min_severidad', 'ALTA')):
        return False
    titulo = f'VIGÍA-SOC · {alerta.get("severity", "")}: {alerta.get("title", "")}'
    mensaje = alerta.get('summary', '')
    hecho = False
    if config.get('escritorio', True):
        hecho = notificar_escritorio(titulo, mensaje) or hecho
    url = (config.get('webhook_url') or '').strip()
    if url.startswith(('http://', 'https://')):
        hecho = enviar_webhook(url, titulo, mensaje) or hecho
    return hecho


def _ascii(texto):
    return str(texto).encode('ascii', 'replace').decode('ascii')


def _ps(texto):
    return "'" + str(texto).replace("'", "''") + "'"


def _osa(texto):
    return '"' + str(texto).replace('\\', '\\\\').replace('"', '\\"') + '"'
