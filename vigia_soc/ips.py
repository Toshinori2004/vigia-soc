# SPDX-License-Identifier: Apache-2.0
"""IPS por regla de firewall — APAGADO por defecto y SUPERVISADO.

VIGÍA-SOC **nunca bloquea solo**. Este módulo no se conecta a la detección: no
existe ningún camino automático de una alerta a un bloqueo. El IPS son acciones
manuales, explícitas y reversibles que la persona decide ejecutar, igual que la
contención de procesos (*human-in-the-loop*).

Garantías:

* **Apagado por defecto:** bloquear exige invocar el comando a propósito.
* **Supervisado:** sin `confirmado=True` solo se PREVISUALIZA el comando exacto;
  no se ejecuta nada.
* **Reversible:** cada bloqueo aplicado se registra (IP, etiqueta, fecha,
  plataforma) para poder deshacerlo; `desbloquear` revierte la regla.
* **Seguro:** la IP se valida con `ipaddress`; los comandos se ejecutan como
  lista de argumentos, **sin shell**. No hay forma de inyectar comandos.

Multiplataforma: `netsh advfirewall` en Windows, `iptables` en Linux. El bloqueo
real necesita privilegios de administrador; si faltan, el comando del firewall
falla y VIGÍA-SOC NO lo marca como aplicado ni lo registra.
"""
from datetime import datetime, timezone
from pathlib import Path
import ipaddress
import json
import os
import subprocess

REGISTRO_POR_DEFECTO = 'data/ips_bloqueos.json'


def _plataforma():
    return 'windows' if os.name == 'nt' else 'linux'


def _ip_valida(ip):
    """Devuelve la IP normalizada o lanza ValueError. Blinda contra inyección."""
    try:
        return str(ipaddress.ip_address((ip or '').strip()))
    except ValueError as ex:
        raise ValueError(f'IP no válida: {ip!r}') from ex


def _etiqueta(ip):
    return f'VIGIA-SOC bloqueo {ip}'


def comandos_bloquear(ip):
    """Comandos (lista de listas de argumentos) para bloquear una IP entrante."""
    ip = _ip_valida(ip)
    if _plataforma() == 'windows':
        return [['netsh', 'advfirewall', 'firewall', 'add', 'rule',
                 f'name={_etiqueta(ip)}', 'dir=in', 'action=block', f'remoteip={ip}']]
    return [['iptables', '-I', 'INPUT', '-s', ip, '-j', 'DROP']]


def comandos_desbloquear(ip):
    """Comandos para revertir el bloqueo de una IP (inverso exacto)."""
    ip = _ip_valida(ip)
    if _plataforma() == 'windows':
        return [['netsh', 'advfirewall', 'firewall', 'delete', 'rule',
                 f'name={_etiqueta(ip)}']]
    return [['iptables', '-D', 'INPUT', '-s', ip, '-j', 'DROP']]


def _run(cmd):
    """Ejecutor por defecto: corre el comando sin shell y devuelve el código."""
    try:
        return subprocess.run(cmd, shell=False, capture_output=True,
                              text=True, timeout=20).returncode
    except (OSError, subprocess.SubprocessError):
        return 1


# --- Registro de bloqueos (para poder deshacer) --------------------------------

def listar(ruta=REGISTRO_POR_DEFECTO):
    """Bloqueos vigentes aplicados por VIGÍA-SOC."""
    p = Path(ruta)
    if not p.is_file():
        return []
    try:
        datos = json.loads(p.read_text(encoding='utf-8'))
        return datos if isinstance(datos, list) else []
    except (ValueError, OSError):
        return []


def _guardar(ruta, bloqueos):
    p = Path(ruta)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(bloqueos, ensure_ascii=False, indent=2), encoding='utf-8')


# --- Acciones supervisadas -----------------------------------------------------

def bloquear(ip, confirmado=False, ruta=REGISTRO_POR_DEFECTO, ejecutor=_run):
    """Propone (y, solo si confirmado, aplica) el bloqueo de una IP entrante.

    Sin `confirmado=True` devuelve el plan sin tocar el sistema. Con él, ejecuta
    los comandos del firewall y, si todos tienen éxito, registra el bloqueo.
    """
    ip = _ip_valida(ip)
    cmds = comandos_bloquear(ip)
    if not confirmado:
        return {'ejecutado': False, 'ip': ip, 'comandos': cmds,
                'mensaje': ('Previsualización — NO se ha bloqueado nada. '
                            'Vuelve a ejecutar confirmando para aplicarlo.')}
    for c in cmds:
        if ejecutor(c) != 0:
            return {'ejecutado': False, 'ip': ip, 'comandos': cmds,
                    'mensaje': ('No se pudo aplicar el bloqueo (¿faltan privilegios '
                                'de administrador?). No se registró nada.')}
    bloqueos = [b for b in listar(ruta) if b.get('ip') != ip]
    bloqueos.append({'ip': ip, 'etiqueta': _etiqueta(ip),
                     'fecha': datetime.now(timezone.utc).isoformat(timespec='seconds'),
                     'plataforma': _plataforma()})
    _guardar(ruta, bloqueos)
    return {'ejecutado': True, 'ip': ip, 'comandos': cmds,
            'mensaje': f'IP {ip} bloqueada. Reversible con «ips-desbloquear {ip}».'}


def desbloquear(ip, confirmado=False, ruta=REGISTRO_POR_DEFECTO, ejecutor=_run):
    """Propone (y, solo si confirmado, aplica) la reversión de un bloqueo."""
    ip = _ip_valida(ip)
    cmds = comandos_desbloquear(ip)
    if not confirmado:
        return {'ejecutado': False, 'ip': ip, 'comandos': cmds,
                'mensaje': 'Previsualización — NO se ha cambiado nada.'}
    for c in cmds:
        if ejecutor(c) != 0:
            return {'ejecutado': False, 'ip': ip, 'comandos': cmds,
                    'mensaje': 'No se pudo revertir (¿faltan privilegios?).'}
    bloqueos = [b for b in listar(ruta) if b.get('ip') != ip]
    _guardar(ruta, bloqueos)
    return {'ejecutado': True, 'ip': ip, 'comandos': cmds,
            'mensaje': f'IP {ip} desbloqueada.'}
