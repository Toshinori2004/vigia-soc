# SPDX-License-Identifier: Apache-2.0
"""Captura opcional de paquetes de red — IDS, NUNCA en línea.

VIGÍA-SOC es de CERO dependencias. Este módulo es la única pieza que puede usar
una dependencia *opcional* (`scapy`) y privilegios de administrador para observar
el tráfico TCP. Si `scapy` no está instalado o no hay privilegios, el módulo
degrada con un mensaje claro y el resto del sistema sigue funcionando igual.

Principios (coherentes con "NO BLOQUEA AUTOMÁTICO"):

* **Solo observa.** Lee los paquetes de pasada (`store=False`); nunca los
  modifica, retiene ni descarta. No es un IPS en línea: es un sensor.
* **Multiplataforma.** `scapy` captura en Linux (AF_PACKET) y en Windows (con
  Npcap). La lógica de detección es la misma que la del sensor pasivo.
* **Aporta sobre el sensor pasivo:** ve los escaneos de *media apertura*
  (SYN que nunca completan la conexión), que no aparecen en la tabla de
  conexiones del sistema. Esos SYN entrantes se convierten en eventos
  `inbound_connection` y los detecta la regla de flujos R29.

La transformación paquete→evento (`eventos_desde_observaciones`) es una función
PURA: no necesita `scapy` ni privilegios, así que se puede probar en cualquier
máquina pasándole observaciones ya extraídas.
"""
from datetime import datetime, timezone
import os
import socket


def disponible():
    """¿Está instalada la dependencia opcional `scapy`?"""
    try:
        import scapy  # noqa: F401
        return True
    except Exception:
        return False


def _fuente():
    """Origen válido del contrato, según el sistema donde se captura."""
    return 'windows' if os.name == 'nt' else 'linux'


def eventos_desde_observaciones(observaciones, host, ahora=None):
    """Convierte observaciones TCP en eventos `inbound_connection`.

    Cada observación es un dict con: src_ip, dst_ip, dst_port, syn, ack.
    Solo cuentan los SYN entrantes sin ACK (intento de conexión / media
    apertura). Un SYN+ACK es la respuesta de un servicio nuestro, no un
    intento entrante, y se ignora. Devuelve eventos SIN normalizar.
    """
    ahora = ahora or datetime.now(timezone.utc)
    marca = ahora.isoformat(timespec='seconds')
    fuente = _fuente()
    eventos = []
    for o in observaciones:
        if not o.get('syn') or o.get('ack'):
            continue
        ip = o.get('src_ip')
        if not ip:
            continue
        eventos.append({
            'timestamp': marca,
            'kind': 'inbound_connection',
            'source': fuente,
            'host': host,
            'src_ip': ip,
            'dst_port': int(o.get('dst_port') or 0),
            'details': {'origen': 'captura', 'medio': 'paquete', 'servicio': ''},
        })
    return eventos


_SIN_SCAPY = ('La captura de paquetes necesita el paquete OPCIONAL "scapy" y '
              'privilegios de administrador. Instálalo con «pip install scapy» '
              '(en Windows, además Npcap: https://npcap.com). El resto de '
              'VIGÍA-SOC funciona sin él.')


def capturar(segundos=20, limite=2000, host=None):
    """Observa el tráfico TCP durante unos segundos y devuelve eventos.

    Devuelve (eventos, mensaje). `mensaje` no vacío explica por qué no se pudo
    capturar (sin scapy, sin privilegios, error). Nunca lanza excepción por la
    ausencia de la dependencia o de privilegios: degrada con mensaje.
    Solo observa: jamás modifica ni bloquea tráfico.
    """
    host = host or socket.gethostname()
    if not disponible():
        return [], _SIN_SCAPY
    try:
        from scapy.all import sniff, TCP, IP
    except Exception as ex:
        return [], f'No se pudo cargar scapy: {ex}. {_SIN_SCAPY}'

    observaciones = []

    def _ver(pkt):
        try:
            if pkt.haslayer(TCP) and pkt.haslayer(IP):
                tcp, ip = pkt[TCP], pkt[IP]
                banderas = int(tcp.flags)
                observaciones.append({
                    'src_ip': ip.src, 'dst_ip': ip.dst, 'dst_port': int(tcp.dport),
                    'syn': bool(banderas & 0x02), 'ack': bool(banderas & 0x10),
                })
        except Exception:
            pass  # un paquete raro no debe tumbar la captura

    try:
        sniff(filter='tcp', prn=_ver, store=False,
              timeout=max(1, int(segundos)), count=max(0, int(limite)))
    except PermissionError:
        return [], ('La captura necesita privilegios de administrador: ejecútalo '
                    'como administrador (Windows) o con sudo/root (Linux).')
    except Exception as ex:
        return [], f'No se pudo capturar el tráfico: {ex}'
    return eventos_desde_observaciones(observaciones, host=host), ''
