# SPDX-License-Identifier: Apache-2.0
"""Fabricante de un dispositivo a partir de su MAC (base OUI local, offline).

El prefijo de 3 bytes de una MAC (el "OUI") lo asigna la IEEE a cada fabricante.
Se consulta primero una tabla CURADA (nombres cortos y con pista de rol para los
equipos domésticos más comunes) y, si no está, la **base OUI completa de la IEEE**
empaquetada en `oui_ieee.tsv` (~40.000 fabricantes), de modo que casi cualquier
equipo se identifica solo, sin pedir nada a internet. Si aun así no aparece,
devolvemos "Desconocido": nunca inventamos el fabricante.

Además detectamos las **MAC aleatorias** (bit "administrada localmente"): los
móviles modernos las usan por privacidad, así que una MAC así no identifica al
fabricante real y lo decimos con claridad.
"""
from pathlib import Path

# Prefijo OUI (3 bytes, minúsculas con dos puntos) -> fabricante.
OUI = {
    # Apple
    '00:1b:63': 'Apple', '00:1e:c2': 'Apple', '00:25:00': 'Apple',
    '00:0a:95': 'Apple', '3c:07:54': 'Apple', 'a4:5e:60': 'Apple',
    'f0:18:98': 'Apple', 'f8:1e:df': 'Apple', 'ac:bc:32': 'Apple',
    '68:ab:bc': 'Apple', '90:72:40': 'Apple', 'dc:2b:2a': 'Apple',
    '7c:d1:c3': 'Apple', '8c:85:90': 'Apple', 'a8:66:7f': 'Apple',
    # Samsung
    '00:16:32': 'Samsung', '00:1d:25': 'Samsung', '34:23:87': 'Samsung',
    '5c:0a:5b': 'Samsung', '78:1f:db': 'Samsung', '8c:77:12': 'Samsung',
    'bc:14:85': 'Samsung', 'e8:50:8b': 'Samsung', 'cc:07:ab': 'Samsung',
    '38:aa:3c': 'Samsung', '50:32:75': 'Samsung',
    # Xiaomi
    '28:6c:07': 'Xiaomi', '34:ce:00': 'Xiaomi', '50:8f:4c': 'Xiaomi',
    '64:09:80': 'Xiaomi', '78:11:dc': 'Xiaomi', '98:fa:e3': 'Xiaomi',
    'f0:b4:29': 'Xiaomi', '7c:49:eb': 'Xiaomi', 'fc:64:ba': 'Xiaomi',
    # Huawei
    '00:1e:10': 'Huawei', '00:25:9e': 'Huawei', '48:3c:0c': 'Huawei',
    '5c:7d:5e': 'Huawei', '70:72:3c': 'Huawei', '80:fb:06': 'Huawei',
    'ac:e2:15': 'Huawei', '00:e0:fc': 'Huawei', '04:bd:70': 'Huawei',
    # TP-Link
    '00:27:19': 'TP-Link', '14:cc:20': 'TP-Link', '50:c7:bf': 'TP-Link',
    '60:e3:27': 'TP-Link', 'a4:2b:b0': 'TP-Link', 'ac:84:c6': 'TP-Link',
    'b0:48:7a': 'TP-Link', 'c0:06:c3': 'TP-Link', 'e8:de:27': 'TP-Link',
    'f4:f2:6d': 'TP-Link', '50:d4:f7': 'TP-Link',
    # Intel
    '00:1b:21': 'Intel', '00:21:6a': 'Intel', '3c:a9:f4': 'Intel',
    '7c:5c:f8': 'Intel', 'a0:88:b4': 'Intel', 'ac:7b:a1': 'Intel',
    'e4:a7:a0': 'Intel', '00:13:02': 'Intel', '34:13:e8': 'Intel',
    '94:65:9c': 'Intel', '50:eb:71': 'Intel',
    # Routers / red
    '00:14:6c': 'Netgear', '20:4e:7f': 'Netgear', '2c:30:33': 'Netgear',
    'a0:40:a0': 'Netgear', 'c0:3f:0e': 'Netgear',
    '00:1b:11': 'D-Link', '1c:bd:b9': 'D-Link', '28:10:7b': 'D-Link',
    '90:94:e4': 'D-Link', 'c8:be:19': 'D-Link',
    '00:15:6d': 'Ubiquiti', '04:18:d6': 'Ubiquiti', '24:a4:3c': 'Ubiquiti',
    '68:72:51': 'Ubiquiti', '78:8a:20': 'Ubiquiti', 'b4:fb:e4': 'Ubiquiti',
    'dc:9f:db': 'Ubiquiti', 'fc:ec:da': 'Ubiquiti',
    '00:40:96': 'Cisco', '00:1a:a1': 'Cisco', '00:0c:85': 'Cisco',
    '58:bc:27': 'Cisco',
    # Amazon (Echo, Fire)
    '0c:47:c9': 'Amazon', '44:65:0d': 'Amazon', '50:dc:e7': 'Amazon',
    '68:37:e9': 'Amazon', '74:c2:46': 'Amazon', 'a0:02:dc': 'Amazon',
    'fc:a1:83': 'Amazon', 'f0:81:73': 'Amazon', '68:54:fd': 'Amazon',
    # Google / Nest
    '00:1a:11': 'Google', '54:60:09': 'Google', '6c:ad:f8': 'Google',
    '64:16:66': 'Google', '18:b4:30': 'Google Nest', 'f4:f5:d8': 'Google',
    'f4:f5:e8': 'Google', 'cc:f4:11': 'Google', '3c:5a:b4': 'Google',
    'da:a1:19': 'Google',
    # Consolas
    '00:09:bf': 'Nintendo', '00:17:ab': 'Nintendo', '0c:fe:45': 'Nintendo',
    '34:af:2c': 'Nintendo', '58:bd:a3': 'Nintendo', '98:b6:e9': 'Nintendo',
    'e8:4e:ce': 'Nintendo', '00:d9:d1': 'Nintendo',
    '00:13:a9': 'Sony', '00:1d:ba': 'Sony', '54:42:49': 'Sony',
    'fc:0f:e6': 'Sony (PlayStation)', 'bc:60:a7': 'Sony',
    'f8:46:1c': 'Sony (PlayStation)',
    # Microsoft (Xbox, Surface, Hyper-V)
    '00:15:5d': 'Microsoft (Hyper-V)', '00:50:f2': 'Microsoft',
    '28:18:78': 'Microsoft', '7c:1e:52': 'Microsoft', '98:5f:d3': 'Microsoft (Xbox)',
    '00:17:fa': 'Microsoft', '58:82:a8': 'Microsoft',
    # PCs
    '00:14:22': 'Dell', '18:03:73': 'Dell', 'b8:ac:6f': 'Dell',
    'f8:bc:12': 'Dell', '00:21:9b': 'Dell', 'd4:be:d9': 'Dell',
    '00:1b:78': 'HP', '3c:d9:2b': 'HP', '70:5a:0f': 'HP',
    '9c:b6:54': 'HP', 'a0:48:1c': 'HP', '00:21:5a': 'HP',
    '00:1c:62': 'LG', '00:1e:75': 'LG', '10:68:3f': 'LG',
    '2c:54:cf': 'LG', 'a8:16:b2': 'LG',
    # IoT (chips Espressif ESP8266/ESP32, muy comunes en domótica)
    '24:0a:c4': 'Espressif (IoT)', '24:62:ab': 'Espressif (IoT)',
    '30:ae:a4': 'Espressif (IoT)', '3c:71:bf': 'Espressif (IoT)',
    '7c:9e:bd': 'Espressif (IoT)', '84:f3:eb': 'Espressif (IoT)',
    'a0:20:a6': 'Espressif (IoT)', 'b4:e6:2d': 'Espressif (IoT)',
    'bc:dd:c2': 'Espressif (IoT)', 'cc:50:e3': 'Espressif (IoT)',
    'd8:a0:1d': 'Espressif (IoT)', 'ec:fa:bc': 'Espressif (IoT)',
    # Raspberry Pi
    'b8:27:eb': 'Raspberry Pi', 'dc:a6:32': 'Raspberry Pi',
    'e4:5f:01': 'Raspberry Pi', '28:cd:c1': 'Raspberry Pi',
    # Máquinas virtuales (útil para reconocer un laboratorio)
    '00:50:56': 'VMware', '00:0c:29': 'VMware', '00:05:69': 'VMware',
    '08:00:27': 'VirtualBox', '52:54:00': 'QEMU/KVM',
    # Realtek (tarjetas de red genéricas)
    '00:e0:4c': 'Realtek',
    # Equipos frecuentes en hogares de Perú (routers de ISP, TVs, Wi-Fi integrado)
    '44:3b:14': 'MitraStar (router)',
    '30:f9:47': 'Skyworth (TV)',
    '50:bb:b5': 'AzureWave (Wi-Fi)',
}


_IEEE = None   # base IEEE completa, cargada de forma perezosa en el primer uso


def _cargar_ieee():
    """Carga (una vez) la base OUI completa de la IEEE desde oui_ieee.tsv."""
    global _IEEE
    if _IEEE is None:
        _IEEE = {}
        try:
            with Path(__file__).with_name('oui_ieee.tsv').open(encoding='utf-8') as fh:
                for linea in fh:
                    pref, _, nombre = linea.rstrip('\n').partition('\t')
                    if len(pref) == 6 and nombre:
                        _IEEE[pref] = nombre
        except OSError:
            pass   # sin el fichero seguimos solo con la tabla curada
    return _IEEE


def fabricante(mac):
    """Devuelve el fabricante probable de una MAC, o un texto honesto si no se
    puede saber. Nunca inventa: desconocido -> 'Desconocido'."""
    mac = (mac or '').strip().lower().replace('-', ':')
    partes = mac.split(':')
    if len(partes) < 3 or not all(len(p) == 2 for p in partes[:3]):
        return ''
    # Bit "administrada localmente" (segundo bit menos significativo del 1er byte):
    # las MAC aleatorias de privacidad lo tienen a 1 y no identifican al fabricante.
    try:
        primer_byte = int(partes[0], 16)
    except ValueError:
        return ''
    prefijo = ':'.join(partes[:3])
    if prefijo in OUI:                       # tabla curada: nombre corto con rol
        return OUI[prefijo]
    ieee = _cargar_ieee().get(''.join(partes[:3]))
    if ieee:                                 # base IEEE completa (offline)
        return ieee
    if primer_byte & 0x02:
        return 'MAC aleatoria (privacidad del dispositivo)'
    return 'Desconocido'
