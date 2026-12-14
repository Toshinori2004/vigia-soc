# SPDX-License-Identifier: Apache-2.0
"""Reglas explicables. Las alertas son hipótesis, NO atribuciones de ataque."""
from collections import defaultdict
from datetime import timedelta
from hashlib import sha256
import json
from .model import parse_time
from . import ioc as _ioc

PHASES = ('Reconocimiento', 'Armamento', 'Entrega', 'Explotación',
          'Instalación', 'Comando y control', 'Acciones sobre objetivos')
RULES = {
 'R01': (1, 'MEDIA', 'Reconocimiento: múltiples puertos', 'Revisar firewall, origen, propósito del escaneo y alcance autorizado.'),
 'R02': (3, 'MEDIA', 'Adjunto potencialmente peligroso', 'Verificar remitente, análisis estático y sandbox aislada; no abrir el adjunto.'),
 'R03': (4, 'ALTA', 'Cadena de procesos sospechosa', 'Inspeccionar árbol de procesos, firma y telemetría; no asumir explotación.'),
 'R04': (5, 'ALTA', 'Cambio en persistencia', 'Validar cambio autorizado de tarea programada o cron.'),
 'R05': (6, 'ALTA', 'Periodicidad compatible con beaconing', 'Contrastar proxy, DNS y proceso responsable; periodicidad no demuestra C2.'),
 'R06': (7, 'ALTA', 'Cambios masivos en archivos', 'Investigar proceso responsable, copias de respaldo y acciones administrativas.'),
 'R07': (4, 'MEDIA', 'Fallos reiterados de autenticación', 'Analizar identidad, origen, ventana temporal y política de bloqueo.'),
 'R08': (4, 'ALTA', 'Autenticación correcta tras múltiples fallos', 'Verificar MFA, origen y legitimidad del acceso antes de concluir compromiso.'),
 'R09': (5, 'ALTA', 'Cambio de integridad SHA-256', 'Correlacionar con control de cambios y auditoría; el hash no atribuye autor.'),
 'R10': (7, 'MEDIA', 'Transferencia saliente de alto volumen', 'Comparar con línea base y destino; el tamaño aislado no demuestra exfiltración.'),
 'R11': (2, 'MEDIA', 'Artefacto codificado con indicio de ejecución', 'Analizar en entorno aislado; la decodificación estática no confirma malware ni ejecución. Correlacionar con el origen del artefacto.'),
 'R12': (1, 'MEDIA', 'Dispositivo nuevo o desconocido en tu red', 'Identificar el equipo por su IP/MAC; si no es tuyo, cambiar la clave del WiFi y bloquearlo en el router.'),
 'R13': (6, 'ALTA', 'Servicio sensible expuesto a tu red', 'Cerrar o restringir el servicio si no lo usas; limitarlo a este equipo (localhost) o protegerlo con el firewall.'),
 'R14': (7, 'ALTA', 'Alguien conectado a un puerto de tu equipo', 'Confirmar si la conexión es tuya; si no, cerrar el servicio y revisar el programa que la atiende.'),
 'R15': (5, 'MEDIA', 'Puerto nuevo a la escucha en tu equipo', 'Verificar qué programa abrió el puerto; si es desconocido, investigar el proceso responsable.'),
 'R16': (1, 'MEDIA', 'Un dispositivo conocido se reconectó a tu red', 'Confirmar que el equipo que volvió es tuyo; si no lo reconoces, bloquéalo en el router.'),
 'R17': (1, 'MEDIA', 'Un dispositivo conocido se desconectó de tu red', 'Normal si apagaste el equipo; si no esperabas que se fuera, revisa qué pasó.'),
 'R18': (6, 'ALTA', 'Conexión con una IP de amenaza conocida (IOC)', 'Bloquear esa IP en el firewall/router e investigar el proceso que la contactó; un IOC es un fuerte indicio, confírmalo.'),
 'R19': (5, 'ALTA', 'Archivo que coincide con un indicador de amenaza (IOC)', 'Aislar el archivo (no ejecutarlo), analizarlo en entorno seguro y revisar cómo llegó.'),
 'R20': (5, 'ALTA', 'Nuevo mecanismo de persistencia en tu equipo', 'Verificar quién creó esta tarea/servicio/arranque automático; si no lo reconoces, es señal de persistencia de malware.')
}

def alert(rule, evidence, summary, key=None):
    phase, severity, title, recommendation = RULES[rule]
    evidence = sorted(evidence, key=lambda e: (e['timestamp'], e['id']))
    ids = [e['id'] for e in evidence]
    ident = key if key is not None else (rule + '|' + '|'.join(ids))
    return {'id': sha256(ident.encode()).hexdigest()[:20], 'rule_id': rule,
            'phase': phase, 'severity': severity, 'title': title,
            'host': evidence[0]['host'], 'timestamp': evidence[-1]['timestamp'],
            'summary': summary, 'recommendation': recommendation,
            'evidence': ids, 'simulated': all(e['simulated'] for e in evidence)}

def windows(events, kind, group_keys, minutes, minimum, predicate=lambda e: True, key_fn=None):
    groups = defaultdict(list)
    for e in events:
        if e['kind'] == kind and predicate(e):
            groups[tuple(e.get(k, '') for k in group_keys)].append(e)
    for key, items in groups.items():
        items.sort(key=lambda e: e['timestamp'])
        left = 0
        last_alert_end = -1
        for right, item in enumerate(items):
            while parse_time(item['timestamp']) - parse_time(items[left]['timestamp']) > timedelta(minutes=minutes):
                left += 1
            selected = items[left:right + 1]
            if len(selected) >= minimum and (key_fn is None or key_fn(selected)) and (left > last_alert_end):
                yield key, selected
                last_alert_end = right

def detect(events, iocs=None):
    if iocs is None:
        iocs = _ioc.cargar()
    events = sorted(events, key=lambda e: (e['timestamp'], e['id']))
    result = []
    for (host, ip), items in windows(events, 'port_probe', ('host','src_ip'), 5, 6,
                                    lambda e: bool(e['src_ip']),
                                    lambda a: len({e['dst_port'] for e in a}) >= 6):
        result.append(alert('R01', items, f'El origen {ip} intentó {len({e["dst_port"] for e in items})} puertos distintos en 5 minutos en {host}.'))
    risky = ('.js', '.vbs', '.hta', '.lnk', '.iso', '.ps1', '.wsf')
    for e in events:
        if e['kind'] == 'email_attachment' and e['attachment'].lower().endswith(risky):
            result.append(alert('R02', [e], f'Adjunto {e["attachment"]!r} en el equipo {e["host"]}; indicador contextual, no confirma presencia de malware.'))
        if e['kind'] == 'process_start' and (
            e['details'].get('encoded_command') is True or
            (e['parent_process'].lower().rsplit('\\',1)[-1] in ('winword.exe', 'excel.exe') and
             e['process'].lower().rsplit('\\',1)[-1] in ('powershell.exe', 'pwsh.exe', 'cmd.exe'))):
            result.append(alert('R03', [e], f'Proceso {e["process"]} iniciado desde {e["parent_process"] or "padre desconocido"}; revisar contexto.'))
        if e['kind'] in ('scheduled_task_created', 'cron_modified'):
            result.append(alert('R04', [e], f'Evento de persistencia potencial en {e["host"]}: {e["kind"]}.'))
        if e['kind'] == 'file_change' and e['details'].get('integrity_changed') is True:
            result.append(alert('R09', [e], f'La huella del archivo {e["file_path"]} difiere de la línea base.'))
        if e['kind'] == 'outbound_transfer' and e['bytes_out'] >= 5_000_000:
            result.append(alert('R10', [e], f'Transferencia saliente de {e["bytes_out"]:,} bytes desde {e["host"]} hacia {e["dst_ip"] or "destino no registrado"}.'))
        if e['kind'] == 'encoded_payload' and (e['details'].get('exec_token') is True or e['details'].get('pyarmor') is True):
            result.append(alert('R11', [e], f'Artefacto {e["attachment"] or "sin nombre"!r} en {e["host"]}: {e["details"].get("capas", 0)} capa(s) de codificación revertidas por análisis estático; indicio de ejecución={e["details"].get("exec_token")}, PyArmor={e["details"].get("pyarmor")}. El contenido NO se ejecutó.'))
        if e['kind'] == 'net_device':
            d = e['details']
            etiqueta = f' — {d.get("etiqueta")}' if d.get('etiqueta') else ''
            fab = d.get('fabricante') or ''
            fabr = f' [{fab}]' if fab and fab != 'Desconocido' else ''
            if d.get('nuevo') is True:
                result.append(alert('R12', [e], f'Apareció un dispositivo nuevo o desconocido en tu red: MAC {d.get("mac")}{fabr} con IP {e["src_ip"]}{etiqueta}. Si no lo reconoces, podría ser alguien conectado a tu WiFi sin permiso.'))
            elif d.get('estado') == 'reconectado':
                result.append(alert('R16', [e], f'Un equipo conocido volvió a conectarse a tu red: MAC {d.get("mac")}{fabr} con IP {e["src_ip"]}{etiqueta}.', key=f'R16|{e["host"]}|{d.get("mac")}|{e["timestamp"]}'))
            elif d.get('estado') == 'desconectado':
                result.append(alert('R17', [e], f'Un equipo conocido se desconectó de tu red: MAC {d.get("mac")}{fabr}{etiqueta} (última vez visto: {d.get("ultima_vez", "?")}).', key=f'R17|{e["host"]}|{d.get("mac")}|{e["timestamp"]}'))
        if e['kind'] == 'port_listening':
            d = e['details']
            serv = d.get('servicio') or ''
            if serv and d.get('expuesto') is True:
                result.append(alert('R13', [e], f'Tu equipo tiene expuesto a la red el servicio {serv} (puerto {e["dst_port"]}). Si no lo usas, conviene cerrarlo para que nadie de fuera entre por ahí.', key=f'R13|{e["host"]}|{e["dst_port"]}'))
            if d.get('nuevo') is True:
                detalle = f' — {serv}' if serv else ''
                result.append(alert('R15', [e], f'Se abrió un puerto nuevo a la escucha en tu equipo: {e["dst_port"]}{detalle}. Conviene revisar qué programa lo abrió.'))
        if e['kind'] == 'inbound_connection':
            serv = e['details'].get('servicio') or ''
            extra = f' ({serv})' if serv else ''
            result.append(alert('R14', [e], f'Alguien desde {e["src_ip"]} está conectado al puerto {e["dst_port"]}{extra} de tu equipo. Verifica si esa conexión es tuya; si no, ciérrala.', key=f'R14|{e["host"]}|{e["src_ip"]}|{e["dst_port"]}'))
        # Inteligencia de amenazas (IOC): IP o hash "malo conocido" en cualquier evento.
        mala_ip = next((ip for ip in _ioc.ips_de_evento(e) if ip in iocs['ips']), None)
        if mala_ip:
            result.append(alert('R18', [e], f'Un evento en {e["host"]} está relacionado con la IP {mala_ip}, marcada como amenaza conocida (IOC).', key=f'R18|{e["host"]}|{mala_ip}'))
        h = _ioc.hash_de_evento(e)
        if h and h in iocs['hashes']:
            result.append(alert('R19', [e], f'Un archivo o artefacto en {e["host"]} coincide con un indicador de amenaza conocido (hash {h[:16]}…).', key=f'R19|{e["host"]}|{h}'))
        # Persistencia nueva: tarea programada, servicio, cron o arranque automático.
        if e['kind'] == 'persistence' and e['details'].get('nuevo') is True:
            d = e['details']
            result.append(alert('R20', [e], f'Apareció un mecanismo de persistencia nuevo en {e["host"]}: {d.get("tipo", "?")} «{d.get("nombre", "?")}» → {d.get("comando", "")[:120]}. Verifica si lo creaste tú.', key=f'R20|{e["host"]}|{d.get("tipo")}|{d.get("nombre")}'))
    for (host, ip), items in windows(events, 'auth_failure', ('host','src_ip'), 10, 5,
                                    lambda e: bool(e['src_ip'])):
        result.append(alert('R07', items, f'Cinco o más fallos de autenticación desde {ip} en {host} (10 minutos).'))
    failures = [e for e in events if e['kind'] == 'auth_failure']
    for success in (e for e in events if e['kind'] == 'auth_success' and e['src_ip']):
        matches = [e for e in failures if e['host'] == success['host'] and e['src_ip'] == success['src_ip']
                   and timedelta() <= parse_time(success['timestamp']) - parse_time(e['timestamp']) <= timedelta(minutes=15)]
        if len(matches) >= 3:
            result.append(alert('R08', matches[-3:] + [success], f'Inicio correcto desde {success["src_ip"]} tras {len(matches)} intentos fallidos en {success["host"]}.'))
    for (host, user), items in windows(events, 'file_change', ('host', 'user'), 2, 6):
        if len({e['file_path'] for e in items}) >= 6:
            result.append(alert('R06', items, f'{len({e["file_path"] for e in items})} archivos distintos modificados en {host} (2 minutos).'))
    groups = defaultdict(list)
    for e in events:
        if e['kind'] == 'net_connection' and e['dst_ip']:
            groups[(e['host'], e['dst_ip'], e['dst_port'])].append(e)
    for (host, dest, port), items in groups.items():
        for start in range(max(0, len(items) - 3)):
            seq = items[start:start + 4]
            intervals = [(parse_time(seq[i+1]['timestamp']) - parse_time(seq[i]['timestamp'])).total_seconds() for i in range(3)]
            if len(seq) == 4 and all(50 <= x <= 70 for x in intervals):
                result.append(alert('R05', seq, f'Cuatro conexiones de {host} a {dest}:{port} separadas entre 50 y 70 s.'))
                break
    # Fase 2 (Armamento): la telemetría de red no la observa, pero cuando se dispone
    # del artefacto capturado, el análisis estático (R11, Sesión 5) aporta una señal.
    return list({a['id']: a for a in result}.values())
