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
 'R20': (5, 'ALTA', 'Nuevo mecanismo de persistencia en tu equipo', 'Verificar quién creó esta tarea/servicio/arranque automático; si no lo reconoces, es señal de persistencia de malware.'),
 'R21': (4, 'ALTA', 'Proceso con indicios de descarga o ejecución en memoria', 'Revisar el programa y su línea de comandos; una descarga directa desde internet o la carga de código en memoria es una técnica común de malware. Aislar el equipo si no lo reconoces.'),
 'R22': (4, 'ALTA', 'PowerShell ofuscado (indicio de código malicioso)', 'Revisar el registro de PowerShell de ese equipo: la ofuscación y la descarga en memoria se usan para evadir el antivirus. Correlacionar con el proceso que lo lanzó.'),
 'R23': (5, 'ALTA', 'Cuenta de usuario nueva o elevación a administrador', 'Confirmar si tú creaste la cuenta o diste permisos de administrador; si no, puede ser un intento de mantener el acceso o escalar privilegios.'),
 'R24': (7, 'ALTA', 'Defensa de seguridad desactivada (antivirus o firewall)', 'Se refiere a Microsoft Defender y al Firewall de Windows: si usas otro antivirus o firewall de otra marca, es normal verlos apagados. Si no, reactívalos: tenerlos apagados es una técnica de evasión; verifica quién y por qué los desactivó.'),
 'R25': (7, 'ALTA', 'Borrado de registros de eventos (anti-forense)', 'Alguien limpió el registro de eventos de Windows. Borrar los logs es una técnica para eliminar rastros tras un ataque. Confirma si fue un mantenimiento autorizado; si no, investiga qué pasó en ese equipo justo antes del borrado.'),
 'R26': (5, 'ALTA', 'Nueva entrada de arranque automático sospechosa', 'Un programa quedó configurado para ejecutarse solo al iniciar sesión (clave Run del registro) con indicios de abuso (ruta temporal, LOLBin o PowerShell codificado). Es una técnica de persistencia típica de malware; verifica si la creaste tú y, si no, elimínala e investiga el archivo.'),
 'R27': (7, 'MEDIA', 'Exclusión de antivirus configurada', 'Microsoft Defender tiene una ruta, extensión o proceso excluido del análisis. Puede ser legítima (si tú la configuraste), pero los atacantes añaden exclusiones para que su malware no sea detectado. Confirma que la exclusión es tuya y conocida.'),
 'R28': (5, 'ALTA', 'Persistencia por suscripción de eventos WMI', 'Existe una suscripción de eventos WMI que ejecuta un comando o script. Es una técnica de persistencia sigilosa y avanzada (sobrevive a reinicios y es poco visible). Verifica si es tuya; si no la reconoces, elimínala e investiga el comando asociado.'),
 'R29': (1, 'MEDIA', 'Escaneo de puertos entrante (reconocimiento)', 'Un mismo origen tocó varios puertos de tu equipo en poco tiempo: es un patrón de escaneo. Identifica el origen; si no lo reconoces, bloquéalo en el firewall/router y revisa qué servicios tienes expuestos. Un escaneo solo es reconocimiento, no confirma intrusión.'),
 'R30': (7, 'ALTA', 'Inhibición de recuperación del sistema (precursor de ransomware)', 'Un proceso intentó borrar las copias de seguridad (shadow copies) o desactivar la recuperación de Windows. Es un paso típico JUSTO ANTES de cifrar los archivos (ransomware). Aísla el equipo de la red de inmediato, no reinicies y revisa qué proceso lo lanzó.'),
 'R31': (5, 'ALTA', 'Amenaza detectada por el antivirus (Microsoft Defender)', 'Microsoft Defender identificó malware en tu equipo. Es la señal de más alta confianza: un producto de seguridad lo detectó de forma positiva. Confirma en la consola de Defender que quedó en cuarentena o eliminado, investiga cómo llegó el archivo y busca lo mismo en otros equipos.')
}

# Indicios fuertes de descarga/ejecución en memoria en una línea de comandos (R21).
# Se eligieron tokens POCO comunes en uso normal para evitar falsos positivos.
_R21_TOKENS = ('downloadstring', 'downloadfile', 'downloaddata', 'frombase64string',
               'invoke-webrequest', 'invoke-restmethod', '-urlcache', 'bitsadmin',
               'start-bitstransfer', 'net.webclient', 'reflection.assembly', 'iex(')
# Indicios FUERTES de PowerShell ofuscado o descarga en memoria en un bloque de
# script (R22). Se evitan tokens comunes en scripts legítimos (iex, -nop,
# -noprofile, invoke-webrequest) para no generar falsos positivos: solo quedan
# los patrones típicos de un «cradle» de descarga/ejecución en memoria.
_R22_TOKENS = ('downloadstring', 'downloadfile', 'downloaddata', 'net.webclient',
               'reflection.assembly', '::load(', '-encodedcommand')
# Inhibición de recuperación (R30): borrado de shadow copies / copias de respaldo
# y desactivación del arranque de recuperación. Precursor típico de ransomware.
# Son frases de varias palabras (se normaliza el espaciado) para evitar FP.
_R30_FRASES = ('delete shadows', 'delete shadowstorage', 'shadowcopy delete',
               'win32_shadowcopy', 'wbadmin delete catalog', 'wbadmin delete systemstatebackup',
               'wbadmin delete backup')


# --- Confianza: acota el «límite honesto» sin inventar certeza --------------
# BAJA : la señal sola suele ser benigna (escaneo autorizado, equipo invitado).
# MEDIA: indicio razonable, sin corroborar.
# ALTA : el contenido es inequívoco, o varias señales se corroboran (correlación).
CONFIANZA_NIVELES = ('ALTA', 'MEDIA', 'BAJA')
_CONF_BAJA = frozenset({'R01', 'R12', 'R16', 'R17'})
_CONF_ALTA = frozenset({'R08', 'R09', 'R11', 'R18', 'R19', 'R20',
                        'R21', 'R22', 'R23', 'R24', 'R25', 'R26', 'R28', 'R30', 'R31'})

def _base_conf(rule):
    if rule in _CONF_ALTA:
        return 'ALTA'
    if rule in _CONF_BAJA:
        return 'BAJA'
    return 'MEDIA'


def _tokens_en(texto, tokens):
    t = (texto or '').lower()
    return [k for k in tokens if k in t]

def alert(rule, evidence, summary, key=None, confianza=None):
    phase, severity, title, recommendation = RULES[rule]
    evidence = sorted(evidence, key=lambda e: (e['timestamp'], e['id']))
    ids = [e['id'] for e in evidence]
    ident = key if key is not None else (rule + '|' + '|'.join(ids))
    return {'id': sha256(ident.encode()).hexdigest()[:20], 'rule_id': rule,
            'phase': phase, 'severity': severity, 'title': title,
            'host': evidence[0]['host'], 'timestamp': evidence[-1]['timestamp'],
            'summary': summary, 'recommendation': recommendation,
            'confianza': confianza or _base_conf(rule),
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

def _cargar_allowlist(ruta='data/allowlist.json'):
    """Lista opcional de permitidos (local, nunca se publica): escáneres e IP de
    gestión conocidas. Si no existe, no pasa nada: se trabaja sin ella."""
    try:
        with open(ruta, encoding='utf-8') as f:
            datos = json.load(f)
        return datos if isinstance(datos, dict) else {}
    except (OSError, ValueError):
        return {}


def _correlacionar(alertas, events, allowlist):
    """Ajusta la confianza con evidencia real: baja la de orígenes autorizados y
    sube a ALTA la de señales que se corroboran entre sí (misma máquina, ±15 min).
    Nunca inventa certeza; solo reordena lo que ya se detectó."""
    por_id = {e['id']: e for e in events}
    ev_de = lambda a: [por_id[i] for i in a['evidence'] if i in por_id]
    src_ips = lambda a: {e['src_ip'] for e in ev_de(a) if e.get('src_ip')}
    puertos = lambda a: {e['dst_port'] for e in ev_de(a) if e.get('dst_port')}
    # Si un origen hizo un escaneo entrante (R29), sus conexiones individuales
    # (R14) son redundantes: las resume R29. Se quitan para no inundar la consola.
    escaneos = {(a['host'], ip) for a in alertas if a['rule_id'] == 'R29' for ip in src_ips(a)}
    if escaneos:
        alertas = [a for a in alertas if not (a['rule_id'] == 'R14'
                   and any((a['host'], ip) in escaneos for ip in src_ips(a)))]
    scanners = set(allowlist.get('escaneres_autorizados', [])) | set(allowlist.get('ips_gestion', []))
    gestion = set(allowlist.get('ips_gestion', []))
    no_subir = set()
    for a in alertas:
        if a['rule_id'] in ('R01', 'R29') and src_ips(a) & scanners:
            a['confianza'] = 'BAJA'
            no_subir.add(a['id'])
        elif a['rule_id'] == 'R14' and src_ips(a) & gestion:
            a['confianza'] = 'BAJA'
            no_subir.add(a['id'])
    por_host = defaultdict(list)
    for a in alertas:
        por_host[a['host']].append(a)
    def subir(a):
        if a['id'] not in no_subir:
            a['confianza'] = 'ALTA'
    ventana = timedelta(minutes=15)
    for grupo in por_host.values():
        reglas = {a['rule_id'] for a in grupo}
        for a in grupo:
            r, t = a['rule_id'], parse_time(a['timestamp'])
            cerca = lambda S: any(b['rule_id'] in S and b['id'] not in no_subir
                                  and abs(parse_time(b['timestamp']) - t) <= ventana
                                  for b in grupo if b is not a)
            if r == 'R01' and cerca({'R07', 'R08', 'R14', 'R15', 'R20', 'R23'}):
                subir(a)
            # R29 se construye a partir de las conexiones entrantes (las mismas que
            # generan R14), así que R14 NO es corroboración independiente de R29.
            elif r == 'R29' and cerca({'R07', 'R08', 'R15', 'R20', 'R23'}):
                subir(a)
            elif r == 'R13' and (any(b['rule_id'] == 'R14' and b['id'] not in no_subir and (puertos(b) & puertos(a)) for b in grupo)
                                 or any(b['rule_id'] == 'R29' and b['id'] not in no_subir for b in grupo)):
                subir(a)
            elif r == 'R14' and a['id'] not in no_subir and any(b['rule_id'] == 'R13' and (puertos(b) & puertos(a)) for b in grupo):
                subir(a)
            elif r == 'R12' and any(b['rule_id'] == 'R14' and b['id'] not in no_subir and (src_ips(b) & src_ips(a)) for b in grupo):
                subir(a)
            elif r == 'R10' and 'R05' in reglas:
                subir(a)
            elif r == 'R05' and 'R10' in reglas:
                subir(a)
            elif r == 'R27' and cerca({'R20', 'R21', 'R22', 'R26'}):
                subir(a)
    return alertas


def detect(events, iocs=None, allowlist=None):
    if iocs is None:
        iocs = _ioc.cargar()
    if allowlist is None:
        allowlist = _cargar_allowlist()
    events = sorted(events, key=lambda e: (e['timestamp'], e['id']))
    result = []
    for (host, ip), items in windows(events, 'port_probe', ('host','src_ip'), 5, 6,
                                    lambda e: bool(e['src_ip']),
                                    lambda a: len({e['dst_port'] for e in a}) >= 6):
        result.append(alert('R01', items, f'El origen {ip} intentó {len({e["dst_port"] for e in items})} puertos distintos en 5 minutos en {host}.'))
    # R29 — Escaneo ENTRANTE por flujos: un mismo origen tocó ≥6 puertos distintos
    # de este equipo (tabla de conexiones del sistema, acumulada por el sensor).
    for (host, ip), items in windows(events, 'inbound_connection', ('host','src_ip'), 5, 6,
                                    lambda e: bool(e['src_ip']),
                                    lambda a: len({e['dst_port'] for e in a}) >= 6):
        result.append(alert('R29', items, f'Alguien desde {ip} se conectó a {len({e["dst_port"] for e in items})} puertos distintos de tu equipo {host} en 5 minutos: es un patrón de escaneo (reconocimiento).'))
    risky = ('.js', '.vbs', '.hta', '.lnk', '.iso', '.ps1', '.wsf')
    for e in events:
        if e['kind'] == 'email_attachment' and e['attachment'].lower().endswith(risky):
            result.append(alert('R02', [e], f'Adjunto {e["attachment"]!r} en el equipo {e["host"]}; indicador contextual, no confirma presencia de malware.'))
        if e['kind'] == 'process_start' and (
            e['details'].get('encoded_command') is True or
            (e['parent_process'].lower().rsplit('\\',1)[-1] in ('winword.exe', 'excel.exe') and
             e['process'].lower().rsplit('\\',1)[-1] in ('powershell.exe', 'pwsh.exe', 'cmd.exe'))):
            # El contenido manda: comando codificado o «cradle» de descarga = ALTA;
            # solo la cadena Office→shell, sin indicio en la línea de comandos = MEDIA.
            cmd03 = e['details'].get('cmdline', '')
            inequivoco = (e['details'].get('encoded_command') is True
                          or _tokens_en(cmd03, _R21_TOKENS) or _tokens_en(cmd03, _R22_TOKENS))
            result.append(alert('R03', [e], f'Proceso {e["process"]} iniciado desde {e["parent_process"] or "padre desconocido"}; revisar contexto.',
                                 confianza='ALTA' if inequivoco else 'MEDIA'))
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
        # R21 — Proceso con indicios de descarga directa o carga de código en memoria.
        if e['kind'] == 'process_start':
            cmdline = e['details'].get('cmdline', '')
            golpes = _tokens_en(cmdline, _R21_TOKENS)
            if golpes:
                proc = e['process'].rsplit('\\', 1)[-1].rsplit('/', 1)[-1] or 'proceso'
                clave = sha256(cmdline.lower().encode()).hexdigest()[:12]
                result.append(alert('R21', [e], f'El proceso {proc} en {e["host"]} usa indicios de descarga o ejecución en memoria ({", ".join(golpes[:3])}). Revisa la línea de comandos.', key=f'R21|{e["host"]}|{proc}|{clave}'))
            # R30 — Inhibición de recuperación (shadow copies / recuperación de arranque).
            cmd_norm = ' '.join(cmdline.lower().split())
            inhibe = [f for f in _R30_FRASES if f in cmd_norm]
            if 'bcdedit' in cmd_norm and ('recoveryenabled no' in cmd_norm or 'bootstatuspolicy ignoreallfailures' in cmd_norm):
                inhibe.append('bcdedit (recuperación desactivada)')
            if inhibe:
                proc = e['process'].rsplit('\\', 1)[-1].rsplit('/', 1)[-1] or 'proceso'
                clave = sha256(cmd_norm.encode()).hexdigest()[:12]
                result.append(alert('R30', [e], f'El proceso {proc} en {e["host"]} intenta inhibir la recuperación del sistema ({", ".join(inhibe[:2])}): es un paso típico JUSTO ANTES de cifrar (ransomware). Aísla el equipo de inmediato.', key=f'R30|{e["host"]}|{clave}'))
        # R22 — PowerShell ofuscado (bloque de script del registro de PowerShell).
        if e['kind'] == 'powershell_script':
            texto = e['details'].get('texto', '')
            golpes = _tokens_en(texto, _R22_TOKENS)
            if golpes:
                clave = sha256(texto.lower().encode()).hexdigest()[:12]
                result.append(alert('R22', [e], f'Se registró PowerShell con indicios de ofuscación o descarga en memoria en {e["host"]} ({", ".join(golpes[:3])}). Es una técnica frecuente para evadir el antivirus.', key=f'R22|{e["host"]}|{clave}'))
        # R23 — Cuenta nueva o elevación a administrador.
        if e['kind'] == 'account_change':
            d = e['details']
            accion = d.get('accion', '')
            grupo = d.get('grupo', '')
            quien = e['user'] or d.get('usuario', '') or '?'
            if accion == 'usuario_creado':
                result.append(alert('R23', [e], f'Se creó la cuenta de usuario «{quien}» en {e["host"]}. Confirma si fuiste tú.', key=f'R23|{e["host"]}|{quien}|creado'))
            elif accion == 'agregado_a_grupo' and 'admin' in grupo.lower():
                result.append(alert('R23', [e], f'La cuenta «{quien}» fue agregada al grupo «{grupo}» en {e["host"]} (privilegios de administrador). Confirma si fuiste tú.', key=f'R23|{e["host"]}|{quien}|{grupo}'))
        # R24 — Defensa de seguridad desactivada (antivirus en tiempo real o firewall).
        if e['kind'] == 'defense_status' and e['details'].get('desactivado') is True:
            que = e['details'].get('que', 'una protección')
            result.append(alert('R24', [e], f'En {e["host"]} está desactivado: {que}. Apagar el antivirus o el firewall es una técnica de evasión; conviene reactivarlo.', key=f'R24|{e["host"]}|{que}'))
        # R25 — Borrado de registros de eventos (anti-forense).
        if e['kind'] == 'log_cleared':
            reg = e['details'].get('registro', 'un registro')
            result.append(alert('R25', [e], f'Se borró el registro de eventos «{reg}» en {e["host"]}. Limpiar los logs sirve para eliminar rastros; confirma si fue un mantenimiento autorizado.', key=f'R25|{e["host"]}|{reg}|{e["timestamp"]}'))
        # R26 — Nueva entrada de arranque automático con indicios sospechosos.
        if e['kind'] == 'autorun' and e['details'].get('sospechoso') is True:
            d = e['details']
            result.append(alert('R26', [e], f'Arranque automático sospechoso en {e["host"]}: «{d.get("nombre", "?")}» → {d.get("comando", "")[:120]} ({d.get("ubicacion", "Run")}). Verifica si lo creaste tú.', key=f'R26|{e["host"]}|{d.get("ubicacion")}|{d.get("nombre")}'))
        # R27 — Exclusión de antivirus configurada (posible evasión).
        if e['kind'] == 'av_exclusion':
            d = e['details']
            ruta = d.get('ruta', '?')
            result.append(alert('R27', [e], f'Microsoft Defender tiene una exclusión en {e["host"]}: {d.get("tipo", "ruta")} «{ruta}». Las exclusiones pueden usarse para ocultar malware; confirma si la pusiste tú.', key=f'R27|{e["host"]}|{d.get("tipo")}|{ruta}'))
        # R28 — Persistencia por suscripción de eventos WMI.
        if e['kind'] == 'wmi_persistence':
            d = e['details']
            result.append(alert('R28', [e], f'Persistencia por WMI en {e["host"]}: consumidor «{d.get("nombre", "?")}» → {d.get("comando", "")[:120]}. La suscripción de eventos WMI es una técnica de persistencia sigilosa; verifica si es tuya.', key=f'R28|{e["host"]}|{d.get("nombre")}'))
        # R31 — Amenaza detectada por el antivirus (Defender/Operational 1116/1117).
        # Señal de alta confianza: un producto de seguridad identificó malware.
        if e['kind'] == 'threat_detected':
            d = e['details']
            amenaza = d.get('amenaza') or 'una amenaza'
            ruta = d.get('ruta') or ''
            accion = d.get('accion') or ''
            sev = d.get('severidad') or ''
            donde = f' en {ruta}' if ruta else ''
            hizo = f' Acción de Defender: {accion}.' if accion else ' Revisa la consola de Defender para confirmar la acción tomada.'
            sevtxt = f' Severidad del fabricante: {sev}.' if sev else ''
            result.append(alert('R31', [e], f'Microsoft Defender detectó la amenaza «{amenaza}»{donde} en {e["host"]}.{hizo}{sevtxt} El antivirus ya la identificó; investiga el origen y confirma que quedó contenida.', key=f'R31|{e["host"]}|{amenaza}|{ruta}'))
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
    alertas = list({a['id']: a for a in result}.values())
    return _correlacionar(alertas, events, allowlist)
