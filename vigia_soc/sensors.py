# SPDX-License-Identifier: Apache-2.0
"""Sensores locales de solo lectura: dispositivos de la red y puertos del equipo.

Todo se obtiene leyendo el estado del propio sistema operativo (tabla ARP,
tabla de conexiones). No se inyecta tráfico ni se captura paquetes: VIGÍA-SOC
ve la conexión, el puerto, la IP y el proceso, pero NO el contenido ni los
archivos que viajan (eso exigiría un capturador de paquetes y permisos de
administrador). Las funciones de análisis son puras y se prueban por separado;
las que ejecutan comandos del sistema están aisladas y nunca fallan la app.
"""
from datetime import datetime, timezone
from pathlib import Path
import json
import re
import socket
import subprocess

from .model import normalize, ValidationError
from . import oui

# --- Catálogo de servicios sensibles (puerto -> nombre entendible) ----------
# Si un equipo de casa tiene esto ABIERTO a la red, suele ser un riesgo real.
SERVICIOS_SENSIBLES = {
    21: 'FTP (archivos sin cifrar)', 23: 'Telnet (acceso remoto inseguro)',
    25: 'Correo SMTP', 69: 'TFTP', 135: 'RPC de Windows', 139: 'NetBIOS',
    445: 'Compartir archivos de Windows (SMB)', 512: 'rexec', 513: 'rlogin',
    514: 'rsh', 1433: 'Base de datos SQL Server', 1521: 'Base de datos Oracle',
    2323: 'Telnet alterno', 3306: 'Base de datos MySQL',
    3389: 'Escritorio remoto (RDP)', 5432: 'Base de datos PostgreSQL',
    5900: 'Escritorio remoto (VNC)', 5985: 'Administración remota (WinRM)',
    6379: 'Base de datos Redis', 27017: 'Base de datos MongoDB',
    4444: 'Puerto usado por herramientas de intrusión',
    1337: 'Puerto usado por herramientas de intrusión',
    31337: 'Puerto usado por herramientas de intrusión',
}

_MAC = re.compile(r'([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}')
_IPV4 = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')


def _mac_normal(raw):
    """Pasa una MAC a minúsculas con dos puntos; '' si no es una MAC real."""
    m = _MAC.search(raw or '')
    if not m:
        return ''
    mac = m.group(0).replace('-', ':').lower()
    if mac in ('00:00:00:00:00:00', 'ff:ff:ff:ff:ff:ff'):
        return ''          # nulo o difusión: no es un dispositivo
    if mac.startswith(('01:00:5e', '33:33', '01:80:c2')):
        return ''          # multidifusión: no es un dispositivo
    return mac


def servicio_de(port):
    """Nombre entendible de un puerto, o '' si no es un servicio sensible."""
    return SERVICIOS_SENSIBLES.get(port, '')


# --- Análisis puro de la tabla ARP (dispositivos de la red) -----------------
def parse_arp(text):
    """Extrae [(ip, mac, nombre)] de la salida de `arp -a` o `ip neigh`.

    Soporta el formato de Windows (MAC con guiones) y el de Linux/macOS
    (MAC con dos puntos, nombre opcional antes del paréntesis).
    """
    vistos = {}
    for linea in (text or '').splitlines():
        mac = _mac_normal(linea)
        ip = ''
        ipm = _IPV4.search(linea)
        if ipm:
            ip = ipm.group(0)
        if not mac or not ip:
            continue
        if ip.endswith('.255') or ip.startswith(('0.', '255.', '127.')):
            continue
        nombre = ''
        host_match = re.match(r'\s*([^\s?(]+)\s*\(', linea)   # "router.lan (192.168..."
        if host_match and not _IPV4.match(host_match.group(1)):
            nombre = host_match.group(1).strip()
        vistos[mac] = {'ip': ip, 'mac': mac, 'hostname': nombre}
    return list(vistos.values())


# --- Nombre de cada equipo (como WiFi Guard): analizadores puros ------------
# `arp -a` en Windows NO trae el nombre, solo IP y MAC. El nombre se resuelve
# aparte: por DNS inverso, por NetBIOS (nbtstat/nmblookup) y marcando el router.
# Aquí van solo los analizadores de texto (puros, probados); la resolución que
# ejecuta comandos y consulta la red está aislada más abajo.
def nombre_desde_nbtstat(salida):
    """Nombre de equipo desde `nbtstat -A` (Windows) o `nmblookup -A` (Linux):
    el nombre NetBIOS único <00>, nunca el grupo de trabajo."""
    for linea in (salida or '').splitlines():
        pos = linea.find('<00>')
        if pos < 0:
            continue
        if 'GROUP' in linea.upper() or 'GRUPO' in linea.upper():
            continue   # el grupo de trabajo, no el nombre del equipo
        nombre = linea[:pos].strip()
        if nombre and not _IPV4.fullmatch(nombre):
            return nombre[:40]
    return ''


def gateway_desde_ipconfig(salida):
    """IP del router (puerta de enlace) a partir de `ipconfig` de Windows.

    El IPv4 puede ir en la misma línea o en una de continuación (con sangría,
    sin etiqueta) debajo de una puerta de enlace IPv6: ambos casos se cubren."""
    lineas = (salida or '').splitlines()
    for i, linea in enumerate(lineas):
        bajo = linea.lower()
        if 'default gateway' not in bajo and 'puerta de enlace' not in bajo:
            continue
        bloque = [linea]
        for sig in lineas[i + 1:]:
            if sig.strip() and ':' not in sig and sig[:1] in (' ', '\t'):
                bloque.append(sig)          # línea de continuación (sangrada)
            else:
                break
        for l in bloque:
            ips = _IPV4.findall(l)
            if ips:
                return ips[-1]
    return ''


def gateway_desde_ip_route(salida):
    """IP del router a partir de `ip route` de Linux (línea 'default via ...')."""
    for linea in (salida or '').splitlines():
        if linea.strip().startswith('default'):
            ips = _IPV4.findall(linea)
            if ips:
                return ips[0]
    return ''


def host_corto(nombre):
    """Deja solo el nombre legible: quita el dominio DNS y el punto final. Si
    llega una IP (DNS inverso que no resolvió un nombre), devuelve ''."""
    if not nombre:
        return ''
    nombre = nombre.strip().rstrip('.')
    if not nombre or _IPV4.fullmatch(nombre):
        return ''
    return nombre.split('.')[0][:40]


def mac_desde_entero(n):
    """Convierte el entero de `uuid.getnode()` a 'aa:bb:cc:dd:ee:ff'. Devuelve
    '' si es una dirección aleatoria (bit multicast), no una MAC física real."""
    if not n or (n >> 40) & 0x01:
        return ''
    return ':'.join(f'{(n >> (40 - 8 * i)) & 0xff:02x}' for i in range(6))


def mac_de_ip(salida, ip):
    """MAC del adaptador dueño de una IP, a partir de `ipconfig /all` (Windows).

    Dentro de cada bloque de adaptador la 'Dirección física' precede a la
    'Dirección IPv4', así que basta recordar la última física vista hasta dar
    con la línea IPv4 que coincide con la IP buscada."""
    mac_actual = ''
    for linea in (salida or '').splitlines():
        bajo = linea.lower()
        if 'física' in bajo or 'physical address' in bajo:
            mac_actual = _mac_normal(linea) or mac_actual
        elif ip and ip in _IPV4.findall(linea) and ('ipv4' in bajo or 'ip address' in bajo):
            if mac_actual:
                return mac_actual
    return ''


# --- Análisis puro de conexiones: Windows (netstat) y Linux (/proc) ---------
def parse_netstat(text):
    """Analiza `netstat -ano` de Windows → lista de conexiones TCP.

    Devuelve dicts {proto, local_ip, local_port, remote_ip, remote_port,
    state, pid}. Estados en inglés de Windows: LISTENING / ESTABLISHED.
    """
    salida = []
    for linea in (text or '').splitlines():
        partes = linea.split()
        if len(partes) < 4 or partes[0].upper() not in ('TCP', 'TCP6'):
            continue
        local, remote, estado = partes[1], partes[2], partes[3].upper()
        pid = partes[4] if len(partes) >= 5 and partes[4].isdigit() else ''
        li, lp = _dividir_host_puerto(local)
        ri, rp = _dividir_host_puerto(remote)
        if lp is None:
            continue
        salida.append({'proto': 'tcp', 'local_ip': li, 'local_port': lp,
                       'remote_ip': ri, 'remote_port': rp,
                       'state': 'LISTEN' if estado.startswith('LISTEN') else estado,
                       'pid': pid})
    return salida


def parse_proc_net_tcp(text, ipv6=False):
    """Analiza /proc/net/tcp (Linux) → misma forma que parse_netstat.

    Las direcciones vienen en hexadecimal little-endian. Estados: 0A=LISTEN,
    01=ESTABLISHED. No resuelve el proceso (eso exige recorrer /proc/*/fd).
    """
    salida = []
    for linea in (text or '').splitlines()[1:]:   # salta la cabecera
        partes = linea.split()
        if len(partes) < 4:
            continue
        try:
            li, lp = _hex_a_ip_puerto(partes[1], ipv6)
            ri, rp = _hex_a_ip_puerto(partes[2], ipv6)
            st = partes[3].upper()
        except (ValueError, IndexError):
            continue
        estado = {'0A': 'LISTEN', '01': 'ESTABLISHED'}.get(st, st)
        salida.append({'proto': 'tcp', 'local_ip': li, 'local_port': lp,
                       'remote_ip': ri, 'remote_port': rp,
                       'state': estado, 'pid': ''})
    return salida


def _dividir_host_puerto(texto):
    """'192.168.1.5:445' o '[::]:445' -> ('192.168.1.5', 445)."""
    if not texto:
        return '', None
    host, _, port = texto.rpartition(':')
    host = host.strip('[]')
    if host in ('*', '::', '0.0.0.0'):
        host = '0.0.0.0'
    try:
        return host, int(port)
    except ValueError:
        return host, None


def _hex_a_ip_puerto(campo, ipv6):
    """'0100007F:1F90' (little-endian) -> ('127.0.0.1', 8080)."""
    dir_hex, _, port_hex = campo.partition(':')
    port = int(port_hex, 16)
    if ipv6:
        b = bytes.fromhex(dir_hex)
        grupos = [b[i:i+4][::-1] for i in range(0, 16, 4)]
        full = b''.join(grupos)
        ip = socket.inet_ntop(socket.AF_INET6, full)
    else:
        b = bytes.fromhex(dir_hex)
        ip = socket.inet_ntoa(b[::-1])
    return ip, port


def _es_remoto(ip):
    """True si la IP es de otra máquina (no vacía, no loopback, no comodín)."""
    return bool(ip) and ip not in ('0.0.0.0', '::') and not ip.startswith('127.') and ip != '::1'


def clasificar_conexiones(conns):
    """A partir de las conexiones TCP, separa puertos a la escucha y
    conexiones ENTRANTES (alguien conectado a un servicio nuestro).

    Entrante = conexión establecida cuyo puerto local coincide con un puerto
    que tenemos a la escucha, y cuyo origen es una máquina remota.
    """
    escuchando = {}
    for c in conns:
        if c['state'] == 'LISTEN' and c['local_port']:
            exp = c['local_ip'] not in ('127.0.0.1', '::1')
            prev = escuchando.get(c['local_port'])
            escuchando[c['local_port']] = {'port': c['local_port'], 'pid': c['pid'] or (prev or {}).get('pid', ''),
                                           'expuesto': exp or (prev or {}).get('expuesto', False)}
    puertos_escucha = set(escuchando)
    entrantes = []
    for c in conns:
        if c['state'] == 'ESTABLISHED' and c['local_port'] in puertos_escucha and _es_remoto(c['remote_ip']):
            entrantes.append({'remote_ip': c['remote_ip'], 'local_port': c['local_port'], 'pid': c['pid']})
    return list(escuchando.values()), entrantes


# --- Recolectores: ejecutan un comando del sistema (aislado, con tope) ------
def _ejecutar(cmd, timeout=15):
    try:
        res = subprocess.run(cmd, capture_output=True, text=True,
                             timeout=timeout, encoding='utf-8', errors='replace')
        return res.stdout or ''
    except (OSError, subprocess.SubprocessError):
        return ''


def ip_local():
    """IP de este equipo en la red local (sin enviar datos a nadie)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(('10.255.255.255', 1))   # no viaja ningún paquete real
        return s.getsockname()[0]
    except OSError:
        return '127.0.0.1'
    finally:
        s.close()


def barrido_arp(timeout=10):
    """Saluda con un ping corto a cada dirección de tu red local para que el
    sistema aprenda sus MAC. Solo tu propia subred /24; no toca internet."""
    from concurrent.futures import ThreadPoolExecutor
    import os
    base = ip_local()
    if base.startswith('127.') or base.count('.') != 3:
        return
    prefijo = base.rsplit('.', 1)[0]
    if os.name == 'nt':
        cmd = lambda ip: ['ping', '-n', '1', '-w', '300', ip]
    else:
        cmd = lambda ip: ['ping', '-c', '1', '-W', '1', ip]
    objetivos = [f'{prefijo}.{i}' for i in range(1, 255)]
    try:
        with ThreadPoolExecutor(max_workers=64) as pool:
            list(pool.map(lambda ip: _ejecutar(cmd(ip), timeout=2), objetivos, timeout=timeout))
    except Exception:
        pass   # el barrido es un extra: si falla, seguimos con lo que haya en ARP


# --- Resolución del nombre de cada equipo (ejecuta comandos / consulta red) --
_CACHE_NOMBRES = {}   # mac -> nombre resuelto, durante la vida del proceso


def _gateway():
    """IP del router de esta red, para poder marcarlo en la lista."""
    if _es_windows():
        return gateway_desde_ipconfig(_ejecutar(['ipconfig']))
    return gateway_desde_ip_route(_ejecutar(['ip', 'route']))


def _nombre_netbios(ip):
    """Nombre del equipo por NetBIOS (nbtstat en Windows, nmblookup en Linux)."""
    cmd = ['nbtstat', '-A', ip] if _es_windows() else ['nmblookup', '-A', ip]
    return nombre_desde_nbtstat(_ejecutar(cmd, timeout=3))


def _nombre_dns_inverso(ip):
    """Nombre del equipo por DNS inverso (PTR), sin dependencias."""
    try:
        return host_corto(socket.gethostbyaddr(ip)[0])
    except (OSError, socket.herror, socket.gaierror, UnicodeError):
        return ''


def resolver_nombre(ip, mi_ip, gateway):
    """Un nombre legible para un equipo de la red: este equipo, por DNS inverso,
    por NetBIOS, o 'Puerta de enlace' si es el router. '' si no se pudo."""
    if ip and ip == mi_ip:
        return socket.gethostname() or 'Este equipo'
    nombre = _nombre_dns_inverso(ip) or _nombre_netbios(ip)
    if not nombre and ip and ip == gateway:
        nombre = 'Puerta de enlace (router)'
    return nombre


def _rellenar_nombres(dispositivos):
    """Completa d['hostname'] con un nombre resuelto para los equipos que no lo
    traen (caso típico de Windows). Cachea por proceso para no repetir consultas
    en cada vistazo; las consultas lentas van en paralelo y con tope de tiempo."""
    pendientes = [d for d in dispositivos
                  if not d.get('hostname') and d['mac'] not in _CACHE_NOMBRES]
    if pendientes:
        mi_ip = ip_local()
        gateway = _gateway()
        previo = socket.getdefaulttimeout()
        socket.setdefaulttimeout(1.5)
        try:
            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=16) as pool:
                resueltos = list(pool.map(
                    lambda d: resolver_nombre(d['ip'], mi_ip, gateway), pendientes))
        except Exception:
            resueltos = ['' for _ in pendientes]   # resolver es un extra: nunca tumba la foto
        finally:
            socket.setdefaulttimeout(previo)
        for d, nombre in zip(pendientes, resueltos):
            _CACHE_NOMBRES[d['mac']] = nombre
    for d in dispositivos:
        if not d.get('hostname') and _CACHE_NOMBRES.get(d['mac']):
            d['hostname'] = _CACHE_NOMBRES[d['mac']]


def este_equipo():
    """Este propio equipo como un dispositivo más (la tabla ARP no se incluye a
    sí misma). Devuelve None si no se puede identificar su MAC física."""
    import uuid
    ip = ip_local()
    mac = ''
    if _es_windows():
        mac = mac_de_ip(_ejecutar(['ipconfig', '/all']), ip)   # la MAC del adaptador de ESTA ip
    if not mac:
        mac = mac_desde_entero(uuid.getnode())                 # respaldo multiplataforma
    if not mac or ip.startswith('127.'):
        return None
    return {'ip': ip, 'mac': mac, 'hostname': socket.gethostname() or 'Este equipo'}


def leer_dispositivos(barrido=False):
    """Lee la tabla ARP del sistema y devuelve los dispositivos de la red, cada
    uno con su nombre resuelto, incluido este propio equipo. Con barrido=True
    primero recorre la red para descubrir más equipos."""
    import os
    if barrido:
        barrido_arp()
    texto = _ejecutar(['arp', '-a'])
    if not texto and os.name != 'nt':
        texto = _ejecutar(['ip', 'neigh'])
    dispositivos = parse_arp(texto)
    yo = este_equipo()
    if yo and yo['mac'] not in {d['mac'] for d in dispositivos}:
        dispositivos.insert(0, yo)
    _rellenar_nombres(dispositivos)
    return dispositivos


def leer_conexiones():
    """Lee puertos a la escucha y conexiones entrantes de este equipo."""
    import os
    if os.name == 'nt':
        conns = parse_netstat(_ejecutar(['netstat', '-ano', '-p', 'tcp']))
    else:
        conns = []
        for ruta, v6 in (('/proc/net/tcp', False), ('/proc/net/tcp6', True)):
            try:
                conns += parse_proc_net_tcp(Path(ruta).read_text(), ipv6=v6)
            except OSError:
                pass
    return clasificar_conexiones(conns)


# --- Memoria de "lo conocido" (dispositivos y puertos habituales) -----------
def cargar_conocidos(ruta):
    try:
        datos = json.loads(Path(ruta).read_text(encoding='utf-8'))
        return {'devices': dict(datos.get('devices', {})),
                'ports': set(int(p) for p in datos.get('ports', [])),
                'presencia': dict(datos.get('presencia', {}))}
    except (OSError, ValueError, TypeError):
        return None


def guardar_conocidos(ruta, conocidos):
    Path(ruta).parent.mkdir(parents=True, exist_ok=True)
    Path(ruta).write_text(json.dumps(
        {'devices': conocidos['devices'], 'ports': sorted(conocidos['ports']),
         'presencia': conocidos.get('presencia', {})},
        ensure_ascii=False, indent=2), encoding='utf-8')


# --- Orquestador: toma una foto de red+puertos y arma los eventos -----------
def tomar_foto(ruta_conocidos='data/red_conocida.json', barrido=False):
    """Recolecta dispositivos y puertos, marca lo NUEVO frente a lo conocido
    y devuelve (eventos_normalizados, resumen_en_texto_claro).

    La primera vez aprende lo que hay ahora (sin alarmar) y a partir de ahí
    solo avisa de lo que aparezca nuevo. Con barrido=True descubre más equipos.
    """
    host = socket.gethostname() or 'EQUIPO'
    ahora = datetime.now(timezone.utc).isoformat(timespec='seconds')
    dispositivos = leer_dispositivos(barrido=barrido)
    puertos, entrantes = leer_conexiones()

    conocidos = cargar_conocidos(ruta_conocidos)
    primera_vez = conocidos is None
    if primera_vez:
        conocidos = {'devices': {}, 'ports': set(), 'presencia': {}}
    presencia = conocidos.setdefault('presencia', {})

    eventos = []
    nuevos_disp = 0
    reconectados = 0
    macs_ahora = set()
    for d in dispositivos:
        macs_ahora.add(d['mac'])
        es_nuevo = (d['mac'] not in conocidos['devices']) and not primera_vez
        etiqueta = conocidos['devices'].get(d['mac']) or d['hostname'] or ''
        fab = oui.fabricante(d['mac'])
        antes = presencia.get(d['mac'])
        estado = 'presente'
        if es_nuevo:
            nuevos_disp += 1
        elif not primera_vez and antes is not None and antes.get('presente') is False:
            estado = 'reconectado'
            reconectados += 1
        eventos.append({
            'timestamp': ahora, 'kind': 'net_device', 'source': 'network', 'host': host,
            'src_ip': d['ip'],
            'details': {'mac': d['mac'], 'hostname': d['hostname'][:60],
                        'etiqueta': etiqueta[:60], 'fabricante': fab,
                        'nuevo': bool(es_nuevo), 'estado': estado, 'ultima_vez': ahora},
        })
        presencia[d['mac']] = {'ultima_vez': ahora, 'presente': True, 'ip': d['ip'],
                               'fabricante': fab, 'etiqueta': etiqueta[:60]}

    # Presencia: equipos conocidos que estaban y ya NO aparecen = se desconectaron.
    desconectados = 0
    if not primera_vez:
        for mac, info in list(presencia.items()):
            if mac not in macs_ahora and info.get('presente') is True:
                desconectados += 1
                info['presente'] = False
                eventos.append({
                    'timestamp': ahora, 'kind': 'net_device', 'source': 'network', 'host': host,
                    'src_ip': info.get('ip', '') or '0.0.0.0',
                    'details': {'mac': mac, 'hostname': '', 'etiqueta': info.get('etiqueta', ''),
                                'fabricante': info.get('fabricante', ''), 'nuevo': False,
                                'estado': 'desconectado', 'ultima_vez': info.get('ultima_vez', ahora)},
                })

    nuevos_puerto = 0
    for p in puertos:
        es_nuevo = (p['port'] not in conocidos['ports']) and not primera_vez
        if es_nuevo:
            nuevos_puerto += 1
        eventos.append({
            'timestamp': ahora, 'kind': 'port_listening', 'source': 'windows' if _es_windows() else 'linux',
            'host': host, 'dst_port': p['port'], 'process': str(p['pid'] or ''),
            'details': {'pid': p['pid'], 'servicio': servicio_de(p['port']),
                        'expuesto': bool(p['expuesto']), 'nuevo': bool(es_nuevo)},
        })

    for c in entrantes:
        eventos.append({
            'timestamp': ahora, 'kind': 'inbound_connection',
            'source': 'windows' if _es_windows() else 'linux', 'host': host,
            'src_ip': c['remote_ip'], 'dst_port': c['local_port'], 'process': str(c['pid'] or ''),
            'details': {'pid': c['pid'], 'servicio': servicio_de(c['local_port'])},
        })

    # Aprende lo visto (para no repetir avisos). El usuario puede revisarlo.
    for d in dispositivos:
        conocidos['devices'].setdefault(d['mac'], d['hostname'] or '')
    conocidos['ports'].update(p['port'] for p in puertos)
    guardar_conocidos(ruta_conocidos, conocidos)

    normalizados = []
    for e in eventos:
        try:
            normalizados.append(normalize(e))
        except ValidationError:
            continue   # un dato raro no debe tumbar la foto completa

    resumen = _resumen_claro(primera_vez, len(dispositivos), len(puertos),
                             len(entrantes), nuevos_disp, nuevos_puerto)
    return normalizados, resumen


def _es_windows():
    import os
    return os.name == 'nt'


# --- Recolector de procesos (multiplataforma) -------------------------------
def leer_procesos():
    """Foto de los procesos en ejecución como eventos 'process_start'.

    En Windows reutiliza el colector PowerShell ya existente; en Linux lee
    /proc directamente (sin dependencias). Devuelve eventos normalizados.
    """
    return _procesos_windows() if _es_windows() else _procesos_linux()


def _procesos_linux():
    host = socket.gethostname() or 'EQUIPO'
    ahora = datetime.now(timezone.utc).isoformat(timespec='seconds')
    proc = Path('/proc')
    nombres = {}
    crudos = []
    try:
        pids = [p.name for p in proc.iterdir() if p.name.isdigit()]
    except OSError:
        return []
    for pid in pids:
        try:
            stat = (proc / pid / 'stat').read_text()
            nombre = stat[stat.find('(') + 1:stat.rfind(')')]
            resto = stat[stat.rfind(')') + 2:].split()
            ppid = resto[1] if len(resto) > 1 else ''
            cmd = (proc / pid / 'cmdline').read_bytes().replace(b'\x00', b' ').decode('utf-8', 'replace').strip()
        except (OSError, IndexError, ValueError):
            continue
        nombres[pid] = nombre
        crudos.append({'pid': pid, 'nombre': nombre, 'ppid': ppid, 'cmd': cmd})
    eventos = []
    for c in crudos:
        e = {'timestamp': ahora, 'kind': 'process_start', 'source': 'linux', 'host': host,
             'process': c['nombre'][:120], 'parent_process': nombres.get(c['ppid'], '')[:120],
             'details': {'pid': int(c['pid']), 'ppid': c['ppid'], 'cmdline': c['cmd'][:200]}}
        try:
            eventos.append(normalize(e))
        except ValidationError:
            continue
    return eventos


def _procesos_windows():
    import os, tempfile
    raiz = Path(__file__).resolve().parent.parent
    script = raiz / 'collectors' / 'windows_scan.ps1'
    if not script.exists():
        return []
    destino = Path(tempfile.gettempdir()) / 'vigia_procesos.jsonl'
    try:
        subprocess.run(['powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass',
                        '-File', str(script), '-OutputPath', str(destino)],
                       check=True, capture_output=True, timeout=120)
    except (OSError, subprocess.SubprocessError):
        return []
    eventos = []
    try:
        with destino.open('r', encoding='utf-8-sig') as fh:
            for linea in fh:
                if linea.strip():
                    try:
                        eventos.append(normalize(json.loads(linea)))
                    except (ValueError, ValidationError):
                        continue
    except OSError:
        return []
    return eventos


# --- Accesos (autenticación) en vivo: alimenta R07/R08 sin importar logs ----
# Lee los registros de acceso del propio sistema. En Linux suele requerir leer
# /var/log/auth.log (permiso de root); en Windows, el registro de Seguridad
# (requiere privilegios de administrador). Si no hay permiso, no falla: devuelve
# vacío. Los parsers son puros y se prueban por separado.
_RE_FALLO = re.compile(r'Failed password for (?:invalid user )?(\S+) from (\d{1,3}(?:\.\d{1,3}){3})')
_RE_OK = re.compile(r'Accepted \S+ for (\S+) from (\d{1,3}(?:\.\d{1,3}){3})')
_RE_ISO = re.compile(r'(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})')


def _ts_syslog(linea, anio):
    """Convierte la fecha de una línea de syslog a ISO. Formato 'Mon DD HH:MM:SS'
    (sin año) o un ISO al inicio (journalctl). Si no se puede, usa la hora actual."""
    m = _RE_ISO.match(linea.strip())
    if m:
        return f'{m.group(1)}T{m.group(2)}+00:00'
    try:
        d = datetime.strptime(f'{anio} {linea[:15]}', '%Y %b %d %H:%M:%S')
        return d.replace(tzinfo=timezone.utc).isoformat()
    except ValueError:
        return datetime.now(timezone.utc).isoformat(timespec='seconds')


def parse_auth_log(text, anio=None):
    """Analiza /var/log/auth.log (Linux) → accesos fallidos y correctos de SSH."""
    anio = anio or datetime.now().year
    salida = []
    for linea in (text or '').splitlines():
        m = _RE_FALLO.search(linea)
        kind = 'auth_failure'
        if not m:
            m = _RE_OK.search(linea)
            kind = 'auth_success'
        if not m:
            continue
        salida.append({'timestamp': _ts_syslog(linea, anio), 'kind': kind,
                       'user': m.group(1)[:60], 'src_ip': m.group(2)})
    return salida


def parse_winevent_accesos(text):
    """Analiza las líneas JSON del registro de Seguridad de Windows (4624/4625).

    4625 = acceso fallido; 4624 = acceso correcto (solo tipo 3=red y 10=RDP, que
    son los que vienen de otra máquina). Ignora loopback y direcciones vacías.
    """
    salida = []
    for linea in (text or '').splitlines():
        linea = linea.strip()
        if not linea.startswith('{'):
            continue
        try:
            o = json.loads(linea)
        except ValueError:
            continue
        ip = (o.get('Ip') or '').strip()
        if ip in ('', '-', '::1') or ip.startswith('127.'):
            continue
        idn = str(o.get('Id', ''))
        if idn == '4625':
            kind = 'auth_failure'
        elif idn == '4624':
            if str(o.get('Type', '')) not in ('3', '10'):
                continue
            kind = 'auth_success'
        else:
            continue
        ts = (o.get('Time') or '').strip() or datetime.now(timezone.utc).isoformat(timespec='seconds')
        salida.append({'timestamp': ts, 'kind': kind,
                       'user': (o.get('User') or '')[:60], 'src_ip': ip})
    return salida


def _norm_accesos(crudos, source, host):
    eventos = []
    for c in crudos:
        try:
            eventos.append(normalize({
                'timestamp': c['timestamp'], 'kind': c['kind'], 'source': source,
                'host': host, 'user': c.get('user', ''), 'src_ip': c.get('src_ip', ''),
                'details': {'acceso_en_vivo': True}}))
        except ValidationError:
            continue
    return eventos


def leer_accesos():
    """Foto de los accesos recientes como eventos auth_failure/auth_success."""
    return _accesos_windows() if _es_windows() else _accesos_linux()


def _accesos_linux():
    host = socket.gethostname() or 'EQUIPO'
    crudos = []
    for ruta in ('/var/log/auth.log', '/var/log/secure'):
        try:
            lineas = Path(ruta).read_text(errors='replace').splitlines()[-3000:]
        except OSError:
            continue
        crudos += parse_auth_log('\n'.join(lineas))
    return _norm_accesos(crudos, 'linux', host)


def _accesos_windows():
    host = socket.gethostname() or 'EQUIPO'
    ps = (
        "$ev=Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625} "
        "-MaxEvents 300 -ErrorAction SilentlyContinue;"
        "foreach($e in $ev){$x=[xml]$e.ToXml();$d=@{};"
        "foreach($n in $x.Event.EventData.Data){$d[$n.Name]=$n.'#text'};"
        "[pscustomobject]@{Id=$e.Id;Time=$e.TimeCreated.ToString('o');"
        "Ip=$d['IpAddress'];User=$d['TargetUserName'];Type=$d['LogonType']}|ConvertTo-Json -Compress}"
    )
    salida = _ejecutar(['powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', ps], timeout=30)
    return _norm_accesos(parse_winevent_accesos(salida), 'windows', host)


# --- Persistencia: tareas programadas, cron y arranque automático -----------
# Patrón "aprender y avisar": la primera vez memoriza lo que hay (sin alarmar) y
# luego solo avisa de un mecanismo de persistencia NUEVO (señal de malware que
# quiere sobrevivir a reinicios). Parsers puros + recolectores aislados por SO.
def parse_crontab(text, origen='cron de usuario'):
    """Extrae las tareas de un crontab (crontab -l, /etc/crontab, /etc/cron.d)."""
    items = []
    for linea in (text or '').splitlines():
        s = linea.strip()
        if not s or s.startswith('#') or '=' in s.split(' ', 1)[0]:
            continue   # comentarios y variables de entorno (p. ej. PATH=...)
        if s.startswith('@'):
            partes = s.split(None, 1)
            cmd = partes[1] if len(partes) > 1 else ''
        else:
            campos = s.split(None, 5)
            if len(campos) < 6:
                continue
            cmd = campos[5]
        if cmd:
            items.append({'tipo': 'cron', 'nombre': origen, 'comando': cmd[:200]})
    return items


def parse_autostart(text, nombre):
    """Extrae el comando 'Exec=' de un archivo .desktop de autostart (Linux)."""
    for linea in (text or '').splitlines():
        s = linea.strip()
        if s.startswith('Exec='):
            cmd = s[5:].strip()
            if cmd:
                return [{'tipo': 'arranque automático', 'nombre': nombre, 'comando': cmd[:200]}]
    return []


def parse_persistencia_json(text):
    """Analiza las líneas JSON de persistencia de Windows (tareas y claves Run)."""
    items = []
    for linea in (text or '').splitlines():
        linea = linea.strip()
        if not linea.startswith('{'):
            continue
        try:
            o = json.loads(linea)
        except ValueError:
            continue
        cmd = (o.get('Comando') or '').strip()
        nombre = (o.get('Nombre') or '').strip()
        if not nombre:
            continue
        items.append({'tipo': (o.get('Tipo') or 'persistencia').strip(),
                      'nombre': nombre, 'comando': cmd[:200]})
    return items


def cargar_persistencia(ruta):
    try:
        return set(json.loads(Path(ruta).read_text(encoding='utf-8')).get('items', []))
    except (OSError, ValueError, TypeError):
        return None


def guardar_persistencia(ruta, conocidos):
    Path(ruta).parent.mkdir(parents=True, exist_ok=True)
    Path(ruta).write_text(json.dumps({'items': sorted(conocidos)}, ensure_ascii=False, indent=2),
                          encoding='utf-8')


def _persistencia_linux():
    items = []
    items += parse_crontab(_ejecutar(['crontab', '-l']), 'cron de usuario')
    try:
        items += parse_crontab(Path('/etc/crontab').read_text(errors='replace'), '/etc/crontab')
    except OSError:
        pass
    try:
        for f in sorted(Path('/etc/cron.d').iterdir()):
            if f.is_file():
                items += parse_crontab(f.read_text(errors='replace'), f'/etc/cron.d/{f.name}')
    except OSError:
        pass
    try:
        auto = Path.home() / '.config' / 'autostart'
        for f in sorted(auto.glob('*.desktop')):
            items += parse_autostart(f.read_text(errors='replace'), f.name)
    except OSError:
        pass
    return items


def _persistencia_windows():
    ps = (
        "Get-ScheduledTask | ForEach-Object{$a=($_.Actions|ForEach-Object{$_.Execute}) -join ' ';"
        "[pscustomobject]@{Tipo='tarea programada';Nombre=$_.TaskName;Comando=$a}|ConvertTo-Json -Compress};"
        "'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',"
        "'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'|ForEach-Object{$p=$_;if(Test-Path $p){"
        "(Get-ItemProperty $p).PSObject.Properties|Where-Object{$_.Name -notlike 'PS*'}|ForEach-Object{"
        "[pscustomobject]@{Tipo='arranque automatico';Nombre=$_.Name;Comando=[string]$_.Value}|ConvertTo-Json -Compress}}}"
    )
    salida = _ejecutar(['powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', ps], timeout=45)
    return parse_persistencia_json(salida)


def leer_persistencia(ruta='data/persistencia_conocida.json'):
    """Foto de los mecanismos de persistencia; avisa solo de los NUEVOS."""
    host = socket.gethostname() or 'EQUIPO'
    ahora = datetime.now(timezone.utc).isoformat(timespec='seconds')
    items = _persistencia_windows() if _es_windows() else _persistencia_linux()
    conocidos = cargar_persistencia(ruta)
    primera_vez = conocidos is None
    if primera_vez:
        conocidos = set()
    eventos = []
    for it in items:
        ident = f"{it['tipo']}|{it['nombre']}|{it['comando']}"
        nuevo = (ident not in conocidos) and not primera_vez
        conocidos.add(ident)
        try:
            eventos.append(normalize({
                'timestamp': ahora, 'kind': 'persistence',
                'source': 'windows' if _es_windows() else 'linux', 'host': host,
                'process': it['comando'][:120],
                'details': {'tipo': it['tipo'], 'nombre': it['nombre'][:120],
                            'comando': it['comando'][:200], 'nuevo': nuevo}}))
        except ValidationError:
            continue
    guardar_persistencia(ruta, conocidos)
    return eventos


def _resumen_claro(primera_vez, n_disp, n_puertos, n_entr, nuevos_disp, nuevos_puerto):
    if primera_vez:
        return (f'Primer vistazo: aprendí {n_disp} dispositivo(s) en tu red y '
                f'{n_puertos} puerto(s) de tu equipo como "lo normal". '
                f'A partir de ahora te avisaré de lo que aparezca nuevo.')
    partes = [f'{n_disp} dispositivo(s) en la red', f'{n_puertos} puerto(s) a la escucha']
    if n_entr:
        partes.append(f'{n_entr} conexión(es) entrante(s)')
    aviso = ''
    if nuevos_disp or nuevos_puerto:
        aviso = ' | NUEVO: ' + ', '.join(
            x for x in (f'{nuevos_disp} dispositivo(s)' if nuevos_disp else '',
                        f'{nuevos_puerto} puerto(s)' if nuevos_puerto else '') if x)
    return 'Vistazo: ' + ', '.join(partes) + '.' + aviso
