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


def leer_dispositivos(barrido=False):
    """Lee la tabla ARP del sistema y devuelve los dispositivos de la red.
    Con barrido=True primero recorre la red para descubrir más equipos."""
    import os
    if barrido:
        barrido_arp()
    texto = _ejecutar(['arp', '-a'])
    if not texto and os.name != 'nt':
        texto = _ejecutar(['ip', 'neigh'])
    return parse_arp(texto)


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
                'ports': set(int(p) for p in datos.get('ports', []))}
    except (OSError, ValueError, TypeError):
        return None


def guardar_conocidos(ruta, conocidos):
    Path(ruta).parent.mkdir(parents=True, exist_ok=True)
    Path(ruta).write_text(json.dumps(
        {'devices': conocidos['devices'], 'ports': sorted(conocidos['ports'])},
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
        conocidos = {'devices': {}, 'ports': set()}

    eventos = []
    nuevos_disp = 0
    for d in dispositivos:
        es_nuevo = (d['mac'] not in conocidos['devices']) and not primera_vez
        etiqueta = conocidos['devices'].get(d['mac'], d['hostname'] or '')
        if es_nuevo:
            nuevos_disp += 1
        eventos.append({
            'timestamp': ahora, 'kind': 'net_device', 'source': 'network', 'host': host,
            'src_ip': d['ip'],
            'details': {'mac': d['mac'], 'hostname': d['hostname'][:60],
                        'etiqueta': etiqueta[:60], 'nuevo': bool(es_nuevo)},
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
