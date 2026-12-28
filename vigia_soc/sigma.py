# SPDX-License-Identifier: Apache-2.0
"""Motor Sigma mínimo (subset) en biblioteca estándar — SIN dependencias.

Permite usar reglas estilo **Sigma** (el estándar abierto de reglas de detección)
contra la telemetría de VIGÍA-SOC. Carga reglas en JSON o en un **subconjunto de
YAML** y las evalúa por EVENTO individual.

LÍMITE HONESTO declarado (v1):
- Coincidencia por **evento individual**. Las correlaciones de Sigma (`count()`,
  `near`, temporales) NO están soportadas: las ventanas de VIGÍA-SOC son código
  Python (ver detection.py). Una regla con esos agregados se marca «no soportada».
- Modificadores soportados: `contains`, `startswith`, `endswith`, `all`, `re`,
  `cidr` (e igualdad, sin distinción de mayúsculas, como Sigma por defecto).
- El subset de YAML cubre la forma habitual de una regla `process_creation`:
  escalares, mapas anidados por indentación y listas `- item`. No admite anclas,
  multilínea ni flujo JSON embebido complejo.
"""
import ipaddress
import json
import re
from hashlib import sha256

# --- Mapeo de campos Sigma → campos del evento de VIGÍA-SOC ------------------
# Un valor str es un campo de primer nivel; una tupla ('details','k') entra en
# el dict details. Un campo fuera de este mapa hace la regla «no soportada».
MAPEO_CAMPOS = {
    'Image': 'process', 'NewProcessName': 'process', 'OriginalFileName': 'process',
    'ParentImage': 'parent_process', 'ParentProcessName': 'parent_process',
    'CommandLine': ('details', 'cmdline'), 'ProcessCommandLine': ('details', 'cmdline'),
    'ScriptBlockText': ('details', 'texto'),
    'User': 'user', 'TargetUserName': 'user', 'SubjectUserName': 'user',
    'DestinationIp': 'dst_ip', 'DestinationPort': 'dst_port',
    'SourceIp': 'src_ip', 'IpAddress': 'src_ip',
    'EventID': ('details', 'windows_event_id'),
    'TargetFilename': 'file_path', 'Filename': 'file_path',
}
_MOD_SOPORTADOS = {'contains', 'startswith', 'endswith', 'all', 're', 'cidr'}

# logsource (category/service) → kind de VIGÍA-SOC.
_LOGSOURCE = {
    ('category', 'process_creation'): 'process_start',
    ('category', 'powershell'): 'powershell_script',
    ('category', 'ps_script'): 'powershell_script',
    ('service', 'powershell'): 'powershell_script',
    ('service', 'powershell-classic'): 'powershell_script',
    ('category', 'network_connection'): 'net_connection',
}

# táctica ATT&CK (etiqueta attack.<tactica>) → fase de la Cyber Kill Chain.
_TACTICA_FASE = {
    'reconnaissance': 1, 'resource-development': 2, 'initial-access': 3,
    'execution': 4, 'persistence': 5, 'privilege-escalation': 5,
    'defense-evasion': 4, 'credential-access': 4, 'discovery': 1,
    'lateral-movement': 7, 'collection': 7, 'command-and-control': 6,
    'exfiltration': 7, 'impact': 7,
}


class SigmaError(ValueError):
    pass


# --- Carga de reglas ---------------------------------------------------------

def cargar(texto_o_dict):
    """Carga una regla desde un dict, JSON o un subset de YAML."""
    if isinstance(texto_o_dict, dict):
        return texto_o_dict
    texto = texto_o_dict
    try:
        return json.loads(texto)
    except (ValueError, TypeError):
        return _yaml_min(texto)


def _escalar(v):
    v = v.strip()
    if (v.startswith('"') and v.endswith('"')) or (v.startswith("'") and v.endswith("'")):
        return v[1:-1]
    if v.lower() in ('true', 'false'):
        return v.lower() == 'true'
    if re.fullmatch(r'-?\d+', v):
        return int(v)
    return v


def _yaml_min(texto):
    """Parser mínimo del subset de YAML de una regla Sigma (ver límites arriba)."""
    items = []
    for linea in texto.splitlines():
        if not linea.strip() or linea.strip().startswith('#'):
            continue
        indent = len(linea) - len(linea.lstrip(' '))
        items.append((indent, linea.strip()))
    pos = [0]

    def bloque(indent):
        if items[pos[0]][1].startswith('- '):
            lst = []
            while pos[0] < len(items) and items[pos[0]][0] == indent and items[pos[0]][1].startswith('- '):
                contenido = items[pos[0]][1][2:].strip()
                pos[0] += 1
                if contenido == '':
                    lst.append(bloque(items[pos[0]][0]))
                else:
                    lst.append(_escalar(contenido))
            return lst
        d = {}
        while pos[0] < len(items) and items[pos[0]][0] == indent and not items[pos[0]][1].startswith('- '):
            clave, _, val = items[pos[0]][1].partition(':')
            clave, val = clave.strip(), val.strip()
            pos[0] += 1
            if val == '':
                if pos[0] < len(items) and items[pos[0]][0] > indent:
                    d[clave] = bloque(items[pos[0]][0])
                else:
                    d[clave] = None
            else:
                d[clave] = _escalar(val)
        return d

    if not items:
        raise SigmaError('regla vacía')
    return bloque(items[0][0])


# --- Soporte (qué puede evaluar honestamente) --------------------------------

def _kind_de_logsource(regla):
    ls = regla.get('logsource') or {}
    for clave in ('category', 'service'):
        if ls.get(clave) is not None:
            return _LOGSOURCE.get((clave, str(ls[clave]).lower()))
    return None


def soportada(regla):
    """Devuelve (ok, motivo). No inventa: una regla con un campo o agregado no
    soportado se declara explícitamente (no se descarta en silencio)."""
    det = regla.get('detection') or {}
    if 'condition' not in det:
        return False, 'sin condition'
    cond = str(det['condition'])
    if any(x in cond for x in ('|', ' count', 'count(', '| near')):
        return False, 'agregado/correlación Sigma no soportado (count/near)'
    if _kind_de_logsource(regla) is None:
        return False, f'logsource no soportado: {regla.get("logsource")}'
    for nombre, sel in det.items():
        if nombre == 'condition':
            continue
        for mapa in (sel if isinstance(sel, list) else [sel]):
            if not isinstance(mapa, dict):
                return False, f'selección «{nombre}» con forma no soportada'
            for clave in mapa:
                campo, *mods = clave.split('|')
                if campo not in MAPEO_CAMPOS:
                    return False, f'campo no soportado: {campo}'
                for m in mods:
                    if m not in _MOD_SOPORTADOS:
                        return False, f'modificador no soportado: {m}'
    return True, ''


# --- Evaluación por evento ---------------------------------------------------

def _valor(evento, campo):
    m = MAPEO_CAMPOS.get(campo)
    if isinstance(m, tuple):
        return (evento.get(m[0]) or {}).get(m[1])
    return evento.get(m)


def _coincide(valor_evento, valores, mods):
    if valor_evento is None:
        return False
    s = str(valor_evento)
    if 'cidr' in mods:
        try:
            ip = ipaddress.ip_address(s)
            return any(ip in ipaddress.ip_network(str(v), strict=False) for v in valores)
        except ValueError:
            return False
    bajo = s.lower()

    def uno(v):
        v = str(v)
        if 're' in mods:
            return re.search(v, s) is not None
        vb = v.lower()
        if 'contains' in mods:
            return vb in bajo
        if 'startswith' in mods:
            return bajo.startswith(vb)
        if 'endswith' in mods:
            return bajo.endswith(vb)
        return bajo == vb

    return all(uno(v) for v in valores) if 'all' in mods else any(uno(v) for v in valores)


def _match_seleccion(sel, evento):
    if isinstance(sel, list):
        return any(_match_seleccion(s, evento) for s in sel)
    for clave, valores in sel.items():
        campo, *mods = clave.split('|')
        vals = valores if isinstance(valores, list) else [valores]
        if not _coincide(_valor(evento, campo), vals, set(mods)):
            return False
    return True


def _eval_condicion(cond, res):
    toks = cond.replace('(', ' ( ').replace(')', ' ) ').split()
    pos = [0]

    def peek():
        return toks[pos[0]] if pos[0] < len(toks) else None

    def eat():
        t = toks[pos[0]]
        pos[0] += 1
        return t

    def cuant(cantidad, objetivo):
        if objetivo == 'them':
            nombres = list(res)
        elif objetivo.endswith('*'):
            nombres = [n for n in res if n.startswith(objetivo[:-1])]
        else:
            nombres = [objetivo]
        verdaderos = sum(1 for n in nombres if res.get(n))
        if cantidad == 'all':
            return len(nombres) > 0 and verdaderos == len(nombres)
        return verdaderos >= int(cantidad)

    def atom():
        t = peek()
        if t == '(':
            eat()
            v = parse_or()
            if peek() == ')':
                eat()
            return v
        if (t == 'all' or (t and t.isdigit())) and pos[0] + 1 < len(toks) and toks[pos[0] + 1] == 'of':
            cantidad = eat()
            eat()  # 'of'
            return cuant(cantidad, eat())
        eat()
        return bool(res.get(t, False))

    def parse_not():
        if peek() == 'not':
            eat()
            return not parse_not()
        return atom()

    def parse_and():
        v = parse_not()
        while peek() == 'and':
            eat()
            v = parse_not() and v
        return v

    def parse_or():
        v = parse_and()
        while peek() == 'or':
            eat()
            v = parse_and() or v
        return v

    return parse_or()


def evaluar(regla, evento):
    """True si la regla Sigma casa con ESTE evento. False si no casa o no es
    soportada (usa soportada() aparte para saber el motivo)."""
    ok, _ = soportada(regla)
    if not ok:
        return False
    if evento.get('kind') != _kind_de_logsource(regla):
        return False
    det = regla['detection']
    res = {nombre: _match_seleccion(sel, evento)
           for nombre, sel in det.items() if nombre != 'condition'}
    return bool(_eval_condicion(str(det['condition']), res))


# --- Producción de alertas nativas de VIGÍA-SOC ------------------------------

def _fase(regla):
    for tag in regla.get('tags', []):
        t = str(tag).lower()
        if t.startswith('attack.'):
            fase = _TACTICA_FASE.get(t[len('attack.'):])
            if fase:
                return fase
    return 4  # Explotación por defecto (señal de ejecución)


def alertas_sigma(reglas, eventos):
    """Evalúa cada regla soportada contra cada evento y devuelve alertas VIGÍA."""
    salida, vistos = [], set()
    for regla in reglas:
        if not soportada(regla)[0]:
            continue
        nivel = str(regla.get('level') or 'medium').lower()
        sev = 'ALTA' if nivel in ('high', 'critical') else 'MEDIA'
        fase = _fase(regla)
        titulo = regla.get('title', '(sin título)')
        rid = 'SG:' + str(regla.get('id') or titulo)
        for ev in eventos:
            if not evaluar(regla, ev):
                continue
            ident = rid + '|' + ev['id']
            if ident in vistos:
                continue
            vistos.add(ident)
            salida.append({
                'id': sha256(ident.encode()).hexdigest()[:20], 'rule_id': rid,
                'phase': fase, 'severity': sev, 'title': 'Sigma: ' + titulo,
                'host': ev['host'], 'timestamp': ev['timestamp'],
                'summary': f'Coincidencia de regla Sigma «{titulo}» en {ev["host"]} '
                           f'(por evento individual, sin correlación temporal).',
                'recommendation': 'Revisa la regla Sigma y el evento: es una coincidencia de '
                                  'firma, no confirma intrusión. Correlaciona con otras señales.',
                'confianza': 'MEDIA', 'evidence': [ev['id']],
                'simulated': bool(ev.get('simulated')),
            })
    return salida


def cargar_carpeta(carpeta):
    """Carga todas las reglas .yml/.yaml/.json de una carpeta. Devuelve
    (reglas_soportadas, [(nombre, motivo)] no soportadas)."""
    from pathlib import Path
    reglas, descartadas = [], []
    for ruta in sorted(Path(carpeta).glob('*')):
        if ruta.suffix.lower() not in ('.yml', '.yaml', '.json'):
            continue
        try:
            regla = cargar(ruta.read_text(encoding='utf-8'))
        except (SigmaError, OSError, ValueError) as ex:
            descartadas.append((ruta.name, f'no se pudo leer: {ex}'))
            continue
        ok, motivo = soportada(regla)
        if ok:
            reglas.append(regla)
        else:
            descartadas.append((ruta.name, motivo))
    return reglas, descartadas
