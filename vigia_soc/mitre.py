# SPDX-License-Identifier: Apache-2.0
"""Mapeo de las reglas de VIGÍA-SOC al marco MITRE ATT&CK.

El objetivo es educativo y de contexto: situar cada señal dentro de ATT&CK
(táctica + técnica) para hablar el idioma común de un SOC profesional. El mapeo
NO afirma que un ataque ocurrió: una alerta sigue siendo una hipótesis que un
analista debe confirmar. Las reglas puramente informativas (un equipo conocido
que se reconecta o se desconecta) no mapean a ninguna técnica ofensiva: es lo
honesto.

Fuente de referencia: https://attack.mitre.org/ (ATT&CK for Enterprise).
"""

# rule_id -> tupla de (id_tecnica, nombre, tactica). Puede ser vacía.
TECNICAS = {
 'R01': (('T1046', 'Descubrimiento de servicios de red', 'Descubrimiento'),
         ('T1595', 'Escaneo activo', 'Reconocimiento')),
 'R02': (('T1566.001', 'Phishing: adjunto de spearphishing', 'Acceso inicial'),),
 'R03': (('T1059.001', 'Intérprete de comandos: PowerShell', 'Ejecución'),
         ('T1204.002', 'Ejecución por el usuario: archivo malicioso', 'Ejecución')),
 'R04': (('T1053.005', 'Tarea/trabajo programado: tarea programada', 'Persistencia'),
         ('T1053.003', 'Tarea/trabajo programado: cron', 'Persistencia')),
 'R05': (('T1071.001', 'Protocolo de capa de aplicación: protocolos web', 'Comando y control'),
         ('T1573', 'Canal cifrado', 'Comando y control')),
 'R06': (('T1485', 'Destrucción de datos', 'Impacto'),),  # cambios masivos ≠ cifrado (T1486)
 'R07': (('T1110.001', 'Fuerza bruta: adivinación de contraseñas', 'Acceso a credenciales'),),
 'R08': (('T1110', 'Fuerza bruta', 'Acceso a credenciales'),),
 'R09': (('T1565.001', 'Manipulación de datos: datos almacenados', 'Impacto'),),
 'R10': (('T1048', 'Exfiltración por protocolo alternativo', 'Exfiltración'),),
 'R11': (('T1027', 'Archivos o información ofuscados', 'Evasión de defensas'),
         ('T1140', 'Desofuscar/decodificar archivos o información', 'Evasión de defensas')),
 'R12': (),  # Dispositivo nuevo por DHCP (móvil/invitado) no es T1200: informativo.
 'R13': (('T1133', 'Servicios remotos externos', 'Acceso inicial'),),
 'R14': (('T1021', 'Servicios remotos', 'Movimiento lateral'),),
 'R15': (('T1543', 'Crear o modificar proceso del sistema', 'Persistencia'),),  # puerto a la escucha ≠ C2 (T1571)
 'R16': (),  # Equipo conocido reconectado: informativo, sin técnica ofensiva.
 'R17': (),  # Equipo conocido desconectado: informativo, sin técnica ofensiva.
 'R18': (('T1071', 'Protocolo de capa de aplicación', 'Comando y control'),),
 'R19': (('T1105', 'Transferencia de herramienta de entrada', 'Comando y control'),),
 'R20': (('T1543', 'Crear o modificar proceso del sistema', 'Persistencia'),
         ('T1053', 'Tarea/trabajo programado', 'Persistencia')),
 'R21': (('T1105', 'Transferencia de herramienta de entrada', 'Comando y control'),
         ('T1620', 'Carga reflexiva de código', 'Evasión de defensas'),
         ('T1059.001', 'Intérprete de comandos: PowerShell', 'Ejecución')),
 'R22': (('T1027', 'Archivos o información ofuscados', 'Evasión de defensas'),
         ('T1027.010', 'Ofuscación: ofuscación de comandos', 'Evasión de defensas'),
         ('T1059.001', 'Intérprete de comandos: PowerShell', 'Ejecución')),
 'R23': (('T1136', 'Crear cuenta', 'Persistencia'),
         ('T1098', 'Manipulación de cuentas', 'Persistencia')),
 'R24': (('T1562.001', 'Deteriorar defensas: desactivar o modificar herramientas', 'Evasión de defensas'),),
 'R25': (('T1070.001', 'Eliminación de indicadores: limpiar registro de eventos de Windows', 'Evasión de defensas'),),
 'R26': (('T1547.001', 'Ejecución al inicio: claves Run del registro / carpeta de inicio', 'Persistencia'),),
 'R27': (('T1562.001', 'Deteriorar defensas: desactivar o modificar herramientas', 'Evasión de defensas'),),
 'R28': (('T1546.003', 'Ejecución disparada por evento: suscripción de eventos WMI', 'Persistencia'),),
 'R29': (('T1046', 'Descubrimiento de servicios de red', 'Descubrimiento'),
         ('T1595', 'Escaneo activo', 'Reconocimiento')),
 'R30': (('T1490', 'Inhibir la recuperación del sistema', 'Impacto'),),
 # R31 es una detección del antivirus, no una técnica concreta: la táctica real
 # depende de la familia de malware que Defender nombró. Mapear a una técnica fija
 # afirmaría más de lo que sabemos, así que se deja sin técnica (es lo honesto).
 'R31': (),
}

# Orden canónico de las tácticas de ATT&CK (para ordenar la cobertura).
_ORDEN_TACTICAS = ('Reconocimiento', 'Desarrollo de recursos', 'Acceso inicial',
                   'Ejecución', 'Persistencia', 'Escalada de privilegios',
                   'Evasión de defensas', 'Acceso a credenciales', 'Descubrimiento',
                   'Movimiento lateral', 'Recolección', 'Comando y control',
                   'Exfiltración', 'Impacto')


def url(id_tecnica):
    """Enlace oficial a la técnica (o subtécnica) en attack.mitre.org."""
    base, _, sub = id_tecnica.partition('.')
    ruta = f'https://attack.mitre.org/techniques/{base}'
    return f'{ruta}/{sub}' if sub else ruta


def tecnicas(rule_id):
    """Lista de técnicas ATT&CK de una regla: [{id, nombre, tactica, url}]."""
    return [{'id': tid, 'nombre': nombre, 'tactica': tactica, 'url': url(tid)}
            for tid, nombre, tactica in TECNICAS.get(rule_id, ())]


def enriquecer(alertas):
    """Devuelve COPIAS de las alertas con una clave 'mitre' (no muta la entrada)."""
    return [{**a, 'mitre': tecnicas(a.get('rule_id'))} for a in alertas]


def cobertura(alertas):
    """Resumen de técnicas y tácticas ATT&CK observadas en un conjunto de alertas.

    Agrupa por técnica única (una técnica vista por varias reglas se cuenta una
    vez) y lista qué reglas la activaron, además de las tácticas cubiertas.
    """
    por_tecnica = {}
    for a in alertas:
        rid = a.get('rule_id')
        for t in tecnicas(rid):
            entrada = por_tecnica.setdefault(
                t['id'], {'id': t['id'], 'nombre': t['nombre'],
                          'tactica': t['tactica'], 'url': t['url'], 'reglas': []})
            if rid not in entrada['reglas']:
                entrada['reglas'].append(rid)
    tecs = sorted(por_tecnica.values(),
                  key=lambda t: (_indice_tactica(t['tactica']), t['id']))
    tacticas = sorted({t['tactica'] for t in tecs}, key=_indice_tactica)
    return {'tecnicas': tecs, 'tacticas': tacticas, 'total': len(tecs)}


def _indice_tactica(tactica):
    try:
        return _ORDEN_TACTICAS.index(tactica)
    except ValueError:
        return len(_ORDEN_TACTICAS)
