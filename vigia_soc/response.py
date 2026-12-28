# SPDX-License-Identifier: Apache-2.0
"""Respuesta y remediación GUIADA (human-in-the-loop).

VIGÍA-SOC **no ejecuta** ninguna de estas acciones: genera un plan de respuesta
sugerido por regla para que un analista lo apruebe y lo aplique manualmente.
Toda acción propuesta debe ser **reversible** y pasar por control de cambios.
Un bloqueo automático ante un falso positivo puede causar indisponibilidad; por
eso la contención siempre exige validación humana previa.
"""
from datetime import datetime, timezone
from pathlib import Path
from .detection import RULES, PHASES

BANNER = ('PLAN SUGERIDO — REQUIERE APROBACIÓN HUMANA. VIGÍA-SOC NO EJECUTA NINGUNA '
          'ACCIÓN. Toda medida debe ser reversible y pasar por control de cambios.')

# Playbook por regla: contención (acciones inmediatas, reversibles) y
# seguimiento (verificación/erradicación). Texto orientativo, nunca ejecutado.
PLAYBOOKS = {
 'R01': {'prioridad': 'Baja',
   'contencion': ['Confirmar con firewall/IDS si el origen del sondeo es conocido y autorizado.',
                  'Si no es autorizado, proponer una regla temporal de rate-limit para el origen (reversible).',
                  'Registrar el evento en el caso y notificar al equipo de red.'],
   'seguimiento': ['Revisar si el sondeo precede a intentos de autenticación o conexión.',
                   'Documentar los puertos sondeados y la ventana temporal.']},
 'R11': {'prioridad': 'Media',
   'contencion': ['Aislar el artefacto en almacenamiento controlado; no abrirlo ni ejecutarlo.',
                  'Analizarlo en una sandbox aislada sin red (fuera de este prototipo).',
                  'Si procede, bloquear en proxy/DNS el IOC extraído (dominio o URL) de forma reversible.'],
   'seguimiento': ['Buscar el mismo SHA-256 del artefacto en otros equipos.',
                   'Si se confirma malicioso, poner en cuarentena el adjunto y avisar al usuario receptor.']},
 'R02': {'prioridad': 'Media',
   'contencion': ['Poner el adjunto en cuarentena en el gateway de correo (reversible).',
                  'Verificar remitente y cabeceras; confirmar si otros usuarios lo recibieron.',
                  'No abrir el adjunto; analizarlo en sandbox.'],
   'seguimiento': ['Revisar reglas del filtro de correo para la extensión observada.',
                   'Concienciar al usuario sobre el adjunto recibido.']},
 'R03': {'prioridad': 'Alta',
   'contencion': ['Tras validación, aislar temporalmente el host de la red (contención reversible).',
                  'Capturar el árbol de procesos y la línea de comandos como evidencia.',
                  'Revisar políticas de macros y reglas de reducción de superficie (ASR).'],
   'seguimiento': ['Correlacionar con eventos de autenticación y red del mismo host.',
                   'Determinar si hubo ejecución efectiva o solo intento.']},
 'R07': {'prioridad': 'Media',
   'contencion': ['Aplicar bloqueo temporal de la cuenta o del origen tras superar el umbral (reversible).',
                  'Verificar la política de lockout y el estado de MFA.',
                  'Comprobar si la IP de origen figura en listas de amenazas.'],
   'seguimiento': ['Revisar si los fallos cesan tras el bloqueo.',
                   'Documentar la ventana temporal y el número de intentos.']},
 'R08': {'prioridad': 'Alta',
   'contencion': ['Forzar el cierre de sesión y el restablecimiento de credenciales de la cuenta afectada.',
                  'Exigir re-autenticación con MFA.',
                  'Revisar los accesos y acciones posteriores de esa sesión.'],
   'seguimiento': ['Validar si el acceso fue legítimo (viaje, horario, dispositivo).',
                   'Buscar movimiento lateral desde la cuenta.']},
 'R04': {'prioridad': 'Alta',
   'contencion': ['Validar si la tarea programada o cron corresponde a un cambio autorizado.',
                  'Si no está autorizado, deshabilitar la tarea (reversible) y conservar su definición como evidencia.',
                  'Revisar otros mecanismos de persistencia relacionados.'],
   'seguimiento': ['Identificar el proceso o usuario que creó la tarea.',
                   'Revisar el historial de control de cambios.']},
 'R09': {'prioridad': 'Alta',
   'contencion': ['Comparar el archivo con la copia de respaldo y el control de cambios autorizado.',
                  'Si el cambio no está autorizado, restaurar desde respaldo y preservar el alterado como evidencia.',
                  'Revisar qué proceso o usuario tuvo acceso de escritura.'],
   'seguimiento': ['Recalcular la línea base tras validar el cambio legítimo.',
                   'Verificar la integridad de archivos relacionados.']},
 'R05': {'prioridad': 'Alta',
   'contencion': ['Tras validación, bloquear el destino (IP:puerto) en proxy/firewall de forma reversible.',
                  'Identificar el proceso responsable de las conexiones periódicas.',
                  'Capturar el tráfico para análisis; no asumir C2 sin más señales.'],
   'seguimiento': ['Correlacionar con DNS y proxy para confirmar el patrón.',
                   'Revisar otros hosts con el mismo destino.']},
 'R06': {'prioridad': 'Alta',
   'contencion': ['Tras validación, suspender temporalmente el proceso o usuario responsable (reversible).',
                  'Verificar si corresponde a un backup o indexación legítima.',
                  'Revisar respaldos y la integridad de los archivos afectados.'],
   'seguimiento': ['Determinar el alcance de los archivos modificados.',
                   'Evaluar necesidad de restauración desde respaldo.']},
 'R10': {'prioridad': 'Media',
   'contencion': ['Revisar el destino y el volumen de la transferencia contra la línea base.',
                  'Si es anómalo, limitar o bloquear el flujo de salida de forma reversible.',
                  'Preservar los registros de la transferencia para análisis.'],
   'seguimiento': ['Identificar el proceso y el usuario de la transferencia.',
                   'Verificar si el destino es conocido y autorizado.']},
 'R21': {'prioridad': 'Alta',
   'contencion': ['Capturar la línea de comandos completa y el proceso padre como evidencia.',
                  'Tras validación, aislar el host de la red (contención reversible) si la descarga no es reconocida.',
                  'Bloquear en proxy/DNS la URL o dominio de descarga de forma reversible.'],
   'seguimiento': ['Determinar si la descarga se completó y qué se ejecutó.',
                   'Buscar el mismo patrón de comando en otros equipos.']},
 'R22': {'prioridad': 'Alta',
   'contencion': ['Conservar el bloque de script de PowerShell registrado como evidencia.',
                  'Identificar el proceso y el usuario que lanzaron el script.',
                  'Tras validación, aislar el host si la ofuscación no corresponde a una herramienta autorizada.'],
   'seguimiento': ['Activar/revisar el Script Block Logging para capturar más contexto.',
                   'Correlacionar con descargas de red y creación de procesos del mismo host.']},
 'R23': {'prioridad': 'Alta',
   'contencion': ['Verificar en control de cambios si la cuenta o la elevación fue autorizada.',
                  'Si no lo fue, deshabilitar la cuenta (reversible) y conservar su definición como evidencia.',
                  'Revisar los accesos y acciones realizados con esa cuenta.'],
   'seguimiento': ['Revisar quién creó la cuenta u otorgó los privilegios.',
                   'Buscar otros cambios de cuentas o grupos en la misma ventana.']},
 'R24': {'prioridad': 'Alta',
   'contencion': ['Reactivar el antivirus en tiempo real o el firewall tras validar que su apagado no fue autorizado.',
                  'Conservar el registro de quién y cuándo desactivó la protección.',
                  'Revisar actividad del host mientras la defensa estuvo apagada.'],
   'seguimiento': ['Confirmar que la protección quedó activa y estable.',
                   'Revisar políticas para impedir la desactivación no autorizada.']},
 'R25': {'prioridad': 'Alta',
   'contencion': ['Preservar como evidencia cualquier copia o reenvío de logs (SIEM, reenvío de eventos) previa al borrado.',
                  'Identificar la cuenta y el proceso que ejecutaron el borrado del registro.',
                  'Tras validación, aislar el host si el borrado no corresponde a un mantenimiento autorizado.'],
   'seguimiento': ['Reconstruir la actividad del host con otras fuentes (red, EDR, reenvío de eventos).',
                   'Activar el reenvío de registros a un sistema central para evitar pérdidas futuras.']},
 'R26': {'prioridad': 'Alta',
   'contencion': ['Conservar el valor de la clave Run/RunOnce y el archivo al que apunta como evidencia (no ejecutarlo).',
                  'Tras validación, eliminar la entrada de arranque automático (reversible, anota el valor original).',
                  'Analizar el archivo referenciado en un entorno aislado.'],
   'seguimiento': ['Determinar cómo se creó la entrada (proceso/usuario) y cuándo.',
                   'Buscar la misma entrada o archivo en otros equipos.']},
 'R27': {'prioridad': 'Media',
   'contencion': ['Verificar en control de cambios si la exclusión de Defender fue configurada por ti o por TI.',
                  'Si no es reconocida, quitar la exclusión (reversible) y analizar la ruta/proceso excluido.',
                  'Revisar si hay archivos sospechosos dentro de la ruta excluida.'],
   'seguimiento': ['Confirmar qué cuenta añadió la exclusión y cuándo.',
                   'Revisar políticas para controlar quién puede modificar las exclusiones del antivirus.']},
 'R28': {'prioridad': 'Alta',
   'contencion': ['Conservar la definición del consumidor y del filtro WMI como evidencia.',
                  'Tras validación, eliminar la suscripción de eventos WMI no reconocida (reversible).',
                  'Analizar el comando o script asociado en un entorno aislado.'],
   'seguimiento': ['Identificar cómo y cuándo se creó la suscripción WMI.',
                   'Buscar suscripciones WMI equivalentes en otros equipos del parque.']},
 'R29': {'prioridad': 'Media',
   'contencion': ['Identificar el origen del escaneo (IP) y si pertenece a tu red o es externo.',
                  'Si no es reconocido, bloquear el origen en el firewall/router (reversible).',
                  'Revisar qué puertos/servicios quedaron expuestos y cerrar los que no uses.'],
   'seguimiento': ['Confirmar si el escaneo fue una herramienta autorizada (inventario, auditoría).',
                   'Vigilar conexiones posteriores desde ese mismo origen hacia servicios abiertos.']},
 # --- Reglas del equipo doméstico (R12–R20) y ransomware (R30) ---------------
 'R12': {'prioridad': 'Media',
   'contencion': ['Identificar el dispositivo por su IP/MAC (fabricante) en el router.',
                  'Si no lo reconoces, cambiar la clave del WiFi y bloquearlo en el router (reversible).',
                  'Revisar la lista de equipos conectados para ver si hay otros desconocidos.'],
   'seguimiento': ['Si era tuyo, márcalo como conocido para dejar de recibir el aviso.',
                   'Activar el filtrado por MAC o una red de invitados si repite.']},
 'R13': {'prioridad': 'Alta',
   'contencion': ['Comprobar qué programa expone el servicio y si realmente lo necesitas abierto a la red.',
                  'Si no lo usas, cerrarlo o limitarlo a este equipo (localhost) con el firewall (reversible).',
                  'Revisar que no esté accesible desde internet (reenvío de puertos en el router).'],
   'seguimiento': ['Confirmar que el servicio quedó cerrado o restringido.',
                   'Vigilar conexiones entrantes a ese puerto tras el cambio.']},
 'R14': {'prioridad': 'Alta',
   'contencion': ['Confirmar si la conexión entrante es tuya (otro equipo de casa, control remoto que iniciaste).',
                  'Si no la reconoces, cerrar el servicio y, tras validar, bloquear el origen en el firewall (reversible).',
                  'Revisar el programa que atiende ese puerto como evidencia.'],
   'seguimiento': ['Identificar el proceso y el usuario de la conexión.',
                   'Vigilar si el mismo origen vuelve a conectarse.']},
 'R15': {'prioridad': 'Media',
   'contencion': ['Averiguar qué programa abrió el puerto nuevo a la escucha.',
                  'Si es desconocido, investigar el proceso responsable antes de cerrarlo.',
                  'Conservar el nombre del proceso y el puerto como evidencia.'],
   'seguimiento': ['Confirmar si corresponde a una instalación o actualización reciente que hiciste.',
                   'Si no lo reconoces, correlacionar con persistencia (R20) o arranque (R26).']},
 'R18': {'prioridad': 'Alta',
   'contencion': ['Bloquear la IP de amenaza en el firewall/router (reversible).',
                  'Identificar el proceso que la contactó y aislar el equipo si no lo reconoces.',
                  'Conservar el registro de la conexión como evidencia; un IOC es un indicio fuerte, confírmalo.'],
   'seguimiento': ['Buscar conexiones a la misma IP desde otros equipos de la red.',
                   'Revisar cómo llegó el contacto (navegador, correo, programa recién instalado).']},
 'R19': {'prioridad': 'Alta',
   'contencion': ['Aislar el archivo (no ejecutarlo) y conservarlo como evidencia.',
                  'Analizarlo en un entorno seguro, nunca abrirlo en el equipo de trabajo.',
                  'Revisar cómo llegó el archivo (descarga, correo, USB).'],
   'seguimiento': ['Buscar el mismo hash en otros equipos.',
                   'Si se confirma malicioso, ponerlo en cuarentena y avisar a quien lo recibió.']},
 'R20': {'prioridad': 'Alta',
   'contencion': ['Verificar quién creó la tarea/servicio/arranque; conservar su definición como evidencia.',
                  'Si no lo reconoces, deshabilitarlo (reversible, anota el valor original).',
                  'Analizar el programa o script al que apunta en un entorno aislado.'],
   'seguimiento': ['Determinar cómo y cuándo se creó la persistencia.',
                   'Buscar el mismo mecanismo en otros equipos del parque.']},
 'R30': {'prioridad': 'Alta',
   'contencion': ['Aislar el equipo de la red de inmediato; no reiniciar (perderías evidencia en memoria).',
                  'Identificar el proceso y el usuario que lanzaron el comando (vssadmin/wbadmin/bcdedit) como evidencia.',
                  'Si hay respaldos OFFLINE/inmutables, protegerlos antes de cualquier otra acción.'],
   'seguimiento': ['Buscar el mismo patrón de comando en otros equipos (movimiento previo al cifrado).',
                   'Revisar qué pasó minutos antes: descargas, PowerShell ofuscado, creación de cuentas.']},
 'R31': {'prioridad': 'Alta',
   'contencion': ['Confirmar en la consola de Microsoft Defender que la amenaza quedó en cuarentena o eliminada; si sigue "activa" o "pendiente", aislar el equipo de la red.',
                  'Conservar como evidencia el nombre de la amenaza, la ruta del archivo y, si está, su hash SHA-256 (no ejecutar el archivo).',
                  'Lanzar un análisis completo (full scan) del equipo para descartar otros artefactos relacionados.'],
   'seguimiento': ['Averiguar cómo llegó el archivo (descarga, correo, USB, software pirata) y revisar si quedó algo sin limpiar.',
                   'Buscar la misma amenaza o el mismo hash en otros equipos del parque.']},
}


def build_plan(alert):
    """Construye el plan de respuesta sugerido para una alerta. No ejecuta nada."""
    rid = alert['rule_id']
    book = PLAYBOOKS.get(rid, {'prioridad': 'Media', 'contencion': [], 'seguimiento': []})
    phase = alert.get('phase', RULES.get(rid, (0,))[0])
    return {
        'rule_id': rid,
        'title': alert.get('title', RULES.get(rid, (0, '', ''))[2] if rid in RULES else ''),
        'phase': phase,
        'phase_name': PHASES[phase - 1] if 1 <= phase <= len(PHASES) else '',
        'severity': alert.get('severity', ''),
        'prioridad': book['prioridad'],
        'host': alert.get('host', ''),
        'timestamp': alert.get('timestamp', ''),
        'contencion': list(book['contencion']),
        'seguimiento': list(book['seguimiento']),
        'nota': BANNER,
    }


def response_markdown(alerts):
    """Genera un plan de respuesta en Markdown para un conjunto de alertas."""
    order = {'ALTA': 0, 'MEDIA': 1}
    alerts = sorted(alerts, key=lambda a: (order.get(a.get('severity'), 9), a.get('timestamp', '')))
    now = datetime.now(timezone.utc).isoformat(timespec='seconds')
    out = ['# Plan de respuesta sugerido — VIGÍA-SOC',
           '',
           f'> {BANNER}',
           '',
           f'Generado: {now}  ·  Alertas: {len(alerts)}', '']
    for i, a in enumerate(alerts, 1):
        plan = build_plan(a)
        out.append(f'## {i}. {plan["rule_id"]} · {plan["title"]} '
                   f'({plan["severity"]}, prioridad {plan["prioridad"]})')
        out.append(f'- Fase: {plan["phase"]} {plan["phase_name"]}  ·  Host: {plan["host"]}  ·  {plan["timestamp"]}')
        out.append('')
        out.append('**Contención sugerida (requiere aprobación, reversible):**')
        out += [f'{j}. {s}' for j, s in enumerate(plan['contencion'], 1)] or ['_Sin pasos definidos._']
        out.append('')
        out.append('**Seguimiento / erradicación:**')
        out += [f'- {s}' for s in plan['seguimiento']] or ['_Sin pasos definidos._']
        out.append('')
    out.append('---')
    out.append('VIGÍA-SOC no ejecuta estas acciones. Son recomendaciones para un analista; '
               'la decisión y la aplicación son humanas y deben poder revertirse.')
    return '\n'.join(out)


def export_plan(alerts, path):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(response_markdown(alerts), encoding='utf-8')
    return len(alerts)
