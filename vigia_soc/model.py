# SPDX-License-Identifier: Apache-2.0
"""Contrato canónico: validación estricta, sin ejecutar datos externos."""
from datetime import datetime, timezone
from ipaddress import ip_address
import hashlib
import json

KINDS = frozenset({'auth_failure', 'auth_success', 'port_probe', 'email_attachment',
    'process_start', 'scheduled_task_created', 'cron_modified', 'net_connection',
    'file_change', 'bulk_write', 'outbound_transfer', 'encoded_payload',
    'net_device', 'port_listening', 'inbound_connection', 'persistence',
    'powershell_script', 'account_change', 'defense_status',
    'log_cleared', 'autorun', 'av_exclusion', 'wmi_persistence',
    'threat_detected'})
SOURCES = frozenset({'linux', 'windows', 'network', 'email', 'fim', 'lab'})

class ValidationError(ValueError):
    pass

def parse_time(raw):
    if not isinstance(raw, str) or len(raw) > 40:
        raise ValidationError('timestamp debe ser texto ISO-8601 con zona horaria')
    try:
        dt = datetime.fromisoformat(raw.replace('Z', '+00:00'))
    except (ValueError, TypeError) as ex:
        raise ValidationError('timestamp ISO-8601 inválido') from ex
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValidationError('timestamp requiere zona horaria (Z o ±HH:MM)')
    return dt.astimezone(timezone.utc)

def normalize(event):
    if not isinstance(event, dict):
        raise ValidationError('se espera un objeto JSON')
    kind = event.get('kind')
    source = event.get('source')
    if kind not in KINDS or source not in SOURCES:
        raise ValidationError('kind o source no admitido')
    dt = parse_time(event.get('timestamp'))
    result = {'timestamp': dt.isoformat(timespec='seconds'), 'kind': kind, 'source': source}
    for field in ('host', 'user', 'src_ip', 'dst_ip', 'file_path', 'process', 'parent_process', 'attachment'):
        val = event.get(field, '')
        if not isinstance(val, str) or len(val) > 300:
            raise ValidationError(f'{field} debe ser texto (máximo 300 caracteres)')
        result[field] = val.strip()
    if not result['host']:
        raise ValidationError('host obligatorio')
    for field in ('src_ip', 'dst_ip'):
        if result[field]:
            try:
                ip_address(result[field])
            except ValueError as ex:
                raise ValidationError(f'{field} no es IP válida') from ex
    port = event.get('dst_port', 0)
    if type(port) is not int or not 0 <= port <= 65535:
        raise ValidationError('dst_port fuera de rango')
    result['dst_port'] = port
    outgoing = event.get('bytes_out', 0)
    if type(outgoing) is not int or not 0 <= outgoing <= 10**15:
        raise ValidationError('bytes_out fuera de rango')
    result['bytes_out'] = outgoing
    if type(event.get('simulated', False)) is not bool:
        raise ValidationError('simulated debe ser booleano')
    result['simulated'] = event.get('simulated', False)
    details = event.get('details', {})
    if not isinstance(details, dict) or len(details) > 20:
        raise ValidationError('details debe ser un objeto simple (máx. 20 propiedades)')
    if any(not isinstance(k, str) or len(k) > 60 or type(v) not in (str, int, bool, float, type(None)) for k, v in details.items()):
        raise ValidationError('details solo admite valores escalares')
    if len(json.dumps(details, ensure_ascii=False)) > 2048:
        raise ValidationError('details excede 2 KiB')
    result['details'] = details
    body = json.dumps(result, sort_keys=True, ensure_ascii=False, separators=(',', ':'))
    result['id'] = hashlib.sha256(body.encode('utf-8')).hexdigest()[:24]
    return result
