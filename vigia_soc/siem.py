# SPDX-License-Identifier: Apache-2.0
"""Interoperabilidad con SIEM y con el MITRE ATT&CK Navigator.

Convierte las alertas de VIGÍA-SOC a formatos que ingieren las plataformas de un
SOC profesional, SIN dependencias de terceros:

- **CEF** (Common Event Format): una línea por alerta, ingerible por
  ArcSight/Splunk/QRadar/Microsoft Sentinel.
- **NDJSON**: una alerta JSON por línea, enriquecida con su técnica ATT&CK, lista
  para Elastic/Wazuh/OpenSearch.
- **Capa del ATT&CK Navigator**: un `.json` que se carga en el Navigator oficial
  y pinta el mapa de calor de las técnicas detectadas.

El alcance honesto se mantiene: una alerta es una hipótesis, no una atribución.
"""
import json
from . import __version__
from . import mitre

# CEF severity va de 0 a 10; mapeo desde la severidad de VIGÍA-SOC.
_CEF_SEV = {'ALTA': 9, 'MEDIA': 5, 'BAJA': 3}
# Fases de la Cyber Kill Chain para la categoría del evento.
_FASES = ('Reconocimiento', 'Armamento', 'Entrega', 'Explotación',
          'Instalación', 'Comando y control', 'Acciones sobre objetivos')


def _cef_cabecera(valor):
    """Escapa un campo de la CABECERA CEF: solo '\\' y '|'."""
    return str(valor).replace('\\', '\\\\').replace('|', '\\|')


def _cef_ext(valor):
    """Escapa un valor de EXTENSIÓN CEF: '\\', '=' y saltos de línea."""
    return (str(valor).replace('\\', '\\\\').replace('=', '\\=')
            .replace('\n', ' ').replace('\r', ' ').replace('|', '\\|'))


def _tecnicas_ids(rule_id):
    return [t['id'] for t in mitre.tecnicas(rule_id)]


def to_cef(alertas, version=None):
    """Devuelve las alertas en CEF (Common Event Format), una línea por alerta."""
    version = version or __version__
    lineas = []
    for a in alertas:
        rid = a.get('rule_id', '')
        sev = _CEF_SEV.get(a.get('severity'), 5)
        cabecera = (f'CEF:0|VIGIA-SOC|VIGIA-SOC|{_cef_cabecera(version)}|'
                    f'{_cef_cabecera(rid)}|{_cef_cabecera(a.get("title", ""))}|{sev}')
        fase = a.get('phase')
        tecnicas = ' '.join(_tecnicas_ids(rid))
        ext = {
            'rt': a.get('timestamp', ''),
            'dhost': a.get('host', ''),
            'msg': a.get('summary', ''),
            'cat': _FASES[fase - 1] if isinstance(fase, int) and 1 <= fase <= 7 else '',
            'cs1Label': 'confianza', 'cs1': a.get('confianza', ''),
            'cs2Label': 'mitre_attack', 'cs2': tecnicas,
            'cs3Label': 'recomendacion', 'cs3': a.get('recommendation', ''),
        }
        pares = ' '.join(f'{k}={_cef_ext(v)}' for k, v in ext.items() if v != '')
        lineas.append(f'{cabecera}|{pares}')
    return '\n'.join(lineas)


def to_ndjson(alertas):
    """Devuelve las alertas como NDJSON (una por línea), enriquecidas con ATT&CK."""
    return '\n'.join(json.dumps(a, ensure_ascii=False) for a in mitre.enriquecer(alertas))


# Colores del mapa de calor del Navigator según cuántas reglas tocan la técnica.
_GRADIENTE = ['#ffe8e8', '#ff9a9a', '#e60d0d']


def navigator_layer(alertas, nombre='VIGÍA-SOC'):
    """Construye una capa del MITRE ATT&CK Navigator (formato layer 4.5).

    `score` = nº de reglas distintas que activaron la técnica; `comment` lista
    esas reglas. Se carga en https://mitre-attack.github.io/attack-navigator/.
    """
    cob = mitre.cobertura(alertas)
    maximo = max((len(t.get('reglas', [])) for t in cob['tecnicas']), default=1)
    tecnicas = []
    for t in cob['tecnicas']:
        reglas = t.get('reglas', [])
        score = len(reglas) or 1
        idx = min(int(score / max(1, maximo) * (len(_GRADIENTE) - 1)), len(_GRADIENTE) - 1)
        tecnicas.append({
            'techniqueID': t['id'],
            'score': score,
            'color': _GRADIENTE[idx],
            'comment': ', '.join(reglas),
            'enabled': True,
        })
    return {
        'name': nombre,
        'versions': {'attack': '14', 'navigator': '4.9.1', 'layer': '4.5'},
        'domain': 'enterprise-attack',
        'description': ('Técnicas detectadas por VIGÍA-SOC. Una alerta es una '
                        'hipótesis a confirmar, no una atribución de ataque.'),
        'techniques': tecnicas,
        'gradient': {'colors': [_GRADIENTE[0], _GRADIENTE[-1]], 'minValue': 0, 'maxValue': maximo},
        'legendItems': [{'label': 'Reglas que la activaron', 'color': _GRADIENTE[-1]}],
        'hideDisabled': True,
        'sorting': 3,
    }
