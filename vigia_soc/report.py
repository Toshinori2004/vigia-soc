# SPDX-License-Identifier: Apache-2.0
"""Informe ejecutivo de seguridad en HTML autocontenido (sin dependencias).

Un solo archivo .html que se abre en cualquier navegador y se guarda como PDF
con «Imprimir → Guardar como PDF». Pensado para una persona que decide: resume
qué pasó, con qué severidad y confianza, en qué fase de la Cyber Kill Chain, y
cómo se ubica en MITRE ATT&CK. Mantiene el alcance honesto del proyecto: una
alerta es una hipótesis que un analista debe confirmar; VIGÍA-SOC no ejecuta
ninguna acción.

Todo el texto dinámico se escapa con html.escape: el informe nunca inyecta HTML
proveniente de un evento o de una alerta.
"""
from datetime import datetime, timezone
from html import escape
from pathlib import Path

from .detection import PHASES, RULES
from . import mitre

_SEV_ORDEN = {'ALTA': 0, 'MEDIA': 1, 'BAJA': 2}


def _e(valor):
    return escape(str(valor), quote=True)


def _tarjeta(valor, etiqueta, clase=''):
    return (f'<div class="card {clase}">'
            f'<div class="card-num">{_e(valor)}</div>'
            f'<div class="card-lbl">{_e(etiqueta)}</div></div>')


def _conteo(lista, clave, nombre):
    return {str(d[clave]): d['n'] for d in lista} if lista else {}


def informe_html(stats, alertas, *, host=None, version='', generado=None):
    """Devuelve el informe ejecutivo como una cadena HTML completa."""
    generado = generado or datetime.now(timezone.utc).astimezone()
    if hasattr(generado, 'strftime'):
        generado_txt = generado.strftime('%Y-%m-%d %H:%M')
    else:
        generado_txt = str(generado)

    sev = _conteo(stats.get('severities'), 'severity', 'sev')
    conf = _conteo(stats.get('confianzas'), 'confianza', 'conf')
    fases = _conteo(stats.get('phases'), 'phase', 'fase')
    simulados = stats.get('simulated_events', 0)
    total_alertas = stats.get('alerts', len(alertas))
    modo = 'Demostración (datos de laboratorio)' if simulados and simulados >= stats.get('events', 0) else 'Datos reales de este equipo'

    cob = mitre.cobertura(alertas)
    alertas_ord = sorted(
        alertas,
        key=lambda a: (_SEV_ORDEN.get(a.get('severity'), 9), a.get('timestamp', '')),
        reverse=False)

    # --- Tarjetas de resumen ------------------------------------------------
    tarjetas = [
        _tarjeta(stats.get('events', 0), 'Eventos analizados'),
        _tarjeta(total_alertas, 'Alertas'),
        _tarjeta(sev.get('ALTA', 0), 'Severidad ALTA', 'alta'),
        _tarjeta(sev.get('MEDIA', 0), 'Severidad MEDIA', 'media'),
        _tarjeta(conf.get('ALTA', 0), 'Confianza ALTA'),
        _tarjeta(stats.get('hosts', 0), 'Equipos'),
    ]

    # --- Distribución por fase (Cyber Kill Chain) ---------------------------
    filas_fase = []
    for i, nombre in enumerate(PHASES, start=1):
        n = fases.get(str(i), 0)
        barra = '█' * min(n, 40)
        filas_fase.append(
            f'<tr><td class="num">{i}</td><td>{_e(nombre)}</td>'
            f'<td class="num">{n}</td><td class="bar">{barra}</td></tr>')

    # --- Cobertura MITRE ATT&CK --------------------------------------------
    if cob['tecnicas']:
        filas_mitre = ''.join(
            f'<tr><td><a href="{_e(t["url"])}" rel="noopener noreferrer">{_e(t["id"])}</a></td>'
            f'<td>{_e(t["nombre"])}</td><td>{_e(t["tactica"])}</td>'
            f'<td class="reglas">{_e(", ".join(t["reglas"]))}</td></tr>'
            for t in cob['tecnicas'])
        tacticas_txt = _e(', '.join(cob['tacticas']))
        bloque_mitre = (
            f'<p class="muted">{cob["total"]} técnica(s) en {len(cob["tacticas"])} '
            f'táctica(s): {tacticas_txt}.</p>'
            '<table class="tbl"><thead><tr><th>Técnica</th><th>Nombre</th>'
            '<th>Táctica</th><th>Reglas</th></tr></thead><tbody>'
            f'{filas_mitre}</tbody></table>')
    else:
        bloque_mitre = '<p class="muted">Sin técnicas ATT&amp;CK en este periodo.</p>'

    # --- Detalle de alertas -------------------------------------------------
    if alertas_ord:
        filas = []
        for a in alertas_ord:
            rid = a.get('rule_id', '')
            tecs = mitre.tecnicas(rid)
            tecs_txt = ', '.join(t['id'] for t in tecs) or '—'
            sim = ' <span class="tag-sim">sim</span>' if a.get('simulated') else ''
            sev_clase = a.get('severity', '').lower()
            conf_clase = a.get('confianza', '').lower()
            filas.append(
                '<tr>'
                f'<td class="nowrap">{_e(a.get("timestamp", ""))}</td>'
                f'<td>{_e(rid)}</td>'
                f'<td>{_e(a.get("title", ""))}{sim}<div class="res">{_e(a.get("summary", ""))}</div></td>'
                f'<td>{_e(a.get("host", ""))}</td>'
                f'<td><span class="pill {sev_clase}">{_e(a.get("severity", ""))}</span></td>'
                f'<td><span class="pill c-{conf_clase}">{_e(a.get("confianza", ""))}</span></td>'
                f'<td class="nowrap">{_e(tecs_txt)}</td>'
                f'<td class="rec">{_e(a.get("recommendation", ""))}</td>'
                '</tr>')
        tabla_alertas = (
            '<table class="tbl alertas"><thead><tr><th>Fecha (UTC)</th><th>Regla</th>'
            '<th>Alerta</th><th>Equipo</th><th>Severidad</th><th>Confianza</th>'
            '<th>ATT&amp;CK</th><th>Recomendación</th></tr></thead><tbody>'
            f'{"".join(filas)}</tbody></table>')
    else:
        tabla_alertas = '<p class="ok">Sin alertas en este periodo. El sistema está tranquilo.</p>'

    host_txt = _e(host) if host else 'varios / no especificado'

    return f'''<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>VIGÍA-SOC — Informe ejecutivo de seguridad</title>
<style>
  :root {{
    --tinta:#1f2733; --suave:#5b6675; --linea:#e2e6ec; --fondo:#ffffff;
    --panel:#f7f9fc; --acento:#1b4965; --alta:#b3261e; --media:#8a5a00;
    --ok:#1b7f4b;
  }}
  * {{ box-sizing:border-box; }}
  body {{ font-family:'Segoe UI',system-ui,Arial,sans-serif; color:var(--tinta);
    background:var(--fondo); margin:0; line-height:1.5; font-size:14px; }}
  .wrap {{ max-width:960px; margin:0 auto; padding:32px 28px 64px; }}
  header.port {{ border-bottom:2px solid var(--acento); padding-bottom:18px; margin-bottom:8px; }}
  .marca {{ font-size:13px; letter-spacing:3px; color:var(--acento); font-weight:700; }}
  h1 {{ font-size:27px; margin:6px 0 4px; }}
  h2 {{ font-size:17px; margin:34px 0 10px; color:var(--acento); }}
  .meta {{ color:var(--suave); font-size:13px; }}
  .meta b {{ color:var(--tinta); font-weight:600; }}
  .cards {{ display:flex; flex-wrap:wrap; gap:12px; margin-top:16px; }}
  .card {{ flex:1 1 140px; background:var(--panel); border:1px solid var(--linea);
    border-radius:10px; padding:14px 16px; }}
  .card-num {{ font-size:28px; font-weight:700; }}
  .card-lbl {{ color:var(--suave); font-size:12px; margin-top:2px; }}
  .card.alta .card-num {{ color:var(--alta); }}
  .card.media .card-num {{ color:var(--media); }}
  table.tbl {{ width:100%; border-collapse:collapse; font-size:13px; margin-top:6px; }}
  .tbl th {{ text-align:left; background:var(--panel); border-bottom:2px solid var(--linea);
    padding:8px 10px; font-size:12px; color:var(--suave); text-transform:uppercase; letter-spacing:.4px; }}
  .tbl td {{ padding:8px 10px; border-bottom:1px solid var(--linea); vertical-align:top; }}
  .tbl td.num {{ text-align:right; font-variant-numeric:tabular-nums; }}
  .bar {{ color:var(--acento); font-family:monospace; letter-spacing:-1px; }}
  .nowrap {{ white-space:nowrap; }}
  .res {{ color:var(--suave); font-size:12px; margin-top:3px; }}
  .rec {{ color:var(--suave); font-size:12px; }}
  .reglas {{ font-family:monospace; color:var(--suave); }}
  .pill {{ display:inline-block; padding:2px 9px; border-radius:999px; font-size:11px;
    font-weight:700; border:1px solid var(--linea); }}
  .pill.alta {{ background:#fdeceb; color:var(--alta); border-color:#f3c9c6; }}
  .pill.media {{ background:#fbf3e3; color:var(--media); border-color:#ecd9ad; }}
  .pill.c-alta {{ background:#eaf4ef; color:var(--ok); border-color:#c4e2d2; }}
  .pill.c-media {{ background:#eef1f6; color:var(--suave); }}
  .pill.c-baja {{ background:#f2f3f5; color:var(--suave); }}
  .tag-sim {{ font-size:10px; background:#eef1f6; color:var(--suave); padding:1px 6px;
    border-radius:4px; margin-left:6px; }}
  a {{ color:var(--acento); }}
  .muted {{ color:var(--suave); }}
  .ok {{ color:var(--ok); font-weight:600; }}
  .aviso {{ margin-top:36px; background:var(--panel); border:1px solid var(--linea);
    border-radius:10px; padding:16px 18px; color:var(--suave); font-size:12.5px; }}
  .aviso b {{ color:var(--tinta); }}
  .btn-print {{ position:fixed; top:18px; right:18px; background:var(--acento); color:#fff;
    border:none; border-radius:8px; padding:10px 16px; font-size:13px; font-weight:600;
    cursor:pointer; box-shadow:0 2px 8px rgba(0,0,0,.14); }}
  footer {{ margin-top:30px; color:var(--suave); font-size:11.5px; text-align:center; }}
  @media print {{
    .btn-print {{ display:none; }}
    .wrap {{ max-width:none; padding:0; }}
    body {{ font-size:11.5px; }}
    h2 {{ margin-top:20px; }}
    .card {{ break-inside:avoid; }}
    tr {{ break-inside:avoid; }}
  }}
</style>
</head>
<body>
<button class="btn-print" onclick="window.print()">Imprimir / Guardar como PDF</button>
<div class="wrap">
  <header class="port">
    <div class="marca">VIGÍA-SOC</div>
    <h1>Informe ejecutivo de seguridad</h1>
    <div class="meta">
      Generado: <b>{_e(generado_txt)}</b> &nbsp;·&nbsp;
      Equipo: <b>{host_txt}</b> &nbsp;·&nbsp;
      Origen: <b>{_e(modo)}</b> &nbsp;·&nbsp;
      Versión: <b>{_e(version)}</b>
    </div>
  </header>

  <h2>Resumen ejecutivo</h2>
  <div class="cards">{''.join(tarjetas)}</div>

  <h2>Distribución por fase (Cyber Kill Chain)</h2>
  <table class="tbl"><thead><tr><th>#</th><th>Fase</th><th>Alertas</th><th></th></tr></thead>
  <tbody>{''.join(filas_fase)}</tbody></table>

  <h2>Cobertura MITRE ATT&amp;CK</h2>
  {bloque_mitre}

  <h2>Detalle de alertas</h2>
  {tabla_alertas}

  <div class="aviso">
    <b>Alcance y límites (lectura honesta).</b> Cada alerta es una <b>hipótesis</b>
    basada en reglas explicables, no una atribución de ataque: debe confirmarla una
    persona analista. VIGÍA-SOC <b>no ejecuta</b> ninguna acción de respuesta ni de
    contención; toda medida es una sugerencia que requiere aprobación humana y debe
    poder revertirse. El mapeo a MITRE ATT&amp;CK es orientativo y sirve para ubicar
    la señal dentro de un marco común, no para certificar una técnica. Las filas
    marcadas como «sim» provienen de datos de demostración de laboratorio.
  </div>

  <footer>VIGÍA-SOC · Centro de Operaciones de Seguridad · software libre (Apache-2.0)</footer>
</div>
</body>
</html>'''


def export_informe(stats, alertas, path, *, host=None, version='', generado=None):
    """Escribe el informe HTML en 'path' y devuelve el número de alertas incluidas."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(informe_html(stats, alertas, host=host, version=version, generado=generado),
                 encoding='utf-8')
    return len(alertas)
