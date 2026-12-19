'use strict';
let dashboardData = null;
const $ = id => document.getElementById(id);
const make = (tag, cls, value) => { const e=document.createElement(tag); if(cls)e.className=cls;if(value!==undefined)e.textContent=String(value);return e;};
const PHASE_COLORS = ['#3b6ea5','#51708f','#6a7f93','#b04f3a','#b07a2e','#2f7d73','#51607a'];
const PHASE_ICONS = [
 '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3"/></svg>',
 '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 8l-9-5-9 5v8l9 5 9-5V8z"/><path d="M3 8l9 5 9-5"/><path d="M12 13v8"/></svg>',
 '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 2L11 13"/><path d="M22 2l-7 20-4-9-9-4 20-7z"/></svg>',
 '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M13 2L3 14h7l-1 8 10-12h-7l1-8z"/></svg>',
 '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v12"/><path d="M7 10l5 5 5-5"/><path d="M5 21h14"/></svg>',
 '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4.9 11a7 7 0 0 1 14.2 0"/><path d="M7.8 14a3.5 3.5 0 0 1 8.4 0"/><circle cx="12" cy="18" r="1.3"/></svg>',
 '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="4"/><circle cx="12" cy="12" r="1"/></svg>'];
const METRIC_ICONS = [
 '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12h4l2.5 7 5-14 2.5 7h4"/></svg>',
 '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l9 16H3z"/><path d="M12 10v4"/><path d="M12 16.5h.01"/></svg>',
 '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8"/><path d="M12 16v4"/></svg>',
 '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l8 3v5c0 4.5-3.5 7.5-8 9-4.5-1.5-8-4.5-8-9V6z"/><path d="M9 11.5l2 2 4-4"/></svg>'];
const FORMAT = {port_probe:'Sondeo de puertos',auth_failure:'Inicio de sesión fallido',auth_success:'Inicio de sesión correcto',email_attachment:'Adjunto de correo',process_start:'Creación de proceso',scheduled_task_created:'Creación de tarea',cron_modified:'Cambio en cron',net_connection:'Conexión de red',file_change:'Cambio de archivo',bulk_write:'Escritura masiva',outbound_transfer:'Transferencia saliente',encoded_payload:'Artefacto codificado',net_device:'Dispositivo en la red',port_listening:'Puerto a la escucha',inbound_connection:'Conexión entrante',persistence:'Persistencia (tarea/arranque)',powershell_script:'PowerShell (script)',account_change:'Cuenta de usuario',defense_status:'Estado de defensa',log_cleared:'Borrado de registros',autorun:'Arranque automático',av_exclusion:'Exclusión de antivirus',wmi_persistence:'Persistencia WMI'};
function put(id, node) { $(id).replaceChildren(node); }
function renderMetrics(data){
 const stats=data.stats;
 const items=[['EVENTOS PROCESADOS',stats.events,'Registros válidos y persistidos','sec-eventos'],['ALERTAS GENERADAS',stats.alerts,'Hipótesis de detección, no incidentes confirmados','sec-alertas'],['EQUIPOS OBSERVADOS',stats.hosts,'Hosts únicos en la telemetría',null],['REGLAS DISPONIBLES',data.rules.length,'Detección por firmas y correlación',null]];
 const box=make('div');box.style.display='contents';
 items.forEach(([title,number,extra,target],idx)=>{let card=make('div','metric'+(target?' clickable':''));let ico=make('span','metric-ico');ico.innerHTML=METRIC_ICONS[idx];card.append(ico,make('div','metric-label',title),make('div','num accent',number),make('small','',extra));if(target){card.append(make('small','jump','▾ ver lista'));card.title='Clic para ver la lista';card.addEventListener('click',()=>{const el=document.getElementById(target);if(el)el.scrollIntoView({behavior:'smooth',block:'start'});});}box.append(card)});put('metrics',box);
 $('dataMode').className=stats.events===0?'pill muted':'pill';
 $('dataMode').textContent=stats.events===0?'SIN EVENTOS':'● MONITOREO ACTIVO';
}
function renderPhases(data){const box=make('div');box.style.display='contents';
 for(let i=1;i<=7;i++){let n=(data.stats.phases.find(x=>x.phase===i)||{}).n||0;const uncovered=(i===2&&n===0);const col=PHASE_COLORS[i-1];const card=make('div','stage'+(n?' has':'')+(uncovered?' uncovered':''));card.style.setProperty('--border',col+'55');let circle=make('div','stage-number');circle.innerHTML=PHASE_ICONS[i-1];circle.style.color=col;circle.style.background=col+'1f';circle.style.borderColor=col+'77';const countText=n?n:(uncovered?'N/D':0);const smallText=n?(n===1?'alerta clasificada':'alertas clasificadas'):(uncovered?'Sin sensor directo':'sin alertas');card.append(circle,make('div','stage-phase','FASE '+String(i).padStart(2,'0')),make('h3','',data.phase_names[i-1]),make('div','stage-count',countText),make('small','',smallText));box.append(card)}put('stages',box)}
function renderSeverity(data){const box=make('div');let total=Math.max(1,data.stats.alerts);for(const label of ['ALTA','MEDIA']){let n=(data.stats.severities.find(x=>x.severity===label)||{}).n||0;let row=make('div','sev-row');row.append(make('span','',label));let track=make('div','track'),bar=make('div','bar '+label);bar.style.width=(n/total*100)+'%';track.append(bar);row.append(track,make('b','',n));box.append(row)}put('severities',box)}
function renderKinds(data){const box=make('div');let max=Math.max(1,...data.stats.kinds.map(x=>x.n));for(const k of data.stats.kinds.slice(0,6)){let line=make('div','kind');line.append(make('span','',FORMAT[k.kind]||k.kind),make('span','',k.n));let track=make('div','track'),bar=make('div','bar');bar.style.width=(k.n/max*100)+'%';track.append(bar);line.append(track);box.append(line)}if(data.stats.kinds.length===0)box.append(make('p','faint','Sin datos disponibles'));put('kinds',box)}
const SOURCE_FMT={linux:'Linux',windows:'Windows',network:'Red',email:'Correo',fim:'Integridad',lab:'Laboratorio'};
const base=s=>s?String(s).split(/[\\/]/).pop():'';
function eventDetail(e){
 if(e.kind==='net_device')return 'MAC '+(e.mac||'?')+' · IP '+(e.src_ip||'?')+(e.fabricante?' · '+e.fabricante:'')+(e.etiqueta?' · '+e.etiqueta:'')+(e.estado&&e.estado!=='presente'?' · '+e.estado.toUpperCase():(e.nuevo?' · NUEVO':''));
 if(e.kind==='persistence')return (e.tipo||'persistencia')+' · '+(e.nombre||'?')+(e.process?' → '+e.process:'')+(e.nuevo?' · NUEVO':'');
 if(e.kind==='port_listening')return 'Puerto '+e.dst_port+(e.servicio?' · '+e.servicio:'')+(e.expuesto?' · expuesto a la red':' · solo este equipo')+(e.nuevo?' · NUEVO':'');
 if(e.kind==='inbound_connection')return 'Entrante desde '+(e.src_ip||'?')+' al puerto '+e.dst_port+(e.servicio?' ('+e.servicio+')':'');
 if(e.kind==='powershell_script')return 'PowerShell: '+(e.texto?String(e.texto).slice(0,160):'(bloque de script)');
 if(e.kind==='account_change')return (e.accion==='usuario_creado'?'Usuario creado':'Agregado a grupo')+' · '+(e.user||'?')+(e.grupo?' → '+e.grupo:'');
 if(e.kind==='defense_status')return e.desactivado?('DESACTIVADO · '+(e.que||'defensa')):('Defensa activa'+(e.que?' · '+e.que:''));
 if(e.kind==='log_cleared')return 'Registro borrado · '+(e.registro||'?');
 if(e.kind==='autorun')return 'Arranque: '+(e.nombre||'?')+(e.comando?' → '+String(e.comando).slice(0,120):'')+(e.sospechoso?' · SOSPECHOSO':'');
 if(e.kind==='av_exclusion')return 'Exclusión Defender · '+(e.tipo||'ruta')+' '+(e.ruta||'?');
 if(e.kind==='wmi_persistence')return 'WMI · '+(e.nombre||'?')+(e.comando?' → '+String(e.comando).slice(0,120):'');
 const p=[];
 if(e.process)p.push(base(e.process)+(e.parent_process?' ← '+base(e.parent_process):''));
 if(e.kind==='auth_failure'||e.kind==='auth_success'){let who=(e.user||'')+(e.src_ip?(e.user?' @ ':'')+e.src_ip:'');if(who)p.push(who);}
 if(e.dst_ip)p.push('→ '+e.dst_ip+(e.dst_port?':'+e.dst_port:''));
 if(e.file_path)p.push(base(e.file_path));
 if(e.attachment)p.push(e.attachment);
 if(e.bytes_out)p.push(e.bytes_out.toLocaleString()+' bytes');
 if(e.src_ip&&e.kind!=='auth_failure'&&e.kind!=='auth_success'&&!e.dst_ip)p.push('desde '+e.src_ip);
 return p.join(' · ')||'—';
}
function renderEvents(data){
 const evs=data.events||[];const sel=$('evkind');
 if(sel&&sel.options.length<=1){for(const k of [...new Set(evs.map(e=>e.kind))].sort()){const o=document.createElement('option');o.value=k;o.textContent=FORMAT[k]||k;sel.append(o);}}
 const kw=$('evsearch').value.toLowerCase().trim(),kf=$('evkind').value;
 const rows=evs.filter(e=>(!kf||e.kind===kf)&&(!kw||[e.host,FORMAT[e.kind]||e.kind,e.process,e.parent_process,e.src_ip,e.dst_ip,e.user,e.file_path,e.cmdline,eventDetail(e)].some(t=>t&&String(t).toLowerCase().includes(kw))));
 const body=$('events');body.replaceChildren();
 for(const e of rows.slice(0,400)){const tr=make('tr');const dtd=make('td');dtd.append(make('span','evt-main',eventDetail(e)));if(e.cmdline)dtd.append(make('small','evt-cmd',e.cmdline));tr.append(make('td','',e.timestamp.replace('T',' ').slice(0,19)),make('td','',FORMAT[e.kind]||e.kind),make('td','',SOURCE_FMT[e.source]||e.source),make('td','',e.host),dtd);body.append(tr);}
 if(!rows.length){let tr=make('tr'),td=make('td','','No hay eventos que coincidan.');td.colSpan=5;tr.append(td);body.append(tr);}
 $('footerEvents').textContent=`Mostrando ${Math.min(rows.length,400)} de ${evs.length} eventos procesados.`;
}
function renderAlerts(){if(!dashboardData)return;const data=dashboardData;const keyword=$('search').value.toLowerCase().trim(),severity=$('severity').value,phase=$('phase').value;
 const filtered=data.alerts.filter(a=>(!severity||a.severity===severity)&&(!phase||String(a.phase)===phase)&&(!keyword||[a.host,a.rule_id,a.title,a.summary].some(t=>t.toLowerCase().includes(keyword))));
 const body=$('alerts');body.replaceChildren();for(const a of filtered){let row=make('tr');let cells=[a.timestamp.replace('T',' ').slice(0,19),a.rule_id,'',String(a.phase).padStart(2,'0')+' / '+data.phase_names[a.phase-1],a.host,''];
 for(let i=0;i<6;i++){let cell=make('td');if(i===2)cell.append(make('span','severity-badge '+a.severity,a.severity));else if(i===5){cell.append(make('span','event-title',a.title),make('small','',a.summary))}else cell.textContent=cells[i];row.append(cell)}
 row.addEventListener('click',()=>{let existing=row.nextSibling;if(existing&&existing.classList.contains('detail')){existing.remove();return;}body.querySelectorAll('tr.detail').forEach(x=>x.remove());let detail=make('tr','detail'),td=make('td');td.colSpan=6;let layout=make('div','detail-grid');let left=make('div'),right=make('div');left.append(make('strong','', 'HIPÓTESIS DETECTADA'),make('p','',a.summary),make('strong','','EVIDENCIA TRAZABLE'),make('p','evidence',a.evidence.join(' · ')));right.append(make('strong','','ACCIÓN RECOMENDADA (REVISIÓN HUMANA)'),make('p','',a.recommendation),make('strong','','ALCANCE DE LA INFERENCIA'),make('p','','No implica atribución de autoría ni confirma una intrusión. Validar con fuentes independientes.'));layout.append(left,right);td.append(layout);const pb=(data.playbooks||{})[a.rule_id];if(pb){let plan=make('div','playbook');plan.append(make('strong','pb-title','PLAN DE RESPUESTA SUGERIDO · PRIORIDAD '+pb.prioridad+' — REQUIERE APROBACIÓN HUMANA'));plan.append(make('div','pb-label','Contención sugerida (reversible):'));let ol=make('ol');for(const s of pb.contencion)ol.append(make('li','',s));plan.append(ol);plan.append(make('div','pb-label','Seguimiento / erradicación:'));let ul=make('ul');for(const s of pb.seguimiento)ul.append(make('li','',s));plan.append(ul);plan.append(make('p','pb-note','VIGÍA-SOC no ejecuta estas acciones; son recomendaciones para revisión y aprobación humana.'));td.append(plan);}detail.append(td);row.after(detail)});
 body.append(row)}if(!filtered.length){let row=make('tr'),cell=make('td','','No hay alertas que coincidan con los filtros.');cell.colSpan=6;row.append(cell);body.append(row)}$('footerAlert').textContent=`Mostrando ${filtered.length} de ${data.alerts.length} alertas. Selecciona una fila para inspeccionar la regla, los hashes de evidencia y la recomendación.`;}
async function reload(){const btn=$('refresh');btn.disabled=true;try{const response=await fetch('/api/status',{cache:'no-store'});if(!response.ok)throw Error(`HTTP ${response.status}`);dashboardData=await response.json();renderMetrics(dashboardData);renderPhases(dashboardData);renderSeverity(dashboardData);renderKinds(dashboardData);renderAlerts();renderEvents(dashboardData);renderDevices(dashboardData);renderPorts(dashboardData);renderContainment(dashboardData);}catch(e){$('footerAlert').textContent='No se pudo obtener el estado del motor: '+e.message;}finally{btn.disabled=false}}
function renderDevices(data){
 const body=$('devices');if(!body)return;const evs=(data.events||[]).filter(e=>e.kind==='net_device');
 const latest=new Map();for(const e of evs){const k=e.mac||e.src_ip;if(k&&!latest.has(k))latest.set(k,e);}
 const list=[...latest.values()];body.replaceChildren();
 for(const e of list){const tr=make('tr');let txt='conocido',cls='';
  if(e.nuevo){txt='NUEVO';cls='ALTA';}else if(e.estado==='desconectado'){txt='desconectado';cls='MEDIA';}else if(e.estado==='reconectado'){txt='reconectado';cls='MEDIA';}
  const est=make('td');est.append(make('span','severity-badge '+cls,txt));
  tr.append(est,make('td','',e.src_ip||'—'),make('td','mono',e.mac||'—'),make('td','',e.fabricante||'—'),make('td','',e.etiqueta||'—'));body.append(tr);}
 if(!list.length){let tr=make('tr'),td=make('td','','Aún sin datos: ejecuta "Analizar ahora" o un escaneo de red.');td.colSpan=5;tr.append(td);body.append(tr);}
 const nuevos=list.filter(e=>e.nuevo).length;
 $('footerDevices').textContent=list.length+' dispositivo(s) en tu red'+(nuevos?' · '+nuevos+' NUEVO(s) sin reconocer':(list.length?' · todos conocidos':''))+'.';
}
function renderPorts(data){
 const body=$('ports');if(!body)return;const evs=data.events||[];
 const puertos=new Map();for(const e of evs){if(e.kind==='port_listening'&&!puertos.has(e.dst_port))puertos.set(e.dst_port,e);}
 const entrantes=evs.filter(e=>e.kind==='inbound_connection');
 const rows=[...puertos.values()].sort((a,b)=>a.dst_port-b.dst_port);body.replaceChildren();
 for(const e of rows){const tr=make('tr');const exp=make('td');exp.append(make('span','severity-badge '+(e.expuesto&&e.servicio?'ALTA':''),e.expuesto?'Expuesto a la red':'Solo este equipo'));
  tr.append(make('td','mono',e.dst_port),make('td','',e.servicio||'común'),exp,make('td','',e.nuevo?'A la escucha · NUEVO':'A la escucha'));body.append(tr);}
 for(const e of entrantes){const tr=make('tr');const exp=make('td');exp.append(make('span','severity-badge ALTA','Entrante'));
  tr.append(make('td','mono',e.dst_port),make('td','',e.servicio||'conexión'),exp,make('td','','Alguien conectado desde '+(e.src_ip||'?')));body.append(tr);}
 if(!rows.length&&!entrantes.length){let tr=make('tr'),td=make('td','','Aún sin datos: ejecuta "Analizar ahora" o un escaneo.');td.colSpan=4;tr.append(td);body.append(tr);}
 const sensibles=rows.filter(e=>e.servicio&&e.expuesto).length;
 $('footerPorts').textContent=rows.length+' puerto(s) a la escucha'+(sensibles?' · '+sensibles+' servicio(s) sensible(s) expuesto(s)':'')+(entrantes.length?' · '+entrantes.length+' conexión(es) entrante(s)':'')+'.';
}
function renderContainment(data){
 const sel=$('killSelect');if(!sel)return;const prev=sel.value;const seen=new Set(),procs=[];
 for(const e of (data.events||[])){if(e.kind!=='process_start')continue;const pid=e.pid;if(pid===''||pid==null)continue;const key=String(pid);if(seen.has(key))continue;seen.add(key);const raw=e.process||'';const name=raw.split(/[\\/]/).pop()||raw||'proceso';procs.push({pid:key,label:name+' — PID '+key});}
 procs.sort((a,b)=>a.label.localeCompare(b.label,'es'));
 sel.innerHTML='';const first=make('option');first.value='';first.textContent=procs.length?'Selecciona un proceso…':'Sin procesos en la telemetría';sel.append(first);
 for(const p of procs){const o=make('option');o.value=p.pid;o.textContent=p.label;sel.append(o);}
 if(prev&&seen.has(prev))sel.value=prev;
 const win=data.os==='nt';sel.disabled=!win||!procs.length;$('killBtn').disabled=!win||!procs.length;
 if(!win)$('killMsg').textContent='La contención está disponible en Windows.';
}
function clock(){ $('clock').textContent=new Date().toISOString().slice(11,19)+' UTC'; }
$('refresh').addEventListener('click',reload);for(const id of ['search','severity','phase'])$(id).addEventListener(id==='search'?'input':'change',renderAlerts);
$('evsearch').addEventListener('input',()=>renderEvents(dashboardData));$('evkind').addEventListener('change',()=>renderEvents(dashboardData));
$('scanNow').addEventListener('click',async()=>{const b=$('scanNow');const old=b.textContent;b.disabled=true;b.textContent='⟳ ANALIZANDO…';$('footerAlert').textContent='Recolectando telemetría de este equipo…';try{const r=await fetch('/api/scan',{method:'POST',headers:{'X-Vigia':'1','Content-Type':'application/json'}});const j=await r.json();if(!j.ok)throw Error(j.error||'no se pudo analizar');await reload();$('footerAlert').textContent='Análisis completado: '+(j.created||0)+' evento(s) nuevo(s) incorporado(s).';}catch(e){$('footerAlert').textContent='No se pudo analizar: '+e.message;}finally{b.disabled=false;b.textContent=old;}});
$('killBtn').addEventListener('click',async()=>{const sel=$('killSelect');const pid=sel.value;if(!pid){$('killMsg').textContent='Elige un proceso primero.';return;}const label=sel.options[sel.selectedIndex].textContent;if(!confirm('¿Finalizar este proceso?\n\n'+label+'\n\nEs una acción real en tu equipo y no se puede deshacer.'))return;const b=$('killBtn');b.disabled=true;$('killMsg').textContent='Finalizando…';try{const r=await fetch('/api/kill',{method:'POST',headers:{'X-Vigia':'1','Content-Type':'application/json'},body:JSON.stringify({pid:Number(pid)})});const j=await r.json();$('killMsg').textContent=(j.ok?'✓ ':'✗ ')+(j.message||j.error||'');if(j.ok)setTimeout(reload,700);}catch(e){$('killMsg').textContent='Error: '+e.message;}finally{b.disabled=false;}});
clock();setInterval(clock,1000);reload();setInterval(reload,15000);
