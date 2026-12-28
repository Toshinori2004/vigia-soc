'use strict';
let dashboardData = null;
const $ = id => document.getElementById(id);
const make = (tag, cls, value) => { const e=document.createElement(tag); if(cls)e.className=cls;if(value!==undefined)e.textContent=String(value);return e;};
const PHASE_COLORS = ['#3b6ea5','#51708f','#6a7f93','#b04f3a','#b07a2e','#2f7d73','#51607a'];
const PHASE_ICONS = [
 '<img src="/brand/phase-1.png" alt="" class="stage-img"/>',
 '<img src="/brand/phase-2.png" alt="" class="stage-img"/>',
 '<img src="/brand/phase-3.png" alt="" class="stage-img"/>',
 '<img src="/brand/phase-4.png" alt="" class="stage-img"/>',
 '<img src="/brand/phase-5.png" alt="" class="stage-img"/>',
 '<img src="/brand/phase-6.png" alt="" class="stage-img"/>',
 '<img src="/brand/phase-7.png" alt="" class="stage-img"/>'];
const METRIC_ICONS = [
 '<img src="/brand/metric-1.png" alt="" class="pack-ico"/>',
 '<img src="/brand/metric-2.png" alt="" class="pack-ico"/>',
 '<img src="/brand/metric-3.png" alt="" class="pack-ico"/>',
 '<img src="/brand/metric-4.png" alt="" class="pack-ico"/>'];
const CONF_TXT={ALTA:'Varias señales se corroboran, o el contenido es inequívoco.',MEDIA:'Indicio razonable, aún sin corroborar.',BAJA:'La señal sola suele ser benigna (p. ej. un escaneo autorizado o un equipo invitado).'};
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
 for(let i=0;i<6;i++){let cell=make('td');if(i===2){cell.append(make('span','severity-badge '+a.severity,a.severity));if(a.confianza)cell.append(make('span','conf-badge conf-'+a.confianza,'conf. '+a.confianza));}else if(i===5){cell.append(make('span','event-title',a.title),make('small','',a.summary))}else cell.textContent=cells[i];row.append(cell)}
 row.addEventListener('click',()=>{let existing=row.nextSibling;if(existing&&existing.classList.contains('detail')){existing.remove();return;}body.querySelectorAll('tr.detail').forEach(x=>x.remove());let detail=make('tr','detail'),td=make('td');td.colSpan=6;let layout=make('div','detail-grid');let left=make('div'),right=make('div');left.append(make('strong','', 'HIPÓTESIS DETECTADA'),make('p','',a.summary),make('strong','','EVIDENCIA TRAZABLE'),make('p','evidence',a.evidence.join(' · ')));right.append(make('strong','','CONFIANZA — '+(a.confianza||'MEDIA')),make('p','',CONF_TXT[a.confianza]||''),make('strong','','ACCIÓN RECOMENDADA (REVISIÓN HUMANA)'),make('p','',a.recommendation),make('strong','','ALCANCE DE LA INFERENCIA'),make('p','','No implica atribución de autoría ni confirma una intrusión. Validar con fuentes independientes.'));if(a.mitre&&a.mitre.length){right.append(make('strong','','MITRE ATT&CK'));const mp=make('p','mitre-line');a.mitre.forEach((t,i)=>{if(i)mp.append(document.createTextNode(' · '));const la=make('a','mono',t.id);la.href=t.url;la.target='_blank';la.rel='noopener noreferrer';la.title=t.nombre+' ('+t.tactica+')';mp.append(la);});right.append(mp);}layout.append(left,right);td.append(layout);const pb=(data.playbooks||{})[a.rule_id];if(pb){let plan=make('div','playbook');plan.append(make('strong','pb-title','PLAN DE RESPUESTA SUGERIDO · PRIORIDAD '+pb.prioridad+' — REQUIERE APROBACIÓN HUMANA'));plan.append(make('div','pb-label','Contención sugerida (reversible):'));let ol=make('ol');for(const s of pb.contencion)ol.append(make('li','',s));plan.append(ol);plan.append(make('div','pb-label','Seguimiento / erradicación:'));let ul=make('ul');for(const s of pb.seguimiento)ul.append(make('li','',s));plan.append(ul);plan.append(make('p','pb-note','VIGÍA-SOC no ejecuta estas acciones; son recomendaciones para revisión y aprobación humana.'));td.append(plan);}detail.append(td);row.after(detail)});
 body.append(row)}if(!filtered.length){let row=make('tr'),cell=make('td','','No hay alertas que coincidan con los filtros.');cell.colSpan=6;row.append(cell);body.append(row)}$('footerAlert').textContent=`Mostrando ${filtered.length} de ${data.alerts.length} alertas. Selecciona una fila para inspeccionar la regla, los hashes de evidencia y la recomendación.`;}
async function reload(){const btn=$('refresh');btn.disabled=true;try{const response=await fetch('/api/status',{cache:'no-store'});if(!response.ok)throw Error(`HTTP ${response.status}`);dashboardData=await response.json();renderMetrics(dashboardData);renderPhases(dashboardData);renderSeverity(dashboardData);renderKinds(dashboardData);renderAlerts();renderEvents(dashboardData);renderDevices(dashboardData);renderPorts(dashboardData);renderContainment(dashboardData);renderMitre(dashboardData);renderExtras(dashboardData);}catch(e){$('footerAlert').textContent='No se pudo obtener el estado del motor: '+e.message;}finally{btn.disabled=false}}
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
function renderMitre(data){
 const body=$('mitre');if(!body)return;const cob=data.mitre||{tecnicas:[],tacticas:[],total:0};
 body.replaceChildren();
 for(const t of cob.tecnicas){const tr=make('tr');const idtd=make('td');const a=make('a','',t.id);a.href=t.url;a.target='_blank';a.rel='noopener noreferrer';a.className='mono';idtd.append(a);
  tr.append(idtd,make('td','',t.nombre),make('td','',t.tactica),make('td','mono',(t.reglas||[]).join(', ')));body.append(tr);}
 if(!cob.tecnicas.length){let tr=make('tr'),td=make('td','','Sin técnicas ATT&CK en este periodo. Ejecuta "Analizar ahora" o la demostración.');td.colSpan=4;tr.append(td);body.append(tr);}
 if($('mitreTag'))$('mitreTag').textContent=cob.total+(cob.total===1?' TÉCNICA':' TÉCNICAS');
 if($('mitreIntro'))$('mitreIntro').textContent=cob.total?(cob.total+' técnica(s) en '+cob.tacticas.length+' táctica(s): '+cob.tacticas.join(' · ')+'.'):'Cobertura del marco ATT&CK a partir de las alertas actuales.';
}
function clock(){ $('clock').textContent=new Date().toISOString().slice(11,19)+' UTC'; }
$('refresh').addEventListener('click',reload);for(const id of ['search','severity','phase'])$(id).addEventListener(id==='search'?'input':'change',renderAlerts);
$('evsearch').addEventListener('input',()=>renderEvents(dashboardData));$('evkind').addEventListener('change',()=>renderEvents(dashboardData));
/* Token de sesión inyectado por el servidor en el panel (meta); respalda al '1' anti-CSRF en pruebas. */
const VTOKEN=(document.querySelector('meta[name="vigia-token"]')||{}).content||'1';
$('scanNow').addEventListener('click',async()=>{const b=$('scanNow');const old=b.textContent;b.disabled=true;b.textContent='⟳ ANALIZANDO…';$('footerAlert').textContent='Recolectando telemetría de este equipo…';try{const r=await fetch('/api/scan',{method:'POST',headers:{'X-Vigia':VTOKEN,'Content-Type':'application/json'}});const j=await r.json();if(!j.ok)throw Error(j.error||'no se pudo analizar');await reload();$('footerAlert').textContent='Análisis completado: '+(j.created||0)+' evento(s) nuevo(s) incorporado(s).';}catch(e){$('footerAlert').textContent='No se pudo analizar: '+e.message;}finally{b.disabled=false;b.textContent=old;}});
$('killBtn').addEventListener('click',async()=>{const sel=$('killSelect');const pid=sel.value;if(!pid){$('killMsg').textContent='Elige un proceso primero.';return;}const label=sel.options[sel.selectedIndex].textContent;if(!confirm('¿Finalizar este proceso?\n\n'+label+'\n\nEs una acción real en tu equipo y no se puede deshacer.'))return;const b=$('killBtn');b.disabled=true;$('killMsg').textContent='Finalizando…';try{const r=await fetch('/api/kill',{method:'POST',headers:{'X-Vigia':VTOKEN,'Content-Type':'application/json'},body:JSON.stringify({pid:Number(pid)})});const j=await r.json();$('killMsg').textContent=(j.ok?'✓ ':'✗ ')+(j.message||j.error||'');if(j.ok)setTimeout(reload,700);}catch(e){$('killMsg').textContent='Error: '+e.message;}finally{b.disabled=false;}});
/* ---- Navegación entre secciones (menú lateral) ---- */
const VIEW_TITLES={resumen:['Operación / Resumen','Resumen operativo'],alertas:['Operación / Alertas','Consola de alertas'],killchain:['Operación / Kill Chain','Cyber Kill Chain'],mitre:['Operación / MITRE ATT&CK','Cobertura MITRE ATT&CK'],red:['Activos / Tu red','Dispositivos de tu red'],puertos:['Activos / Puertos','Puertos y exposición'],eventos:['Activos / Eventos','Registro de eventos'],respuesta:['Acción / Respuesta','Respuesta y contención'],reportes:['Acción / Reportes','Reportes y exportación'],ajustes:['Acción / Ajustes','Ajustes del motor']};
function showView(v){document.querySelectorAll('.nav-item').forEach(a=>{const on=a.dataset.v===v;a.classList.toggle('active',on);if(on)a.setAttribute('aria-current','page');else a.removeAttribute('aria-current');});document.querySelectorAll('.view').forEach(s=>s.classList.toggle('show',s.id==='view-'+v));const t=VIEW_TITLES[v];if(t){$('crumb').textContent=t[0];$('vtitle').textContent=t[1];}window.scrollTo(0,0);}
$('nav').addEventListener('click',e=>{const a=e.target.closest('.nav-item');if(!a)return;e.preventDefault();showView(a.dataset.v);});
/* Accesibilidad de teclado: el menú se tabula y se activa con Enter/Espacio. */
document.querySelectorAll('.nav-item').forEach(a=>{if(!a.hasAttribute('tabindex'))a.setAttribute('tabindex','0');a.setAttribute('role','tab');});
$('nav').addEventListener('keydown',e=>{if(e.key!=='Enter'&&e.key!==' ')return;const a=e.target.closest('.nav-item');if(!a)return;e.preventDefault();showView(a.dataset.v);});

/* ---- Badges del menú, resumen de reporte y estado de ajustes ---- */
function renderExtras(data){
 const s=data.stats;
 const nd=new Set((data.events||[]).filter(e=>e.kind==='net_device').map(e=>e.mac||e.src_ip)).size;
 if($('navAlerts'))$('navAlerts').textContent=s.alerts;
 if($('navDevices'))$('navDevices').textContent=nd;
 if($('navMitre'))$('navMitre').textContent=(data.mitre||{}).total||0;
 if($('verline'))$('verline').textContent='v'+(data.version||'')+' · localhost · respuesta manual';
 const alt=(s.severities.find(x=>x.severity==='ALTA')||{}).n||0,med=(s.severities.find(x=>x.severity==='MEDIA')||{}).n||0;
 const rs=$('reportSummary');
 if(rs){rs.replaceChildren();const kv=[['Eventos',s.events],['Alertas',s.alerts+' ('+alt+' ALTA · '+med+' MEDIA)'],['Equipos observados',s.hosts],['Dispositivos en red',nd],['Reglas disponibles',data.rules.length],['Fecha',new Date().toISOString().replace('T',' ').slice(0,19)+' UTC']];for(const [k,v] of kv)rs.append(make('dt','',k),make('dd','',v));}
 const si=$('settingsInfo');
 if(si){si.replaceChildren();const kv=[['Versión','v'+(data.version||'')],['Sistema',data.os==='nt'?'Windows':'Linux/Unix'],['Reglas',data.rules.length+' (R01–R30)'],['Modo','LOCAL · respuesta manual'],['Base de fabricantes','IEEE OUI · offline'],['Contención',data.os==='nt'?'Windows, con confirmación':'disponible en Windows']];for(const [k,v] of kv)si.append(make('dt','',k),make('dd','',v));}
}

/* ---- Exportación (se arma en el navegador; nada sale del equipo) ---- */
function toCSV(rows){return rows.map(r=>r.map(c=>{c=c==null?'':String(c);return /[",\n]/.test(c)?'"'+c.replace(/"/g,'""')+'"':c;}).join(',')).join('\r\n');}
function descargar(nombre,texto){const blob=new Blob(['\ufeff'+texto],{type:'text/csv;charset=utf-8'});const url=URL.createObjectURL(blob);const a=make('a');a.href=url;a.download=nombre;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1500);}
function exportar(kind){const d=dashboardData;if(!d)return;
 if(kind==='imprimir'){window.open('/informe.html','_blank','noopener');return;}
 let rows=[],nombre='vigia.csv';
 if(kind==='alertas'){nombre='vigia_alertas.csv';rows=[['hora','regla','severidad','confianza','fase','host','titulo','evidencia']];for(const a of d.alerts)rows.push([a.timestamp,a.rule_id,a.severity,a.confianza||'',a.phase,a.host,a.title,(a.evidence||[]).join(' | ')]);}
 else if(kind==='dispositivos'){nombre='vigia_dispositivos.csv';rows=[['ip','mac','nombre','fabricante','estado']];const seen=new Set();for(const e of (d.events||[]).filter(e=>e.kind==='net_device')){const k=e.mac||e.src_ip;if(seen.has(k))continue;seen.add(k);rows.push([e.src_ip||'',e.mac||'',e.etiqueta||'',e.fabricante||'',e.nuevo?'nuevo':(e.estado||'presente')]);}}
 else if(kind==='eventos'){nombre='vigia_eventos.csv';rows=[['hora','tipo','origen','host','detalle']];for(const e of (d.events||[]))rows.push([e.timestamp,FORMAT[e.kind]||e.kind,e.source,e.host,eventDetail(e)]);}
 descargar(nombre,toCSV(rows));
}
for(const b of document.querySelectorAll('[data-export]'))b.addEventListener('click',()=>exportar(b.dataset.export));

clock();setInterval(clock,1000);reload();
/* Auto-refresco cada 15 s, PERO no mientras inspeccionas una alerta (detalle
   abierto) ni mientras escribes en un buscador: no te cierra la fila a media lectura. */
setInterval(()=>{if(document.querySelector('#alerts tr.detail'))return;const ae=document.activeElement;if(ae&&['search','evsearch'].includes(ae.id))return;reload();},15000);
