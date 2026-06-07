// ============================================================
//  ATALAYA IDS - Logica del panel SOC
// ============================================================
const $ = s => document.querySelector(s);
const api = (u, o) => fetch(u, o).then(r => r.json());
let ipActual = null;

const COLOR = {CRITICA:'var(--critica)', ALTA:'var(--alta)', MEDIA:'var(--media)', BAJA:'var(--baja)'};
const KPI_DEF = [
  ['eventos','Eventos totales',''], ['criticas','Cr&iacute;ticas','crit'],
  ['no_autorizados','No autorizados','warn'], ['ips_peligrosas','IPs peligrosas','crit'],
  ['escaneos','Escaneos','warn'], ['firmas','Firmas','warn'],
  ['incidentes','Incidentes','crit'], ['bloqueados','Bloqueados','ok'],
  ['dispositivos','Dispositivos','ok'],
];

function esc(s){return (s==null?'':String(s)).replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));}

async function cargarKpis(){
  const k = await api('/api/kpis');
  $('#kpis').innerHTML = KPI_DEF.map(([key,lbl,cls])=>
    `<div class="kpi ${cls}"><div class="v">${k[key]??0}</div><div class="l">${lbl}</div></div>`).join('');
  $('#e-proc').innerHTML = 'paquetes: ' + (k.procesados!=null?k.procesados.toLocaleString():'—');
  $('#e-iface').textContent = 'iface: ' + ((k.interfaces&&k.interfaces.join(','))||'—');
}

async function cargarEventos(){
  const p = new URLSearchParams({severidad:$('#f-sev').value, tipo:$('#f-tipo').value, q:$('#f-q').value});
  const ev = await api('/api/eventos?'+p);
  $('#t-eventos').innerHTML = ev.map(e=>`
    <tr>
      <td class="mono mut">${esc(e.fecha?.slice(11))}</td>
      <td><span class="badge b-${e.severidad}">${e.severidad}</span></td>
      <td class="mono">${esc(e.tipo)}</td>
      <td><span class="ip" onclick="abrir('${esc(e.origen)}')">${esc(e.origen)||'-'}</span></td>
      <td class="mono mut">${esc(e.destino)||'-'}</td>
      <td>${esc(e.detalle)}</td>
      <td class="mitre">${esc(e.mitre_tecnica)||'-'}</td>
      <td>${e.pcap?`<a class="pcap" href="/api/pcap?f=${encodeURIComponent(e.pcap)}">&#x2193; pcap</a>`:'-'}</td>
    </tr>`).join('') || '<tr><td colspan="8" class="mut">Sin eventos todav&iacute;a. Genera tr&aacute;fico de prueba.</td></tr>';
}

async function cargarGrafica(){
  const d = await api('/api/severidad');
  const tot = d.reduce((a,x)=>a+x.total,0)||1;
  const orden = ['CRITICA','ALTA','MEDIA','BAJA'];
  const m = Object.fromEntries(d.map(x=>[x.severidad,x.total]));
  $('#grafica').innerHTML = orden.map(s=>{
    const v = m[s]||0, pct = Math.max(2, v/tot*100);
    return `<div class="mono" style="display:flex;justify-content:space-between;font-size:12px">
      <span style="color:${COLOR[s]}">${s}</span><span>${v}</span></div>
      <div class="barra" style="width:${pct}%;background:${COLOR[s]}"></div>`;
  }).join('');
}

async function cargarDispositivos(){
  const d = await api('/api/dispositivos');
  $('#lista-dev').innerHTML = d.map(x=>`
    <div class="dev" onclick="abrir('${esc(x.ip)}')">
      <span class="ip">${esc(x.ip)}</span>
      <span class="mut mono" style="font-size:11px">${esc(x.mac)||''} &middot; ${x.paquetes} pkt</span>
    </div>`).join('') || '<div class="mut">Sin dispositivos a&uacute;n.</div>';
}

async function cargarSitios(){
  const d = await api('/api/sitios');
  const PROTO = {DNS:'var(--baja)', HTTP:'var(--alta)', HTTPS:'var(--menta)'};
  $('#lista-sitios').innerHTML = d.map(x=>`
    <div class="dev">
      <span><span class="mono" style="color:${PROTO[x.protocolo]||'var(--tenue)'};font-size:10.5px">${esc(x.protocolo)}</span>
        <span class="mono"> ${esc(x.dominio)}</span></span>
      <span class="mut mono" style="font-size:10.5px">${esc(x.origen)}</span>
    </div>`).join('') || '<div class="mut">Sin tr&aacute;fico web registrado a&uacute;n.</div>';
}

// ---- Cajon lateral (explorador de dispositivo) ----
async function abrir(ip){
  ipActual = ip;
  $('#c-ip').textContent = ip;
  $('#cajon').classList.add('abierto');
  $('#c-rep').innerHTML = '';
  $('#c-info').innerHTML = '<div class="skel"></div><div class="skel" style="width:60%"></div>';
  $('#c-eventos').innerHTML = '<div class="skel"></div><div class="skel"></div>';
  const d = await api('/api/dispositivo?ip='+encodeURIComponent(ip));
  const inf = d.info[0];
  $('#c-info').innerHTML = inf
    ? `MAC: ${esc(inf.mac)||'?'} &middot; ${inf.paquetes} paquetes<br>visto: ${esc(inf.fecha||'')}`
    : 'Sin registro en inventario.';
  $('#c-eventos').innerHTML = d.eventos.map(e=>
    `<div style="padding:6px 0;border-bottom:1px solid #16203488">
       <span class="badge b-${e.severidad}">${e.severidad}</span>
       <span class="mono"> ${esc(e.tipo)}</span><br>
       <span class="mut" style="font-size:11.5px">${esc(e.fecha)} — ${esc(e.detalle)}</span></div>`
  ).join('') || '<div class="mut">Sin eventos para esta IP.</div>';
}
function cerrarCajon(){ $('#cajon').classList.remove('abierto'); }

async function accion(ruta){
  if(!ipActual) return;
  const r = await api('/api/'+ruta, {method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({ip:ipActual})});
  alert(r.msg || (r.ok?'Hecho':'Error'));
  if(ruta==='reportar' && r.forense){
    $('#c-rep').innerHTML = `<div class="rep-box"><b style="color:var(--menta)">Forense RDAP/Whois</b><br>
      Proveedor: ${esc(r.forense.proveedor)||'-'}<br>Pa&iacute;s: ${esc(r.forense.pais)||'-'}<br>
      Correos abuso: ${esc((r.forense.correos_abuso||[]).join(', '))||'(no encontrados)'}</div>`;
  }
}

async function reputacion(){
  if(!ipActual) return;
  $('#c-rep').innerHTML = '<div class="rep-box"><div class="skel"></div><div class="skel" style="width:70%"></div></div>';
  const r = await api('/api/reputacion?ip='+encodeURIComponent(ipActual));
  const a = r.abuseipdb||{}, v = r.virustotal||{}, f = r.feodo;
  $('#c-rep').innerHTML = `<div class="rep-box">
    <b style="color:var(--cian)">AbuseIPDB</b><br>
    Puntaje abuso: <b>${a.puntaje_abuso??'?'}/100</b> &middot; reportes: ${a.total_reportes??'?'}<br>
    ISP: ${esc(a.isp)||'?'} &middot; ${esc(a.pais)||'?'}<br><br>
    <b style="color:var(--cian)">VirusTotal</b><br>
    Maliciosos: <b style="color:var(--critica)">${v.maliciosos??'?'}</b> &middot;
    Sospechosos: ${v.sospechosos??'?'} &middot; Inofensivos: ${v.inofensivos??'?'}<br><br>
    <b style="color:var(--cian)">Feodo Tracker</b><br>
    ${f?('&#x26A0; EN LISTA NEGRA — malware: '+esc(f.malware)):'No aparece en la lista negra.'}
  </div>`;
}

// ---- Refresco ----
['#f-sev','#f-tipo'].forEach(s=>$(s).addEventListener('change',cargarEventos));
$('#f-q').addEventListener('input',()=>{clearTimeout(window._t);window._t=setTimeout(cargarEventos,300);});
function refrescar(){ cargarKpis(); cargarEventos(); cargarGrafica(); cargarDispositivos(); cargarSitios(); }
refrescar();
setInterval(refrescar, 5000);
