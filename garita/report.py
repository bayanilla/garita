"""report.html: one self-contained page (no network loads) with the Scanners, Source detail and
Scan then connect screens. The results are embedded as JSON and drawn in the browser."""
from __future__ import annotations

import json
import os

_CSS = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "report_style.css"), encoding="utf-8").read()

PAGE = """<!doctype html><html lang="en" data-theme="graphite"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:">
<title>Garita report</title><style>__CSS__</style></head><body>
<div class="bar">
<div class="brand"><svg viewBox="0 0 32 32" aria-hidden="true"><path d="M6 30V14l10-8 10 8v16z" fill="#2a2c30" stroke="#45b0c2" stroke-width="1.6"/><path d="M4 15 16 5l12 10" fill="none" stroke="#62c1d1" stroke-width="2"/><rect x="13" y="17" width="6" height="4" rx="1" fill="#45b0c2"/><path d="M16 1v4" stroke="#62c1d1" stroke-width="1.6"/></svg>Garita</div>
<div class="run" id="run"></div>
<nav class="tabs" id="tabs"><a href="#scanners">Scanners</a><a href="#source">Source detail</a><a href="#reached">Scan then connect</a><a href="#detections">Detections</a></nav>
<div class="acts">
<details class="menu" id="ipmenu"><summary class="btn">Export IPs ▾</summary><div class="menu-list">
<button data-ips="alert">Alert IPs <span id="n-alert"></span></button>
<button data-ips="alert,lead">Alert and lead IPs <span id="n-al"></span></button>
<button data-ips="shown">IPs in the table now <span id="n-shown"></span></button>
<hr><button data-csv="shown">Table now as CSV, with tier, rules and what it reached</button>
</div></details>
<a class="btn" id="dl" hidden>Download report</a>
<a class="btn pri" id="new" href="/" hidden>New analysis</a>
</div>
</div>
<main>
<section class="scr" id="s-scanners">
<div class="card readnote" id="readnote" hidden></div>
<div class="kpis" id="kpis"></div>
<div class="card" style="margin-top:14px"><h3>Scanning sources per hour <span>· by tier</span></h3><div class="fig" id="f-hours" style="height:170px"></div>
<div class="legend"><span><i style="background:var(--dim)"></i>Context</span><span><i style="background:var(--green)"></i>Authorized</span><span><i style="background:var(--accent)"></i>Lead</span><span><i style="background:var(--red)"></i>Alert</span></div></div>
<div class="card" style="margin-top:14px">
<div class="tools"><input class="search" id="q" placeholder="Filter by address, label, rule, host"><span id="chips"></span></div>
<div class="scroll"><table><thead><tr><th>Tier</th><th>Source</th><th>Who</th><th>Rules fired</th><th class="n">Peak hosts</th><th class="n">Peak ports / host</th><th class="n">Failed</th><th>Reached</th><th>First seen</th></tr></thead><tbody id="t-src"></tbody></table></div>
<div class="note" id="t-note"></div></div>
</section>
<section class="scr" id="s-source" hidden><div id="detail"></div></section>
<section class="scr" id="s-reached" hidden>
<div class="card"><h3>Scan then connect <span>· each alert source in its own lane: probes in teal, sessions that got data back in amber</span></h3><div class="fig" id="f-lanes"></div></div>
<div class="card" style="margin-top:14px"><h3>Sessions with data after a scan</h3>
<div class="scroll"><table><thead><tr><th>Source</th><th>Reached</th><th>Service</th><th>Probed first?</th><th class="n">After first probe</th><th class="n">Sessions</th><th class="n">Bytes back</th><th>State</th></tr></thead><tbody id="t-reach"></tbody></table></div></div>
</section>
<section class="scr" id="s-detections" hidden>
<div class="card"><h3>Detection rules for your SIEM <span>· written from this traffic</span></h3>
<p class="lead" id="d-lead"></p>
<div class="tools"><span class="lab">Platform</span><span id="d-plat"></span><span class="lab" id="d-senl">Log type</span><span id="d-sens"></span><button class="btn" id="d-all">Download all for this platform</button></div>
<div class="facts2" id="d-facts"></div>
<ul class="caveats" id="d-cav"></ul></div>
<div id="d-rules"></div>
</section>
</main>
<script id="data" type="application/json">__DATA__</script>
<script>
{
const D=JSON.parse(document.getElementById('data').textContent);
const C=k=>getComputedStyle(document.documentElement).getPropertyValue(k).trim();
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const fig=(el,f)=>{const draw=()=>{const W=el.clientWidth,H=el.clientHeight;if(!W)return;el.innerHTML=`<svg viewBox="0 0 ${W} ${H}">${f(W,H)}</svg>`};new ResizeObserver(draw).observe(el);return draw};
const TN={alert:"Alert",lead:"Lead",context:"Context",authorized:"Authorized"},TC={alert:"t-alert",lead:"t-lead",context:"t-ctx",authorized:"t-auth"};
const RN={horizontal:"Horizontal",vertical:"Vertical",admin_ports:"Admin ports",service_sweep:"Service sweep"};
const bytes=n=>n>=1e9?(n/1e9).toFixed(1)+' GB':n>=1e6?(n/1e6).toFixed(1)+' MB':n>=1e3?(n/1e3).toFixed(1)+' KB':n+' B';
const when=s=>s?s.replace('T',' ').replace(/\\.\\d+/,'').replace('Z',''):'';
const ipkey=ip=>ip.includes(':')?ip:ip.split('.').map(x=>x.padStart(3,'0')).join('.');
const who=s=>s.labels.length?s.labels.map(l=>`<b>${esc(l.name)}</b>${l.kind==='known_bad'?' · known bad':l.kind==='research'?' · research':l.kind==='authorized'?' · authorized'+(l.owner?' · owner '+esc(l.owner):'')+(l.expires?' · until '+esc(l.expires):''):''}`).join('; '):'not on any list';
const ruleTxt=r=>`${RN[r.rule]||r.rule}${r.rule==='service_sweep'?' '+esc(r.detail):''}`;
document.getElementById('run').textContent=`${D.inputs.sessions.toLocaleString()} sessions · ${D.inputs.files.length} file(s) · ${when(D.span.first)} to ${when(D.span.last)} UTC · ${D.probing_sources.toLocaleString()} outside sources probed`;
{const FL={ts:'time',src:'source address',dst:'destination address',sport:'source port',dport:'destination port',proto:'protocol',action:'action',bytes_in:'bytes back',bytes_out:'bytes sent',pkts_in:'packets back',app:'application',src_zone:'source zone',dst_zone:'destination zone'};
const HOW={'header':'by its column names','header and values':'by its column names, and by what the values look like where a name was not recognised','values only':'by what the values look like, because it has no header row','json':'by its JSON field names','key=value':'by its key=value names'};
const odd=D.inputs.files.filter(f=>f.kind==='generic'||f.realigned||f.note);
if(odd.length){const el=document.getElementById('readnote');el.hidden=false;
el.innerHTML='<h3>How these logs were read <span>· check that the columns are the right ones</span></h3>'+odd.map(f=>{const name=esc(f.path.split('/').pop().split(String.fromCharCode(92)).pop());let t=`<p class="lead"><b>${name}</b>`;
if(f.kind==='generic'){t+=` is not a format Garita knows, so it was read ${HOW[f.read_as]||'by the general reader'}.</p><div class="facts2">`+Object.keys(FL).filter(k=>f.fields&&f.fields[k]).map(k=>`<span>${FL[k]} <b>${esc(f.fields[k])}</b>${(f.guessed||[]).includes(k)?' (from values)':''}</span>`).join('')+'</div>'}else t+=' had rows that did not line up with its header.</p>';
const bits=[];if(f.realigned)bits.push(`${f.realigned.toLocaleString()} rows had a field too many or too few and were lined up again by finding the addresses.`);if(f.skipped)bits.push(`${f.skipped.toLocaleString()} rows could not be read and were left out.`);if(f.note)bits.push(esc(f.note));
return t+(bits.length?`<div class="note">${bits.join(' ')}</div>`:'')}).join('')}}
const K=[['alert','Alerts: scanned, then reached something'],['lead','Leads: a scan rule fired'],['context','Context: known research scanners'],['authorized','Authorized: your own scanners']];
document.getElementById('kpis').innerHTML=K.map(([k,t])=>`<div class="kpi ${k==='context'?'ctx':k==='authorized'?'auth':k}"><b>${D.counts[k].toLocaleString()}</b><span>${t}</span></div>`).join('');
document.getElementById('kpis').style.gridTemplateColumns='repeat(auto-fit,minmax(12em,1fr))';

const on={alert:true,lead:true,context:false,authorized:false};let shownRows=[];
const chips=document.getElementById('chips');
const drawChips=()=>{chips.innerHTML=Object.keys(on).map(k=>`<span class="chip ${on[k]?'on':''}" data-k="${k}">${TN[k]} ${D.counts[k]}</span>`).join(' ')};
chips.addEventListener('click',e=>{const k=e.target.dataset.k;if(k){on[k]=!on[k];drawChips();table()}});
const q=document.getElementById('q');q.addEventListener('input',()=>table());
const table=()=>{const f=q.value.trim().toLowerCase();
const rows=D.sources.filter(s=>on[s.tier]&&(!f||JSON.stringify([s.source,s.labels,s.rules.map(r=>r.rule+' '+(r.detail||'')),s.reached.map(h=>h.host)]).toLowerCase().includes(f)));
shownRows=rows;const shown=rows.slice(0,500);
document.getElementById('t-src').innerHTML=shown.map(s=>{const hb=s.reached.reduce((a,h)=>a+h.bytes_back,0);
return `<tr data-ip="${esc(s.source)}"><td><span class="tier ${TC[s.tier]}">${TN[s.tier]}</span></td><td class="mono">${esc(s.source)}</td><td class="lab">${who(s)}</td><td>${s.rules.map(r=>`<span class="rule">${ruleTxt(r)}</span>`).join('')}</td><td class="n">${s.peak_hosts||''}</td><td class="n">${s.peak_ports||''}</td><td class="n">${s.failed_pct}%</td><td class="${s.reached.length&&s.tier==='alert'?'reach':'lab'}">${s.reached.length?`${s.reached.length} host:port, ${bytes(hb)}`:'nothing'}</td><td class="mono">${when(s.first_seen)}</td></tr>`}).join('')||`<tr><td colspan="9" class="lab">No sources match. ${D.sources.length?'Turn on more tiers above.':'No scan rule fired on these logs.'}</td></tr>`;
document.getElementById('t-note').textContent=`${shown.length} of ${D.sources.length} flagged sources shown. Sorted by tier, then by peak. Click a row for its detail.`};
document.getElementById('t-src').addEventListener('click',e=>{const tr=e.target.closest('tr');if(tr&&tr.dataset.ip){sel=tr.dataset.ip;location.hash='#source'}});

const hours=(()=>{const hs=D.hours.map(h=>Date.parse(h.hour));if(!hs.length)return [];const a=Math.min(...hs),b=Math.max(...hs),out=[];for(let x=a;x<=b&&out.length<24*45;x+=3600e3)out.push(new Date(x).toISOString().replace('.000Z','Z'));return out})();
const hkey=s=>new Date(Date.parse(s)).toISOString().replace('.000Z','Z');
fig(document.getElementById('f-hours'),(W,H)=>{if(!hours.length)return `<text x="10" y="20">No scanning sources.</text>`;
const by={};hours.forEach(h=>by[h]={});D.hours.forEach(h=>{(by[hkey(h.hour)]=by[hkey(h.hour)]||{})[h.tier]=h.sources});
const tot=hours.map(h=>Object.values(by[h]).reduce((a,b)=>a+b,0)),max=Math.max(...tot,1);
const ml=36,mb=20,mt=8,bw=(W-ml-6)/hours.length;let o='';
for(const t of [0,Math.ceil(max/2),max]){const y=H-mb-(t/max)*(H-mb-mt);o+=`<line x1="${ml}" x2="${W}" y1="${y}" y2="${y}" stroke="${C('--line')}"/><text x="${ml-6}" y="${y+4}" text-anchor="end">${t}</text>`}
const col={context:C('--dim'),authorized:C('--green'),lead:C('--accent'),alert:C('--red')};
const every=Math.ceil(hours.length/(W/70));
hours.forEach((h,i)=>{let y=H-mb;for(const k of ['context','authorized','lead','alert']){const v=(by[h][k]||0)/max*(H-mb-mt);if(!v)continue;y-=v;o+=`<rect x="${ml+i*bw+Math.min(2,bw*.1)}" y="${y}" width="${Math.max(1,bw-Math.min(4,bw*.2))}" height="${v}" fill="${col[k]}"><title>${esc(when(h))} ${TN[k]}: ${by[h][k]}</title></rect>`}
if(i%every===0)o+=`<text x="${ml+i*bw}" y="${H-4}">${esc(h.slice(5,13).replace('T',' '))}h</text>`});return o});

let sel=(D.sources[0]||{}).source;
const detail=()=>{const box=document.getElementById('detail');const s=D.sources.find(x=>x.source===sel);
if(!s){box.innerHTML='<div class="card">No flagged source. Pick one on the Scanners tab.</div>';return}
const hb=s.reached.reduce((a,h)=>a+h.bytes_back,0);
const why=s.tier==='alert'?`<div class="why"><b>Why it is an alert:</b> after it started probing, ${s.reached.length} host:port pair(s) sent data back to it, ${bytes(hb)} in all. First: ${esc(s.reached[0].host)} ${esc(s.reached[0].service)}, ${s.reached[0].minutes_after_first_probe} minutes after its first probe${s.reached[0].probed_first?', a host it had probed before':''}.</div>`:s.notes.length?`<div class="why">${s.notes.map(esc).join('<br>')}</div>`:'';
const R=s.rules.map(r=>`<dt>${RN[r.rule]}</dt><dd>${r.peak} ${r.rule==='horizontal'||r.rule==='service_sweep'?'hosts':'ports'} in ${r.window_seconds/60} min${r.detail?' · '+esc(r.detail):''}, ending ${esc(when(r.window_end))}</dd>`).join('');
box.innerHTML=`<div class="hdr"><span class="tier ${TC[s.tier]}">${TN[s.tier]}</span><h2>${esc(s.source)}</h2><span class="lab">${who(s)}</span>${s.rules.map(r=>`<span class="rule">${ruleTxt(r)}</span>`).join('')}</div>${why}
<div class="two"><div class="card"><h3>What it touched <span id="g-t"></span></h3><div class="fig" id="f-grid" style="height:340px"></div>
<div class="legend"><span><i style="background:#2d4f56"></i>Probe failed (S0, REJ, deny)</span><span><i style="background:var(--accent)"></i>Open port, no data</span><span><i style="background:var(--amber)"></i>Session with data</span></div></div>
<div class="card"><h3>Facts</h3><dl class="facts"><dt>First seen</dt><dd class="mono">${esc(when(s.first_seen))}</dd><dt>Last seen</dt><dd class="mono">${esc(when(s.last_seen))}</dd>
<dt>Probes</dt><dd>${s.probes.toLocaleString()} to ${s.hosts} hosts, ${s.ports} ports</dd><dt>Outcomes</dt><dd>${s.outcomes.failed.toLocaleString()} failed · ${s.outcomes.empty.toLocaleString()} open, no data · ${s.outcomes.answered.toLocaleString()} answered</dd>
${R}<dt>Reached</dt><dd class="${s.reached.length?'reach':''}">${s.reached.length?`${s.reached.length} host:port, ${bytes(hb)} back`:'nothing'}</dd><dt>Seen by</dt><dd>${esc(s.sensors.join(', '))}</dd></dl></div></div>
<div class="card" style="margin-top:14px"><h3>Probe timeline <span id="tl-t"></span></h3><div class="fig" id="f-time" style="height:210px"></div></div>`;
const H0=[...new Set(s.cells.map(c=>c[0]))].sort((a,b)=>ipkey(a)<ipkey(b)?-1:1),S0=[...new Set(s.cells.map(c=>c[1]))].sort((a,b)=>(+a.split('/')[1])-(+b.split('/')[1]));
const flip=S0.length>H0.length;const hosts=(flip?S0:H0).slice(0,512),svcs=(flip?H0:S0).slice(0,48);
const gridTitle=flip?'ports across, our hosts down':'our hosts across, ports down';
document.getElementById('g-t').textContent='· '+gridTitle+(H0.length>(flip?48:512)||S0.length>(flip?512:48)?' (largest part shown)':'');
const hi=new Map(hosts.map((h,i)=>[h,i])),pi=new Map(svcs.map((p,i)=>[p,i]));
const cc={failed:'#2d4f56',empty:C('--accent'),answered:C('--amber')};
fig(document.getElementById('f-grid'),(W,H)=>{const ml=flip?110:70,mt=6,mb=20,cw=(W-ml-4)/Math.max(hosts.length,1),ch=(H-mt-mb)/Math.max(svcs.length,1);let o='';
for(let h=0;h<hosts.length;h++)for(let p=0;p<svcs.length;p++)o+=`<rect x="${ml+h*cw+.5}" y="${mt+p*ch+.5}" width="${Math.max(.5,cw-1)}" height="${Math.max(.5,ch-1)}" fill="${C('--cell')}"/>`;
s.cells.forEach(([h0,p0,oc])=>{const h=flip?p0:h0,p=flip?h0:p0;if(!hi.has(h)||!pi.has(p))return;o+=`<rect x="${ml+hi.get(h)*cw+.5}" y="${mt+pi.get(p)*ch+.5}" width="${Math.max(.5,cw-1)}" height="${Math.max(.5,ch-1)}" rx="1" fill="${cc[oc]}"><title>${esc(h)} ${esc(p)}: ${oc}</title></rect>`});
const ps=Math.ceil(svcs.length/((H-mt-mb)/14));svcs.forEach((p,i)=>{if(i%ps===0)o+=`<text x="${ml-6}" y="${mt+i*ch+ch/2+4}" text-anchor="end" class="mono">${esc(p)}</text>`});
const hs=Math.ceil(hosts.length/(W/(flip?60:110)));hosts.forEach((h,i)=>{if(i%hs===0)o+=`<text x="${ml+i*cw}" y="${H-4}" class="mono">${esc(h)}</text>`});return o});
document.getElementById('tl-t').textContent=`· each dot is a probe, ${flip?'port':'host'} by time; shaded: the window where each rule peaked`;
const tl=s.timeline.map(([t,d,p])=>[Date.parse(t),d,p]);const t0=Math.min(...tl.map(x=>x[0]),...s.reached.map(h=>Date.parse(h.first))),t1=Math.max(...tl.map(x=>x[0]),...s.reached.map(h=>Date.parse(h.first)),t0+60000);
const yi=flip?2:1;const allh=[...new Set(tl.map(x=>x[yi]))].sort((a,b)=>flip?(+a.split('/')[1])-(+b.split('/')[1]):(ipkey(a)<ipkey(b)?-1:1)),yh=new Map(allh.map((h,i)=>[h,i]));
fig(document.getElementById('f-time'),(W,H)=>{const ml=10,mb=22,mt=8;const X=t=>ml+(t-t0)/(t1-t0)*(W-ml-10);const Y=h=>allh.length<2?(H-mb+mt)/2:mt+3+(yh.get(h)/(allh.length-1))*(H-mb-mt-6);let o='';
s.rules.forEach(r=>{const e=Date.parse(r.window_end),b=e-r.window_seconds*1000;o+=`<rect x="${X(Math.max(b,t0))}" y="${mt}" width="${Math.max(3,X(e)-X(Math.max(b,t0)))}" height="${H-mb-mt}" fill="#3a1c1b" opacity=".7"><title>${RN[r.rule]} peak</title></rect>`});
tl.forEach(r=>o+=`<circle cx="${X(r[0])}" cy="${Y(r[yi])}" r="1.8" fill="${C('--accent')}"/>`);
s.reached.forEach(h=>{const t=Date.parse(h.first);o+=`<rect x="${X(t)-1.5}" y="${mt}" width="3" height="${H-mb-mt}" fill="${C('--amber')}"><title>${esc(h.host)} ${esc(h.service)} ${bytes(h.bytes_back)}</title></rect>`});
o+=`<text x="${ml}" y="${H-5}">${esc(when(new Date(t0).toISOString()))}</text><text x="${W-10}" y="${H-5}" text-anchor="end">${esc(when(new Date(t1).toISOString()))}</text>`;return o})};

const alerts=D.sources.filter(s=>s.tier==='alert');
const lanes=document.getElementById('f-lanes');lanes.style.height=Math.max(120,alerts.length*70+40)+'px';
fig(lanes,(W,H)=>{if(!alerts.length)return `<text x="10" y="24">No source scanned and then got data back.</text>`;
const all=alerts.flatMap(s=>[...s.timeline.map(x=>Date.parse(x[0])),...s.reached.map(h=>Date.parse(h.first))]);const t0=Math.min(...all),t1=Math.max(...all,t0+60000);
const ml=W<600?110:150,mt=10,mb=24,lh=(H-mt-mb)/alerts.length;const X=t=>ml+(t-t0)/(t1-t0)*(W-ml-14);let o='';
alerts.forEach((s,i)=>{const cy=mt+i*lh+lh/2;o+=`<line x1="${ml}" x2="${W-14}" y1="${cy}" y2="${cy}" stroke="${C('--line2')}"/><text class="lbl mono" x="8" y="${cy+4}">${esc(s.source)}</text>`;
s.timeline.forEach(([t])=>o+=`<rect x="${X(Date.parse(t))-1}" y="${cy-12}" width="2" height="24" fill="${C('--accent')}" opacity=".6"/>`);
s.reached.forEach((h,j)=>{const x=X(Date.parse(h.first));o+=`<circle cx="${x}" cy="${cy}" r="6" fill="${C('--amber')}" stroke="${C('--panel')}" stroke-width="2"><title>${esc(h.host)} ${esc(h.service)}: ${bytes(h.bytes_back)}</title></circle>`;if(j===0)o+=`<text class="lbl" x="${x>W*.6?x-10:x+10}" text-anchor="${x>W*.6?'end':'start'}" y="${cy-12}" style="fill:${C('--amber')}">${esc(h.host)} ${esc(h.service)}, ${h.minutes_after_first_probe} min after first probe</text>`})});
o+=`<text x="${ml}" y="${H-6}">${esc(when(new Date(t0).toISOString()))}</text><text x="${W-14}" y="${H-6}" text-anchor="end">${esc(when(new Date(t1).toISOString()))}</text>`;return o});
document.getElementById('t-reach').innerHTML=alerts.flatMap(s=>s.reached.map(h=>`<tr><td class="mono">${esc(s.source)}</td><td class="mono">${esc(h.host)}</td><td>${esc(h.service)}</td><td>${h.probed_first?'yes':'no'}</td><td class="n">${h.minutes_after_first_probe} min</td><td class="n">${h.sessions}</td><td class="n reach">${bytes(h.bytes_back)}</td><td class="lab">${esc(h.state||'')}</td></tr>`)).join('')||'<tr><td colspan="8" class="lab">None.</td></tr>';

drawChips();table();
// Downloads. Everything is built in the page, so it works offline and from a saved copy too.
const save=(name,text,type)=>{const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([text],{type}));a.download=name;document.body.appendChild(a);a.click();setTimeout(()=>{URL.revokeObjectURL(a.href);a.remove()},1000)};
const stamp=(D.span.last||'').slice(0,10)||'run';
const ipsOf=rows=>[...new Set(rows.map(s=>s.source))].sort((a,b)=>ipkey(a)<ipkey(b)?-1:ipkey(a)>ipkey(b)?1:0);
const cell=v=>{v=String(v??'');if(/^[=+\\-@\\t\\r]/.test(v))v="'"+v;return /[",\\n]/.test(v)?'"'+v.replace(/"/g,'""')+'"':v};
const menu=document.getElementById('ipmenu');
const counts=()=>{document.getElementById('n-alert').textContent=D.counts.alert;document.getElementById('n-al').textContent=D.counts.alert+D.counts.lead;document.getElementById('n-shown').textContent=ipsOf(shownRows).length};
menu.addEventListener('toggle',counts);
menu.addEventListener('click',e=>{const b=e.target.closest('button');if(!b)return;
if(b.dataset.ips){const k=b.dataset.ips;const rows=k==='shown'?shownRows:D.sources.filter(s=>k.split(',').includes(s.tier));
save(`garita-${k==='shown'?'ips':k.replace(',','-')}-${stamp}.txt`,ipsOf(rows).join('\\n')+(rows.length?'\\n':''),'text/plain')}
if(b.dataset.csv){const head=['tier','source','who','rules','peak_hosts','peak_ports','failed_pct','reached','bytes_back','first_seen','last_seen'];
const lines=shownRows.map(s=>[s.tier,s.source,s.labels.map(l=>l.name+(l.kind?' ('+l.kind+')':'')).join('; '),s.rules.map(r=>r.rule+(r.detail?' '+r.detail:'')).join('; '),s.peak_hosts||'',s.peak_ports||'',s.failed_pct,s.reached.map(h=>h.host+' '+h.service).join('; '),s.reached.reduce((a,h)=>a+h.bytes_back,0),when(s.first_seen),when(s.last_seen)].map(cell).join(','));
save(`garita-scanners-${stamp}.csv`,[head.join(','),...lines].join('\\r\\n')+'\\r\\n','text/csv')}
menu.open=false});
document.addEventListener('click',e=>{if(menu.open&&!menu.contains(e.target))menu.open=false});
// Served by the Garita start page: offer a fresh analysis and a download of this file.
if(/^https?:$/.test(location.protocol)&&location.pathname.startsWith('/runs/')){
const dl=document.getElementById('dl');dl.href=location.pathname+'?download=1';dl.hidden=false;document.getElementById('new').hidden=false}
// Detections: queries for a SIEM, with the threshold picked from how often each rule would have fired here.
const DT=D.detections;let dP=DT?DT.platforms[0].id:'',dS=DT&&DT.sensors.length?DT.sensors[0].id:'';const dN={};
const NL=String.fromCharCode(10);
const qText=(rule)=>{const q=((rule.queries[dP]||{})[dS])||'';const t=DT.tuning[rule.id];return t?q.split(DT.token).join(String(dN[rule.id]??t.default)):q};
const copy=async(text,btn)=>{let ok=false;try{await navigator.clipboard.writeText(text);ok=true}catch(e){const ta=document.createElement('textarea');ta.value=text;document.body.appendChild(ta);ta.select();try{ok=document.execCommand('copy')}catch(e2){}ta.remove()}
const old=btn.textContent;btn.textContent=ok?'Copied':'Select the text and copy';setTimeout(()=>btn.textContent=old,1400)};
const drawDet=()=>{if(!DT){document.getElementById('d-rules').innerHTML='<div class="card">This report was made before detection rules were added. Analyze the logs again.</div>';return}
const P=DT.platforms.find(p=>p.id===dP);
document.getElementById('d-plat').innerHTML=DT.platforms.map(p=>`<span class="chip ${p.id===dP?'on':''}" data-p="${p.id}" tabindex="0">${esc(p.name)}</span>`).join(' ');
document.getElementById('d-sens').innerHTML=DT.sensors.map(x=>`<span class="chip ${x.id===dS?'on':''}" data-s="${x.id}" tabindex="0">${esc(x.name)}</span>`).join(' ');
document.getElementById('d-senl').hidden=document.getElementById('d-sens').hidden=DT.sensors.length<2;
document.getElementById('d-lead').textContent=`The same rules as this report, written as queries you can schedule. Thresholds come from ${DT.tuning.days} day(s) of your traffic: pick a row in a table to change the number in the query.`;
document.getElementById('d-facts').innerHTML=`<div><b>Your network in the queries</b><span class="mono">${DT.internal.map(esc).join(', ')}</span></div><div><b>Listed scanners left out</b><span>${DT.excluded.length?DT.excluded.map(e=>`<span class="mono">${esc(e.range)}</span> ${esc(e.name)}`).join(' · '):'none seen in this traffic'}</span></div><div><b>Field names</b><span>${esc(((DT.notes[dP]||{})[dS])||'')}</span></div>`;
document.getElementById('d-cav').innerHTML=DT.caveats.map(c=>`<li>${esc(c)}</li>`).join('');
document.getElementById('d-rules').innerHTML=DT.rules.map(rule=>{const q=qText(rule);const t=DT.tuning[rule.id];
if(!q)return `<div class="card det"><h3>${esc(rule.title)}</h3><p class="lab">${esc(rule.what)}</p><p class="lab">${esc(P.name)} cannot express this rule. Use one of the other platforms.</p></div>`;
const cur=t?(dN[rule.id]??t.default):null;
const tune=t?`<div class="tune"><table><thead><tr><th>${t.at_least?'At least':'More than'}</th><th class="n">Unlisted sources</th><th class="n">Alerts</th><th class="n">Per day</th><th class="n">Listed, left out</th></tr></thead><tbody>${t.rows.map(x=>`<tr data-r="${rule.id}" data-n="${x.threshold}" class="${x.threshold===cur?'sel':''}"><td>${x.threshold} ${t.unit} in ${t.window_seconds/60} min${x.threshold===t.default?' <span class="lab">(report setting)</span>':''}</td><td class="n">${x.sources}</td><td class="n">${x.alerts}</td><td class="n">${x.per_day}</td><td class="n">${x.listed}</td></tr>`).join('')}</tbody></table><div class="note">How often this query would have fired on your ${DT.tuning.days} day(s) of logs. An alert is one source on one day.</div></div>`:'<div class="note">Uses the horizontal and vertical numbers from the report settings.</div>';
return `<div class="card det"><div class="dh"><h3>${esc(rule.title)} <span>· ${rule.attack.map(esc).join(', ')}</span></h3><span><button class="btn" data-copy="${rule.id}">Copy</button> <button class="btn" data-save="${rule.id}">Download</button></span></div><p class="lab">${esc(rule.what)}</p>${tune}<pre class="code" id="q-${rule.id}"></pre></div>`}).join('');
DT.rules.forEach(rule=>{const el=document.getElementById('q-'+rule.id);if(el)el.textContent=qText(rule)})};
const dsec=document.getElementById('s-detections');
const dpick=e=>{const c=e.target.closest('[data-p],[data-s]');if(c){if(c.dataset.p)dP=c.dataset.p;else dS=c.dataset.s;drawDet();return}
const tr=e.target.closest('tr[data-r]');if(tr){dN[tr.dataset.r]=+tr.dataset.n;drawDet();return}
const b=e.target.closest('button');if(!b)return;const P=DT.platforms.find(p=>p.id===dP);
if(b.dataset.copy)copy(qText(DT.rules.find(x=>x.id===b.dataset.copy)),b);
if(b.dataset.save)save(`garita-${dS}-${b.dataset.save}.${P.ext}`,qText(DT.rules.find(x=>x.id===b.dataset.save))+NL,'text/plain');
if(b.id==='d-all'){const sep=P.ext==='yml'?NL+'---'+NL:NL+NL;const mark=P.ext==='spl'?'```':P.ext==='yml'?'# ':'// ';const endm=P.ext==='spl'?'```':'';
save(`garita-${dS}-detections.${P.ext==='yml'?'yml':P.ext==='spl'?'spl.txt':P.ext}`,DT.rules.filter(x=>qText(x)).map(x=>(P.ext==='spl'?'':mark+x.title+NL)+qText(x)+(P.ext==='spl'?NL+mark+x.title+endm:'')).join(sep)+NL,'text/plain')}};
dsec.addEventListener('click',dpick);dsec.addEventListener('keydown',e=>{if(e.key==='Enter'&&e.target.classList.contains('chip'))dpick(e)});
const show=()=>{const id=(location.hash||'#scanners').slice(1);const ok=['scanners','source','reached','detections'].includes(id)?id:'scanners';
document.querySelectorAll('main>section').forEach(s=>s.hidden=s.id!=='s-'+ok);document.querySelectorAll('#tabs a').forEach(a=>a.classList.toggle('on',a.getAttribute('href')==='#'+ok));if(ok==='source')detail();if(ok==='detections')drawDet()};
window.addEventListener('hashchange',show);show();
}
</script></body></html>"""


def write(result: dict, path: str) -> None:
    data = json.dumps(result, default=str).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    html = PAGE.replace("__CSS__", _CSS).replace("__DATA__", data)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(html)
