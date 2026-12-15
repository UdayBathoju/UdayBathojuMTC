// Enterprise preview. No visitor or certificate data is copied into the sample workspace.
const by=id=>document.getElementById(id)
const flag='mtc-enterprise-route'
if(new URLSearchParams(location.search).get('enterprise')==='1') sessionStorage.setItem(flag,'1')
const host=document.createElement('div')
document.body.append(host)
const root=host.attachShadow({mode:'open'})
root.innerHTML=`<style>
*{box-sizing:border-box}dialog{width:100vw;height:100dvh;max-width:none;max-height:none;border:0;padding:0;background:#f4f7fb;color:#152641;font:14px/1.5 "Segoe UI",system-ui,sans-serif}dialog[open]{display:grid;grid-template-columns:242px minmax(0,1fr);overflow:hidden}
aside{background:#0a1b32;color:#dbe6f8;padding:22px 14px;overflow:auto}button,select,input{font:inherit;color:inherit;border:1px solid #dae3ed;background:white;padding:9px 14px;border-radius:9px;cursor:pointer;font-weight:600}button:hover{border-color:#159d99;color:#00766f;background:#eefbfa}button:focus-visible,input:focus-visible{outline:3px solid #3eb9ff}aside button{width:100%;text-align:left;background:none;border:0;padding:10px;font-size:13px;font-weight:500;display:flex;align-items:center;gap:12px}aside button:hover,aside .on{background:#143d51;color:#78f5dc}svg{width:19px;height:19px;vertical-align:middle;flex-shrink:0}.logo{display:flex;align-items:center;gap:10px;font-size:18px;color:white;letter-spacing:-.6px;font-weight:700;margin:0 6px 25px}.logo svg{width:34px;height:34px;color:#4aead4}
small{display:block;font-weight:700;font-size:10px;letter-spacing:1.5px;text-transform:uppercase;color:#60728d}aside small{margin:23px 10px 7px;color:#8ba2bb}main{min-width:0;overflow:auto}header,.between,.row{display:flex;align-items:center;gap:12px;flex-wrap:wrap}header,.between{justify-content:space-between}header{background:white;border-bottom:1px solid #dee6ef;padding:15px 3%}article{padding:26px 3% 50px;max-width:1900px;margin:auto}h1,h2,p{margin:0}h1{font-size:clamp(25px,2.4vw,38px);letter-spacing:-1.2px}h2{font-size:18px;letter-spacing:-.5px}p,.muted{color:#5b6f86;font-size:13px}strong{font-size:29px;letter-spacing:-1px}.cta,.on{background:#007970;color:white;border-color:#007970}.grid,.split{display:grid;gap:18px;margin-top:20px;grid-template-columns:repeat(4,minmax(0,1fr))}.split{grid-template-columns:minmax(0,1.8fr) minmax(300px,1fr)}section,.metric{background:white;border:1px solid #dfe6ef;border-radius:15px;padding:21px;box-shadow:0 3px 8px #1d304805;min-width:0}.metric{text-align:left;position:relative;overflow:hidden}.metric svg{width:41%;height:40px;position:absolute;right:12px;bottom:15px}.metric strong{display:block;margin-top:9px}.tag{display:inline-block;background:#e0f8f3;color:#006859;font-weight:600;font-size:12px;padding:4px 10px;border-radius:20px}.warn{background:#fff1d8;color:#925009}.line{display:flex;align-items:center;justify-content:space-between;text-align:left;gap:12px;padding:16px 0;border:0;border-bottom:1px solid #e7edf3;width:100%;border-radius:0}.line:last-child{border:0}.line b{display:block}.line p{font-weight:400;margin-top:4px}.switch button{font-size:12px;padding:6px 11px}.tree{background:radial-gradient(#d5e0ed 1px,transparent 1px) 0 0/14px 14px;text-align:center;padding:18px 0;margin:15px 0;overflow:auto}.tier{display:flex;justify-content:space-around;min-width:340px}.tier button{position:relative;font-size:12px;padding:10px 6px;min-width:21%;box-shadow:0 3px 8px #1835500a}.tier:first-child button{background:#123254;color:white}.tier button.sel{outline:2px solid #10beaa}.wire{width:100%;height:40px;display:block;min-width:340px}.info{padding:13px;background:#eff8fa;border-radius:10px;color:#22536a;font-size:13px}#filter{width:100%;background:#142c47;border-color:#29435e;color:white;cursor:text;font-size:13px}#filter::placeholder{color:#b3c7de}#menu{display:none}#msg{color:#ad4525}.table{overflow:auto}table{width:100%;text-align:left;border-collapse:collapse;white-space:nowrap}td,th{padding:12px 14px 12px 0;border-bottom:1px solid #e7edf3}th{font-size:12px;color:#61738b}td button{font-size:12px;padding:6px 10px}section+section{margin-top:19px}.split section{margin:0}
@media(max-width:1140px){.split,.grid{grid-template-columns:1fr 1fr}.split{grid-template-columns:1fr}}
@media(max-width:780px){dialog[open]{display:block}main{height:100%}aside{display:none;position:absolute;inset:0 auto 0 0;width:260px;z-index:2;box-shadow:0 0 0 100vw #06182a66}aside.open{display:block}#menu{display:block}.grid{gap:8px}.metric,section{padding:13px}.metric svg{display:none}header{font-size:12px}article{padding-top:15px}.logo{cursor:pointer}}
</style><dialog aria-label="Enterprise workspace"><aside><div class="logo"></div><input type="search" id="filter" placeholder="Find a module   Ctrl K" aria-label="Find a module"><nav></nav></aside><main><header><div class="row"><button id="menu" aria-label="Menu">☰</button><b>Northstar Bank</b><span class="tag">Demo tenant</span></div><div class="row"><button id="lab">Return to lab</button><button id="out">Sign out</button></div></header><article></article></main></dialog>`
const q=s=>root.querySelector(s),box=q('dialog'),page=q('article')
const paths=['M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z','M12 2l9 4v6q-1 7-9 10Q4 19 3 12V6zM8 12l3 3 5-6','M3 12a9 9 0 1 0 3-7L3 8m0-6v6h6m3 0v5l3 2','M9 2h6v6H9zM2 16h6v6H2zM16 16h6v6h-6zM12 8v4H5v4m7-4h7v4','M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0M15 15l6 6','M3 7l9-5 9 5-9 5zM3 12l9 5 9-5M3 17l9 5 9-5','M12 2v5M4 7h16v13H4zM8 12v2m8-2v2M1 11v5m22-5v5','M12 2l3 7 7 3-7 3-3 7-3-7-7-3 7-3z','M3 5h18M3 12h18M3 19h18M7 3v4m10 3v4M9 17v4']
const icon=i=>'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round"><path d="'+paths[i]+'"/></svg>'
q('.logo').innerHTML=icon(3)+'UdayBathoju MTC'
const items=[
['Trust overview',0],['PKI Authority',1,'pki','Build a root and intermediate CA and issue a test website certificate.'],
['Certificate Lifecycle',2,4,'Inspect an issued certificate. Use the sample queue below to model renewal decisions.'],
['Merkle Tree CA',3,1,'Create a private batch and inspect its signed checkpoint.'],
['Merkle Lifecycle',2,2,'Validate an inclusion proof and compare it with a modified entry.'],
['Crypto Discovery',4,'live','Open the discovery workspace for supported devices and authorized endpoints.'],
['CBOM & Risk',5,8,'Explore local cryptographic evidence and export the inventory.'],
['Crypto Agility',8,9,'Review PQC readiness and plan algorithm changes.'],
['Agent Discovery',6,null,'Review sample identities, their owners and the permissions they request.'],
['Agent Trust',1,null,'Model allow and deny decisions for sample agents.'],
['AI Advisor',7,null,'Preview recommendations from fixed rules. No AI model is connected.'],
['Integrations',5,5,'Explore an ACME order and simulate a ServiceNow outage.'],
['Administration',8,null,'Review this session’s sample decisions. Owner access remains in the lab.']]
const headings={1:'Trust services',5:'Cryptography',8:'AI security',11:'Platform'}
let current=0,merkle=false,offline=true,queued=0
const log=[],actions=new Set()
function nav(){let s=q('#filter').value.toLowerCase();q('nav').innerHTML=items.map(([name,i],k)=>name.toLowerCase().includes(s)?((!s&&headings[k]?'<small>'+headings[k]+'</small>':'')+'<button data-id="'+k+'" class="'+(k===current?'on':'')+'">'+icon(i)+name+'</button>'):'').join('')||'<p>No matching modules</p>'}
function btn(label,id,css=''){return '<button class="'+css+'" data-id="'+id+'">'+label+'</button>'}
function line(title,note,id){return btn('<span><b>'+title+'</b><p>'+note+'</p></span> ↗',id,'line')}
function chart(k){let d=['0,32 16,27 30,30 45,16 57,20 75,10 87,15 100,4','0,26 12,23 23,30 36,20 50,25 66,12 77,19 92,8 100,9','0,33 16,20 30,25 44,11 55,19 74,16 90,6 100,10','0,32 12,32 21,21 39,21 47,28 62,12 78,16 90,5 100,6'][k];return '<svg aria-hidden="true" viewBox="0 0 100 40" style="color:'+['#009f93','#e78a28','#4e83ed','#8863db'][k]+'"><polygon points="0,40 '+d+' 100,40" fill="currentColor" opacity=".1"/><polyline points="'+d+'" fill="none" stroke="currentColor" stroke-width="2.5"/></svg>'}
function tree(){
const names=merkle?['Batch digest','Hashes 0–1','Hashes 2–3','Leaf 0','Leaf 1','Leaf 2','Leaf 3']:['udayroot','Web Issuing CA','Device Issuing CA','Portal','Payments','Laptop','Gateway']
const tier=(a,b)=>'<div class="tier">'+names.slice(a,b).map((n,i)=>btn(n,'node'+(a+i),a+i===0?'sel':'')).join('')+'</div>'
const wire=d=>'<svg class="wire" viewBox="0 0 400 40" preserveAspectRatio="none"><path d="'+d+'" fill="none" stroke="#75a8bd" stroke-width="1.6"/></svg>'
return '<section><div class="between"><h2>Certificate hierarchy</h2><div class="switch">'+btn('PKI','pk',merkle?'':'on')+btn('Merkle','mt',merkle?'on':'')+'</div></div><div class="tree">'+tier(0,1)+wire('M200 0V20H100V40M200 20H300V40')+tier(1,3)+wire('M100 0V20H50V40M100 20H150V40M300 0V20H250V40M300 20H350V40')+tier(3,7)+'</div><div class="info" id="detail">'+detail(0)+'</div></section>'
}
function detail(i){return (merkle?['The issuer signs a checkpoint containing this batch digest. The trusted CA key authenticates the issuer.','A parent hashes the ordered pair of child digests with the parent prefix.','A leaf represents one entry. Two sibling hashes reconstruct this four-entry batch digest.']:['udayroot is the sample trust anchor. Select a node to follow the chain.','The root signs this intermediate CA. Its key signs the certificates below it.','This endpoint presents its certificate and issuer chain. The verifier checks identity, dates and signatures against a trusted root.'])[i===0?0:i<3?1:2]}
function health(){return '<section style="margin-top:20px"><div class="between"><h2>Service health</h2><span class="tag warn">Simulation</span></div><div class="table"><table><thead><tr><th>Service</th><th>State</th><th>Workload</th><th>Action</th></tr></thead><tbody>'+[['PKI Authority','Certificate signing',1],['Merkle Tree CA','Batch issuance',3],['Agent Trust','Policy evaluation',9],['ServiceNow',queued+' queued tickets','toggle']].map(([n,w,id],i)=>'<tr><td>'+n+'</td><td>'+(i===3&&offline?'<span class="tag warn">Delayed</span>':'<span class="tag">Healthy</span>')+'</td><td>'+w+'</td><td>'+btn(i===3?(offline?'Restore':'Pause'):'Inspect',id)+'</td></tr>').join('')+'</tbody></table></div></section>'}
function overview(){return '<div class="grid">'+[['Active certificates','12,480',2],['Expiring in 30 days','126',2],['Crypto assets','8,642',6],['AI agents','48',8]].map(([n,v,id],i)=>btn('<p>'+n+'</p><strong>'+v+'</strong>'+chart(i),id,'metric')).join('')+'</div><div class="split">'+tree()+'<section><h2>Priority actions</h2>'+line('Review 126 renewals','Payments expires first in 3 days.',2)+line('Assess legacy cryptography','18 assets need a migration review.',7)+line('Verify agent identities','3 agents have no assigned owner.',9)+line('Review ticket delivery',offline?'ServiceNow is paused.':'Connector available.',11)+'</section></div>'+health()}
const samples={
1:['udayroot · root CA','Web Issuing CA · intermediate','Device Issuing CA · intermediate'],
2:['Payments · 3 days left','Portal · 12 days left','Gateway · 28 days left'],
3:['Batch 001 · 4 entries','Batch 002 · 16 entries'],
4:['Portal · proof due for refresh','Payments · current proof'],
5:['Windows · local inventory','Android · browser capabilities'],
6:['Payments · RSA-2048','Portal · ECDSA P-256','Gateway · AES-256-GCM'],
7:['Payments · review RSA dependency','Portal · verify client support'],
8:['Invoice agent · Finance · read','Support agent · unassigned · write'],
9:['Invoice agent · Finance · read','Support agent · unassigned · write'],
10:['Plan renewals · expiry within 7 days','Review access · missing owner'],
11:['ServiceNow · renewal ticket','ACME · example order']
}
function workspace(){
if(current===12)return '<section style="margin-top:22px"><h2>Session activity</h2><p>Simulation only. This list clears on reload.</p>'+ (log.map(l=>'<div class="line">'+l+'</div>').join('')||'<p>No sample actions yet.</p>')+'</section>'
let verb=['','Review','Queue renewal','Inspect','Review','Review','Classify','Plan change','Review','Evaluate','Acknowledge','Simulate'][current]
return '<div class="split"><section><h2>Sample records</h2>'+samples[current].map((x,i)=>'<div class="line"><span>'+x+'</span>'+btn(actions.has(current+'-'+i)?(current===9?(i?'Denied':'Allowed'):'Recorded'):verb,'act'+i)+'</div>').join('')+'<p>Changes stay in this tab. No external requests are sent by these controls.</p></section><section><h2>Workspace tools</h2>'+(items[current][2]!=null?line('Open lab tool',items[current][3],'launch'):'<p>Preview only. No enterprise service connected.</p>')+([5,6,7].includes(current)?line('TLS Analyzer','Review connection evidence.','tls'):'')+line('Session activity',log[0]||'View sample decisions.',12)+'</section></div>'+([1,2,3,4].includes(current)?'<div style="margin-top:20px">'+tree()+'</div>':health())}
function render(){
nav()
page.innerHTML='<div class="between"><div><small>Enterprise preview · sample data</small><h1>'+items[current][0]+'</h1><p>'+(items[current][3]||'Explore certificate relationships, cryptographic assets and service status.')+'</p></div>'+(current===0?btn('＋ Issue test certificate','issue','cta'):btn('← Overview',0))+'</div><p id="msg" role="status"></p>'+(current===0?overview():workspace())
}
function launch(id){
let el=id==='live'?by('shell').querySelector('a[href="./live-cbom/"]'):id==='pki'?by('nav').querySelector('[data-castudio]'):by('nav').querySelector('[data-go="'+id+'"]')
if(!el||by('shell').inert){q('#msg').textContent='Lab tool is unavailable. Return to the lab and retry.';return}
box.close();el.click()
}
function record(s){log.unshift(new Date().toLocaleTimeString()+' · '+s)}
root.addEventListener('click',e=>{
if(e.target.closest('#menu')){q('aside').classList.toggle('open');return}
if(e.target.closest('main,.logo'))q('aside').classList.remove('open')
if(e.target.closest('#lab'))return box.close()
if(e.target.closest('#out')){box.close();by('exit').click();return}
let b=e.target.closest('[data-id]');if(!b)return
let v=b.dataset.id
if(v==='issue'||v==='launch'||v==='tls')return launch(v==='issue'?'pki':v==='tls'?6:items[current][2])
if(v.startsWith('node')){q('.tree .sel')?.classList.remove('sel');b.classList.add('sel');q('#detail').textContent=b.textContent+' · '+detail(+v.slice(4));return}
if(v==='toggle'){offline=!offline;record(offline?'ServiceNow paused':'ServiceNow restored · '+queued+' tickets delivered');if(!offline)queued=0}
else if(v==='mt'||v==='pk')merkle=v==='mt'
else if(v.startsWith('act')){
let i=+v.slice(3),key=current+'-'+i
if(actions.has(key)&&current!==11)return
actions.add(key)
let ticket=current===2||(current===11&&!i)
if(ticket&&offline)queued++
record(samples[current][i]+' · '+(current===9?(i?'Denied because owner is missing':'Allowed for Finance read access'):ticket?(offline?'Ticket queued':'Ticket delivered'):b.textContent))
}else{current=Number(v);merkle=current===3||current===4;q('filter').value='';q('aside').classList.remove('open');q('main').scrollTop=0}
render()
})
q('#filter').oninput=nav
window.addEventListener('keydown',e=>{if(box.open&&(e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'){e.preventDefault();e.stopImmediatePropagation();q('aside').classList.add('open');q('#filter').focus()}},true)
function show(){if(by('shell').inert||!document.body.classList.contains('labAuthorized')||box.open)return;render();box.showModal()}
const entry=document.createElement('button')
entry.type='button';entry.textContent='Enterprise preview';entry.onclick=show
by('search').before(entry)
function ready(){if(!document.body.classList.contains('labAuthorized')||by('shell').inert)return
if(sessionStorage.getItem(flag)){sessionStorage.removeItem(flag);show()}}
new MutationObserver(ready).observe(document.body,{attributes:true,attributeFilter:['class']})
ready()
