// No UI is mounted on import. The existing owner-only RPC enforces account and MFA.
export async function checkOwner(access){
 if(typeof access!=='string'||!access)throw Error('Owner authorization required');
 const res=await fetch('https://opudqawivifitmmlquwf.supabase.co/rest/v1/rpc/mtc_session_rows',{method:'POST',credentials:'omit',cache:'no-store',referrerPolicy:'no-referrer',signal:AbortSignal.timeout(18000),headers:{'Content-Type':'application/json',apikey:'sb_publishable_g9zv7fDR31dxmp7N4dkJNQ_cnVguUZy',Authorization:'Bearer '+access},body:'{}'});
 if(!res.ok||!Array.isArray(await res.json()))throw Error('Owner authorization required')
}
export async function createOwnerConsole(access,active,lock){
 await checkOwner(access);
 access=null;
 if(!active())throw Error('Owner session ended');
const by=id=>document.getElementById(id)
const host=document.createElement('div')
document.body.append(host)
const root=host.attachShadow({mode:'open'})
root.innerHTML=`<style>
*{box-sizing:border-box}dialog{width:100vw;height:100dvh;max-width:none;max-height:none;border:0;padding:0;background:#f4f7fb;color:#152641;font:14px/1.5 "Segoe UI",system-ui,sans-serif}dialog[open]{display:grid;grid-template-columns:242px minmax(0,1fr);overflow:hidden}
aside{background:#0a1b32;color:#dbe6f8;padding:22px 14px;overflow:auto}button,select,input{font:inherit;color:inherit;border:1px solid #dae3ed;background:white;padding:9px 14px;border-radius:9px;cursor:pointer;font-weight:600}button:hover{border-color:#159d99;color:#00766f;background:#eefbfa}button:focus-visible,input:focus-visible{outline:3px solid #3eb9ff}aside button{width:100%;text-align:left;background:none;border:0;padding:10px;font-size:13px;font-weight:500;display:flex;align-items:center;gap:12px}aside button:hover,aside .on{background:#143d51;color:#78f5dc}svg{width:19px;height:19px;vertical-align:middle;flex-shrink:0}.logo{display:flex;align-items:center;gap:10px;font-size:18px;color:white;letter-spacing:-.6px;font-weight:700;margin:0 6px 25px}.logo svg{width:34px;height:34px;color:#4aead4}
small{display:block;font-weight:700;font-size:10px;letter-spacing:1.5px;text-transform:uppercase;color:#60728d}aside small{margin:23px 10px 7px;color:#8ba2bb}main{min-width:0;overflow:auto}header,.between,.row{display:flex;align-items:center;gap:12px;flex-wrap:wrap}header,.between{justify-content:space-between}header{background:white;border-bottom:1px solid #dee6ef;padding:15px 3%}article{padding:26px 3% 50px;max-width:1900px;margin:auto}h1,h2,p{margin:0}h1{font-size:clamp(25px,2.4vw,38px);letter-spacing:-1.2px}h2{font-size:18px;letter-spacing:-.5px}p,.muted{color:#5b6f86;font-size:13px}strong{font-size:29px;letter-spacing:-1px}.cta,.on{background:#007970;color:white;border-color:#007970}.grid,.split{display:grid;gap:18px;margin-top:20px;grid-template-columns:repeat(4,minmax(0,1fr))}.split{grid-template-columns:minmax(0,1.8fr) minmax(300px,1fr)}section,.metric{background:white;border:1px solid #dfe6ef;border-radius:15px;padding:21px;box-shadow:0 3px 8px #1d304805;min-width:0}.metric{text-align:left;position:relative;overflow:hidden}.metric svg{width:41%;height:40px;position:absolute;right:12px;bottom:15px}.metric strong{display:block;margin-top:9px}.tag{display:inline-block;background:#e0f8f3;color:#006859;font-weight:600;font-size:12px;padding:4px 10px;border-radius:20px}.warn{background:#fff1d8;color:#925009}.line{display:flex;align-items:center;justify-content:space-between;text-align:left;gap:12px;padding:16px 0;border:0;border-bottom:1px solid #e7edf3;width:100%;border-radius:0}.line:last-child{border:0}.line b{display:block}.line p{font-weight:400;margin-top:4px}.switch button{font-size:12px;padding:6px 11px}.tree{background:radial-gradient(#d5e0ed 1px,transparent 1px) 0 0/14px 14px;text-align:center;padding:18px 0;margin:15px 0;overflow:auto}.tier{display:flex;justify-content:space-around;min-width:340px}.tier button{position:relative;font-size:12px;padding:10px 6px;min-width:21%;box-shadow:0 3px 8px #1835500a}.tier:first-child button{background:#123254;color:white}.tier button.sel{outline:2px solid #10beaa}.wire{width:100%;height:40px;display:block;min-width:340px}.info{padding:13px;background:#eff8fa;border-radius:10px;color:#22536a;font-size:13px}#filter{width:100%;background:#142c47;border-color:#29435e;color:white;cursor:text;font-size:13px}#filter::placeholder{color:#b3c7de}#menu{display:none}#msg{color:#ad4525}.table{overflow:auto}table{width:100%;text-align:left;border-collapse:collapse;white-space:nowrap}td,th{padding:12px 14px 12px 0;border-bottom:1px solid #e7edf3}th{font-size:12px;color:#61738b}td button{font-size:12px;padding:6px 10px}section+section{margin-top:19px}.split section{margin:0}
@media(max-width:1140px){.split,.grid{grid-template-columns:1fr 1fr}.split{grid-template-columns:1fr}}
@media(max-width:780px){dialog[open]{display:block}main{height:100%}aside{display:none;position:absolute;inset:0 auto 0 0;width:260px;z-index:2;box-shadow:0 0 0 100vw #06182a66}aside.open{display:block}#menu{display:block}.grid{gap:8px}.metric,section{padding:13px}.metric svg{display:none}header{font-size:12px}article{padding-top:15px}.logo{cursor:pointer}}
#agentForm label{display:grid;gap:5px;margin:14px 0}input,select{min-width:0;max-width:100%;cursor:auto}section button{margin:5px 3px}#msg{margin-top:10px;color:#21667b;overflow-wrap:anywhere}.quick{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin:18px 0}.quick button{text-align:left;display:grid;gap:8px;background:#0f314b;color:white;border:0;padding:20px;font-size:16px}.quick button:hover{background:#145468}.quick svg{color:#6af4d6;width:26px;height:26px}.quick p{color:#b4d6eb;font-size:12px}nav button{overflow-wrap:anywhere}
</style><dialog aria-label="Enterprise workspace"><aside><div class="logo"></div><input type="search" id="filter" placeholder="Find a module   Ctrl K" aria-label="Find a module"><nav></nav></aside><main><header><div class="row"><button id="menu" aria-label="Menu">☰</button><b>UdayBathoju MTC</b><span class="tag">Enterprise</span></div><div class="row"><button id="lab">All tools</button><button id="out">Close & lock</button></div></header><article></article></main></dialog>`
const q=s=>root.querySelector(s),box=q('dialog'),page=q('article')
const paths=['M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z','M12 2l9 4v6q-1 7-9 10Q4 19 3 12V6zM8 12l3 3 5-6','M3 12a9 9 0 1 0 3-7L3 8m0-6v6h6m3 0v5l3 2','M9 2h6v6H9zM2 16h6v6H2zM16 16h6v6h-6zM12 8v4H5v4m7-4h7v4','M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0M15 15l6 6','M3 7l9-5 9 5-9 5zM3 12l9 5 9-5M3 17l9 5 9-5','M12 2v5M4 7h16v13H4zM8 12v2m8-2v2M1 11v5m22-5v5','M12 2l3 7 7 3-7 3-3 7-3-7-7-3 7-3z','M3 5h18M3 12h18M3 19h18M7 3v4m10 3v4M9 17v4']
const icon=i=>'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round"><path d="'+paths[i]+'"/></svg>'
q('.logo').innerHTML=icon(3)+'UdayBathoju MTC'
const items=[
['Trust overview',0],['PKI Authority',1,'pki','Build a root and intermediate CA and issue a test website certificate.'],
['CLM · Certificate Lifecycle',2,4,'Issue, verify, renew and revoke local X.509 certificates.'],
['Merkle Tree CA',3,1,'Create a private batch and inspect its signed checkpoint.'],
['Merkle Lifecycle',2,2,'Validate an inclusion proof and compare it with a modified entry.'],
['Crypto Discovery',4,'live','Open the discovery workspace for supported devices and authorized endpoints.'],
['CBOM & Risk',5,8,'Explore local cryptographic evidence and export the inventory.'],
['Crypto Agility',8,9,'Review PQC readiness and plan algorithm changes.'],
['AI Agent Registry',6,null,'Register agent identities and inspect their public keys.'],
['AI Agent Trust',1,null,'Verify a signed challenge and enforce a local permission.'],
['Policy Findings',7,null,'Review expiry and agent status using local rules.'],
['ACME Playground',5,5,'Walk through an ACME order in the training environment.'],
['Activity Log',8,null,'Review local certificate and agent operations.']]
const headings={1:'Trust services',5:'Cryptography',8:'AI security',11:'Platform'}
let current=0
const log=[]
function nav(){let s=q('#filter').value.toLowerCase();q('nav').innerHTML=items.map(([name,i],k)=>name.toLowerCase().includes(s)?((!s&&headings[k]?'<small>'+headings[k]+'</small>':'')+'<button data-id="'+k+'" class="'+(k===current?'on':'')+'">'+icon(i)+name+'</button>'):'').join('')||'<p>No matching modules</p>'}
function btn(label,id,css=''){return '<button class="'+css+'" data-id="'+id+'">'+label+'</button>'}
function line(title,note,id){return btn('<span><b>'+title+'</b><p>'+note+'</p></span> ↗',id,'line')}
function overview(){
const issued=certs(),active=issued.filter(c=>c.state==='Active'),enabled=agents.filter(a=>!a.revoked)
const cards=[[2,'Certificate lifecycle',issued.length+' certificates'],[9,'AI Agent Trust','Verify a signed request'],[8,'AI Agent Registry',agents.length+' identities'],[3,'Merkle Tree CA','Create a signed batch']]
const stats=[['Active certificates',active.length,2],['Due within 7 days',active.filter(c=>c.end-Date.now()<=604800000).length,10],['Enabled agents',enabled.length,8],['Revoked agents',agents.length-enabled.length,9]]
let latest=issued[0]
return '<div class="quick">'+cards.map(([i,n,p])=>btn(icon(items[i][1])+n+'<p>'+p+' →</p>',i)).join('')+'</div><div class="between"><h2>Current session</h2><span class="tag">Browser storage · in memory</span></div><div class="grid">'+stats.map(([label,value,id])=>btn('<p>'+label+'</p><strong>'+value+'</strong>',id,'metric')).join('')+'</div><div class="split"><section><div class="between"><h2>Certificate chain</h2>'+btn('Open PKI Authority',1)+'</div>'+(latest?[['Root authority',latest.root],['Issuing authority',latest.issuer],['Latest certificate · '+latest.state,latest.name]].map(([type,name],i)=>(i?'<div style="margin-left:26px;height:22px;border-left:2px solid #20a99e"></div>':'')+'<div class="info" style="overflow-wrap:anywhere"><small>'+type+'</small><b>'+esc(name)+'</b></div>').join(''):'<div class="info" style="margin-top:18px">Your certificate chain will appear here once you create a root, an intermediate and a website certificate.</div>')+line('Session activity',esc(log[0]||'Review local certificate and agent operations.'),12)+'</section><section><h2>Cryptography</h2>'+line('Crypto Discovery','Inspect supported devices and authorized endpoints.',5)+line('TLS Analyzer','Review TLS connection evidence.','tls')+line('CBOM & Risk','Open inventory and export CycloneDX.',6)+line('Crypto Agility','Assess post-quantum readiness.',7)+'</section></div>'
}
const esc=x=>String(x).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;')
const agents=[],ca=()=>by('caStudio'),certs=()=>ca()?.inventory?.()||[]
let selectedAgent=0,proof='',working=false
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join('')
function clm(){
return '<section style="margin-top:20px"><div class="between"><h2>Certificate inventory · '+certs().length+'</h2>'+btn('Issue X.509 certificate','issue','cta')+'</div><p>This session only. Renew generates a fresh key under the same issuer. Revocation updates the local register only. No CRL or OCSP publication.</p>'+
(certs().map((c,i)=>'<div class="line" style="flex-wrap:wrap"><div style="min-width:0;overflow-wrap:anywhere"><b>'+esc(c.name)+'</b> <span class="tag '+(c.state==='Active'?'':'warn')+'">'+c.state+'</span><p>'+esc(c.root)+' → '+esc(c.issuer)+' · Expires '+new Date(c.end).toLocaleString()+'</p><small>SHA-256</small><code>'+esc(c.fingerprint)+'</code></div><div class="row">'+['verify','download',...(c.canRenew?['renew']:[]),...(['Active','Expired'].includes(c.state)?['revoke']:[])].map(op=>btn(op==='download'?'Export PEM':op[0].toUpperCase()+op.slice(1),'cert-'+op+'-'+i)).join('')+'</div></div>').join('')||'<div class="info" style="margin-top:18px">Build a root and intermediate, issue your first certificate, then close the CA window to manage it here.</div>')+'</section>'
}
function agentView(){
let a=agents[selectedAgent]
return '<div class="split"><section><h2>Register a local agent</h2><p>Create a P-256 signing identity. The private key stays in this tab and disappears on reload.</p><form id="agentForm"><label>Agent name<input required maxlength="60" name="agent" placeholder="Research assistant"></label><label>Owner<input required maxlength="80" name="owner" placeholder="Team or owner"></label><label>Permitted action<select name="scope"><option>inventory.read</option><option>reports.read</option></select></label><button class="cta">Generate identity</button></form></section><section><h2>Agent registry · '+agents.length+'</h2><p>Local identities only. External agent discovery is disconnected.</p>'+agents.map((v,i)=>btn(esc(v.name)+' · '+(v.revoked?'Revoked':esc(v.owner)),'agent-'+i,i===selectedAgent?'on':'')).join('')+'</section></div>'+
(a?'<section style="margin-top:18px"><h2>'+esc(a.name)+' · '+(a.revoked?'Revoked':a.scope)+'</h2><p style="overflow-wrap:anywhere">Public key SHA-256 · '+a.id+'</p><div class="row"><select aria-label="Requested permission" id="scope">'+[a.scope,a.scope==='inventory.read'?'reports.read':'inventory.read','certificates.issue'].map(x=>'<option>'+x+'</option>').join('')+'</select>'+btn('Sign & verify','challenge','cta')+btn('Try altered message','alter')+(a.revoked?'':btn('Revoke identity','disable'))+'</div><div class="info" style="margin-top:15px;overflow-wrap:anywhere">'+esc(proof||'A fresh challenge binds the agent fingerprint, requested action and random nonce. The local policy checks the signature, revocation and scope.')+'</div></section>':'')
}
async function task(fn){
if(working)return
working=true
q('#msg').textContent='Processing…'
try{let result=await fn();if(result)record(result);render();q('#msg').textContent=result||''}
catch(e){q('#msg').textContent=e.message}
finally{working=false}
}
root.addEventListener('submit',e=>{
if(!active()){e.preventDefault();return lock()}
if(e.target.id!=='agentForm')return
e.preventDefault()
const f=new FormData(e.target),name=f.get('agent').trim(),owner=f.get('owner').trim(),scope=f.get('scope')
task(async()=>{
 if(!name||!owner||agents.some(v=>v.name.toLowerCase()===name.toLowerCase()))throw Error('Enter a unique name and an owner.')
 const keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify'])
 const id=hex(await crypto.subtle.digest('SHA-256',await crypto.subtle.exportKey('spki',keys.publicKey)))
 selectedAgent=agents.push({name,owner,scope,keys,id})-1;proof=''
 return 'Registered '+name
})
})
function operate(v){
if(v.startsWith('cert-')){
 const [,op,index]=v.split('-')
 if(op==='revoke'&&!confirm('Revoke this certificate in the current lab register?'))return
 return task(()=>ca().manage(+index,op))
}
if(v.startsWith('agent-')){selectedAgent=+v.split('-')[1];proof='';render();return}
const a=agents[selectedAgent]
if(v==='disable'){if(confirm('Revoke this local agent for the remainder of this session?')){a.revoked=true;proof='Identity revoked.';record('Revoked '+a.name);render()}return}
const scope=q('#scope').value
task(async()=>{
 const nonce=hex(crypto.getRandomValues(new Uint8Array(32)))
 const encode=s=>new TextEncoder().encode(JSON.stringify([a.id,scope,s]))
 const alg={name:'ECDSA',hash:'SHA-256'}
 const sig=await crypto.subtle.sign(alg,a.keys.privateKey,encode(nonce))
 const valid=await crypto.subtle.verify(alg,a.keys.publicKey,sig,encode(v==='alter'?nonce+'!':nonce))
 const outcome=!valid?'Denied · signature mismatch':a.revoked?'Denied · revoked identity':a.scope!==scope?'Denied · outside scope':'Allowed · verified key and scope'
 proof=outcome+' · '+scope+' · nonce '+nonce+' · signature '+hex(sig)
 return a.name+' · '+outcome+' · '+scope
})
}
function advisory(){
const notes=[...certs().filter(c=>c.state==='Active'&&c.end-Date.now()<=7*86400000).map(c=>'Review expiry for '+esc(c.name)+' before '+new Date(c.end).toLocaleString()),...agents.filter(a=>a.revoked).map(a=>'Remove remaining access for revoked agent '+esc(a.name))]
return '<section style="margin-top:18px"><h2>Local policy findings</h2>'+(notes.map(n=>'<div class="line">'+n+'</div>').join('')||'<p>No active certificates due within seven days or revoked agents in this tab.</p>')+'</section>'
}

function workspace(){
if(current===1)return '<section style="margin-top:20px"><h2>Root → Intermediate → Website</h2>'+line('Open certificate authority','Manage your local RSA-3072 hierarchy and export the chain.','issue')+line('Certificate lifecycle','View issued records, renew or revoke.',2)+'</section>'
if(current===2)return clm()
if(current===8||current===9)return agentView()
if(current===10)return advisory()

if(current===12)return '<section style="margin-top:22px"><h2>Session activity</h2><p>This log clears on reload.</p>'+ (log.map(l=>'<div class="line">'+esc(l)+'</div>').join('')||'<p>No activity recorded yet.</p>')+'</section>'
return '<section style="margin-top:18px">'+line('Open '+items[current][0],items[current][3],'launch')+([5,6,7].includes(current)?line('TLS Analyzer','Review connection evidence.','tls'):'')+line('Session activity',esc(log[0]||'Review local operations.'),12)+'</section>'}
function render(){
nav()
page.innerHTML='<div class="between"><div><small>UdayBathoju MTC · Enterprise workspace</small><h1>'+items[current][0]+'</h1><p>'+(items[current][3]||'Manage certificates and agent identities in this tab. Reloading clears local keys and records.')+'</p></div>'+(current===0?btn('＋ Issue test certificate','issue','cta'):btn('← Overview',0))+'</div><p id="msg" role="status"></p>'+(current===0?overview():workspace())
}
function launch(id){
let el=id==='live'?by('shell').querySelector('a[href="./live-cbom/"]'):id==='pki'?by('caStudio'):by('nav').querySelector('[data-go="'+id+'"]')
if(!el||by('shell').inert){q('#msg').textContent='Lab tool is unavailable. Return to the lab and retry.';return}
if(id==='pki'){current=2;render();el.showModal();return}
box.close();el.click()
}
function record(s){log.unshift(new Date().toLocaleTimeString()+' · '+s)}
root.addEventListener('click',e=>{
if(!active())return lock();
if(e.target.closest('#menu')){q('aside').classList.toggle('open');return}
if(e.target.closest('main,.logo'))q('aside').classList.remove('open')
if(e.target.closest('#lab'))return box.close()
if(e.target.closest('#out'))return lock()
let b=e.target.closest('[data-id]');if(!b)return
let v=b.dataset.id
if(working)return
if(/^(cert-|agent-|disable$|challenge$|alter$)/.test(v))return operate(v)
if(v==='issue'||v==='launch'||v==='tls')return launch(v==='issue'?'pki':v==='tls'?6:items[current][2])
current=Number(v);q('filter').value='';q('aside').classList.remove('open');q('main').scrollTop=0
render()
})
q('#filter').oninput=nav
window.addEventListener('keydown',e=>{if(box.open&&(e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'){e.preventDefault();e.stopImmediatePropagation();q('aside').classList.add('open');q('#filter').focus()}},true)
function show(){if(!active())return lock();if(by('shell').inert||!document.body.classList.contains('labAuthorized')||box.open)return;render();box.showModal()}
document.addEventListener('mtc-inventory',()=>{if(box.open&&!working&&[0,1,2,10].includes(current))render()})
document.addEventListener('close',e=>{if(e.target.id==='caStudio'&&box.open)render()},true)
return {show,destroy(){if(box.open)box.close();agents.length=0;log.length=0;host.remove()}}
}
