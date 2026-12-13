import {issue,hex} from './engine.mjs';
const $=id=>document.getElementById(id);
let lab,selected=0,generation=0;
const style=document.createElement('style');style.textContent=`
#lab{--sea:#104d44;--lime:#c1fa91;--ink:#112e30}#lab .menu{gap:5px}#lab .menu button{font-size:14px;border:0;padding:10px 16px}#lab .menu button:not([aria-pressed=true]){background:transparent}#lab section{box-shadow:0 6px 25px #19394206}#lab .studio{display:grid;grid-template-columns:minmax(0,1.7fr) minmax(282px,1fr);background:#fff;overflow:hidden;border-radius:24px;box-shadow:0 12px 40px #142f3810;margin:18px 0}#lab .stage{min-width:0;color:white;padding:clamp(20px,3vw,38px);background:radial-gradient(circle at 50% 65%,#195955,transparent 65%),#0b282b}#lab .stage h1{font-size:clamp(29px,3.2vw,46px);line-height:1.12;margin:16px 0}#lab .stage p{color:#cae1dc;font-size:15px}#lab .side{padding:clamp(22px,3vw,38px);overflow-wrap:anywhere;align-self:center}#lab .side h2{font-size:26px}#lab .side small{color:#126357}#lab .side p{color:#48606b}#lab .side code{display:block;font-size:12px;padding:12px;background:#edf6f3;border-radius:9px;margin:14px 0}#lab .start{background:#126357;color:white;border:0;margin-top:14px}#lab .stage button{background:#193f41;color:white;border:1px solid #47706d}#lab .stage button[aria-pressed=true]{background:var(--lime);color:#132f32}#lab .stage svg{position:static;display:block;width:100%;height:auto;margin:16px auto}#lab .stage [role=button]{cursor:pointer}#lab .stage [role=button]:is(:hover,:focus) rect{stroke:white;stroke-width:2}#lab .flowing{stroke-dasharray:7 5;animation:flow 1.2s linear infinite}#lab .metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:12px;margin:18px 0}#lab .metrics div{background:white;padding:16px;border-radius:14px;font-size:13px;color:#526777;border:1px solid #dfe8e8}#lab .metrics strong{display:block;font-size:23px;letter-spacing:-.8px;color:#104d44}#lab .bar{height:13px;border-radius:6px;background:#e3eeeb;margin:7px 0 18px;overflow:hidden}#lab .bar i{display:block;height:100%;background:#14846e}#lab .bar:first-of-type i{background:#425872}#lab .rail{display:flex;gap:6px;flex-wrap:wrap}#lab .rail button{padding:7px 10px;font-size:13px;min-height:38px}#lab .stage select{background:#173b3c;color:white;border-color:#547571}#lab .stage label{display:block;margin-top:12px}#lab .stage code{color:#bafa89}#lab .stage .fail{color:#ffb799}#lab .side button{margin-right:5px}#lab .stage .rail{margin-top:15px}#lab .studio .stage .rail button{flex:1}#lab .side progress{accent-color:#127864;width:100%;height:6px}#lab .stage .dot{color:#ffcd72}#lab .side .fail{color:#a32a16}#lab #digest{overflow-wrap:anywhere}#lab .stage .row{gap:5px}#lab .stage .row button{font-size:13px;padding:6px 10px;min-height:36px}@media(max-width:830px){#lab .studio{grid-template-columns:1fr}#lab .menu button{padding:8px 10px}#lab .stage{padding:18px}}@media(prefers-reduced-motion:reduce){#lab .flowing{animation:none}}
`;document.head.append(style);
const menu=$('lab').querySelector('.menu');
menu.querySelector('[data-page=build]').textContent='Tree builder';
menu.insertAdjacentHTML('afterbegin','<button data-page="tour">Start here</button>');
menu.querySelector('[data-page=build]').insertAdjacentHTML('afterend','<button data-page="tls">Website & TLS</button><button data-page="sizes">Key sizes</button>');
menu.insertAdjacentHTML('afterend',`<div data-view="tour"><div id="explorer" class="studio"></div><div id="numbers" class="metrics"></div></div><div data-view="tls" hidden><div id="session" class="studio"></div><section><h2>What would change on a web server?</h2><p>Configure the HTTPS listener on port 443 with the hostname, certificate, issuer information and matching private key. The private key stays on the server or in its HSM. The browser must support this proof format and trust the CA independently.</p><p>This simulation uses a local test CA and an illustrative transcript. It does not configure a real host, open a network connection or encrypt traffic. The generated test certificates are unsuitable for ordinary browser TLS.</p></section></div><div data-view="sizes" id="sizes" hidden></div>`);
let lesson=0,phase=0,fault='ok',epoch=0,proof,checked;
const metrics=items=>items.map(([a,b])=>'<div>'+a+'<strong>'+b+'</strong></div>').join('');
const fmt=n=>n.toLocaleString('en-US')+' B';
const stats=()=>metrics([['Endpoints',lab.records.length],['SHA-256 digest','32 B'],['Inclusion path',fmt(lab.records[selected].path.length*32)],['Shared signature',fmt(lab.signature.length)],['Leaf certificate',fmt(lab.records[selected].cert.length)]]);
function diagram(){
 const n=lab.records.length,d=lab.levels.length-1;
 let edges='',nodes='';
 // Show the path and its sibling at each level for large trees.
 for(let j=0;j<=d;j++)for(let i=0;i<n>>j;i++){
 const p=selected>>j,active=i===p,sibling=i===(p^1);
 if(n>8&&!active&&!sibling)continue;
 const pos=(a,b)=>n>8?(b===d?300:(a%2?440:160)):(a+.5)*600/(n>>b);
 const x=pos(i,j),y=36+(d-j)*76,w=j===d?154:n>8?166:j?112:66;
 const label=j===d?'Merkle root':j?'Group '+(i<<j)+'–'+(((i+1)<<j)-1):'Leaf '+i;
 const color=active?'#c1fa91':sibling?'#ffcf7b':'#244b4e';
 if(j<d)edges+=`<path class="${active?'flowing':''}" d="M${x} ${y} V${y-38} H${pos(i>>1,j+1)} V${y-76}" stroke="${active||sibling?color:'#537878'}" stroke-width="2" fill="none"/>`;
 nodes+=`<g transform="translate(${x} ${y})" role="button" tabindex="0" aria-label="${label}" data-node="${j},${i}"><rect x="${-w/2}" y="-22" width="${w}" height="44" rx="9" fill="${color}"/><text text-anchor="middle" fill="${active||sibling?'#102e31':'#fff'}" font-size="13" font-weight="600">${label}<tspan x="0" dy="15" font-family="monospace" font-size="11">${hex(lab.levels[j][i]).slice(0,j?10:7)}</tspan></text></g>`;
 }
 return '<svg viewBox="0 0 600 '+(72+d*76)+'">'+edges+nodes+'</svg>';
}

const picker=()=>'<label>Website identity<select id="pick">'+lab.records.map((r,i)=>'<option value="'+i+'" '+(selected===i?'selected':'')+'>'+r.name+'</option>').join('')+'</select></label>';
function choose(i){selected=i;render();refresh()}
function tour(level=lesson===0?0:lesson===1?1:lab.levels.length-1,index=selected>>level){
 const r=lab.records[selected],d=r.path.length,h=hex(lab.levels[level][index]);
 const cards=[['What is a leaf?',r.name+' has its own public key. Its certificate log entry includes the hostname, validity and a digest of the key. A leaf is a fingerprint of that entry.','SHA-256(00 || '+r.log.length+' bytes)'],['How do parents form?','A parent summarizes two children. Join a one-byte prefix and two 32-byte hashes in left-to-right order. Hash the 65 bytes to make a new 32-byte digest.','SHA-256(01 || '+hex(lab.levels[level-1]?.[index*2]||[]).slice(0,10)+'… || '+hex(lab.levels[level-1]?.[index*2+1]||[]).slice(0,10)+'…)'],['Why one root?','The top digest commits to all '+lab.records.length+' entries. Changing one bit in a leaf changes its ancestors. The amber siblings are enough to rebuild the root from the green leaf.',d+' × 32 = '+d*32+' proof bytes'],['Who do you trust?',lab.label+' is the root CA. Its key signs the issuer certificate. The issuer signs a checkpoint containing this tree’s root. The root hash alone cannot tell you who created it. A client needs a trusted CA key.','Root CA public key · SHA-256']];
 const [title,body,formula]=cards[lesson];
 $('explorer').innerHTML=`<div class="stage"><small>01 / CERTIFICATE EXPLORER</small><h1>From leaf to trust</h1><p>Choose a node to inspect its hash. ${d>3?'Showing the proof path only. See Tree builder for every node.':''}</p>${diagram()}<div class="row"><em>● Calculated path</em><b class="dot">● Proof supplied</b></div>${picker()}</div><div class="side"><small>LESSON 0${lesson+1} / 04</small><progress max="4" value="${lesson+1}"></progress><h2>${title}</h2><p>${body}</p><code>${formula}<br>${lesson===3?lab.rootPin:h}</code><div class="rail">${['Leaf','Parent','Root','CA'].map((v,i)=>'<button data-l="'+i+'" aria-pressed="'+(i===lesson)+'">'+v+'</button>').join('')}</div><button class="start" id="forward">${lesson===3?'Explore website TLS':'Next lesson'} →</button></div>`;
 $('numbers').innerHTML=stats();$('pick').onchange=e=>choose(+e.target.value);
 for(const b of document.querySelectorAll('[data-l]'))b.onclick=()=>{lesson=+b.dataset.l;tour()};
 $('forward').onclick=()=>{if(lesson===3)switchView('tls');else{lesson++;tour()}};
 for(const b of document.querySelectorAll('[data-node]')){b.onclick=()=>{const [j,i]=b.dataset.node.split(',').map(Number);lesson=j===0?0:j===d?2:1;if(!j)choose(i);else tour(j,i)};b.onkeydown=e=>{if(['Enter',' '].includes(e.key)){e.preventDefault();b.onclick()}}}
}
function sizes(){const r=lab.records[selected],n=lab.records.length,path=r.path.length*32,one=lab.signature.length,a=n*one,b=one+n*path;
 $('sizes').innerHTML=`<section><h2>What travels with ${r.name}?</h2><p>Actual byte lengths from this generated batch. The public key is inside the certificate.</p><div class="metrics">${metrics([['ML-DSA-44 raw public key','1,312 B'],['Encoded public key',fmt(r.spki.length)],['Endpoint certificate',fmt(r.cert.length)],['Issuer certificate',fmt(lab.issuer.length)],['Root CA certificate',fmt(lab.rootCert.length)],['Signed checkpoint input',fmt(lab.input.length)],['ML-DSA-44 signature',fmt(one)],['Inclusion path',fmt(path)]])}</div><p>The standard expanded ML-DSA-44 secret key is 2,560 bytes. Storage can vary by provider. The lab keeps signing keys in memory. No private key is sent.</p><h3>Signature and path overhead for ${n} leaves</h3>Individual signatures · ${fmt(a)}<div class="bar"><i style="width:100%"></i></div>One signature plus ${n} paths · ${fmt(b)}<div class="bar"><i style="width:${100*b/a}%"></i></div><h2>${(100-100*b/a).toFixed(2)}% less overhead when shared</h2><p>This model counts the checkpoint signature once. Each standalone lab file includes that signature. A client needs a previously authenticated checkpoint to omit it. Public keys, certificate fields and the separate TLS CertificateVerify signature still cost bytes. This is not a packet measurement.</p></section>`;
}

function network(){
 const r=lab.records[selected],name=fault==='name'?'other.invalid.'+r.name:r.name;
 const steps=[['Bind the identity','In this model, the HTTPS listener maps '+r.name+' to its leaf certificate, issuer and private key. Choose a failure case below, then step through the connection.','Local binding'],['ClientHello','The browser asks for '+name+' using SNI. It advertises TLS versions, key shares and supported signature schemes. Assume both peers understand this experimental MTC profile.','ClientHello →'],['ServerHello','The server selects TLS 1.3 and a key share. Imagine X25519 here. Both peers derive handshake traffic keys using HKDF. ML-DSA authenticates signatures and does not establish the shared secret.','← ServerHello'],['Certificate','After EncryptedExtensions the server presents the certificate and issuer. The client needs a trusted root, a valid hostname and dates, a valid issuer and checkpoint signature, and an inclusion path.','← Certificate'],['CertificateVerify','The server signs a context string and handshake transcript hash. Here we use a fresh random challenge and the lab certificates to model that transcript. The selected endpoint’s public key verifies the signature.','← CertificateVerify'],['Finished','In TLS, each peer checks a Finished MAC over its transcript. Only then does this example show application traffic. Key derivation, Finished and record encryption are illustrated here.','Finished ↔'],['HTTPS request','The browser can now send an encrypted HTTP request. A real session uses symmetric traffic keys for records. A certificate authenticates the endpoint, while TLS protects the data.','GET / →']];
 const [title,desc,wire]=steps[phase],failed=checked===false||proof?.valid===false;
 const result=phase===3?(fault==='ca'?'CA absent from the simulated trust store':fault==='name'?'Hostname does not match the certificate':checked?'Name, time, inclusion and checkpoint signature passed. CA signatures checked during generation.':'Root mismatch or expired certificate'):phase===4?(proof.valid?'Signature verified':'Signature rejected — wrong private key'):'';
 $('session').innerHTML=`<div class="stage"><small>02 / TLS 1.3 SIMULATION</small><h1>Website connection</h1><p style="overflow-wrap:anywhere">https://${name}</p>
 <svg viewBox="0 0 580 218" aria-label="Browser and server exchanging handshake messages"><g stroke="#87b7af" fill="#113535" stroke-width="2"><rect x="8" y="48" width="132" height="95" rx="11"/><path d="M8 71H140M74 144V160M44 160H104"/><circle cx="22" cy="60" r="2"/><circle cx="32" cy="60" r="2"/><path d="M62 100v-6a12 12 0 0 1 24 0v6"/><rect x="56" y="100" width="36" height="26" rx="5" fill="${failed?'#fd9679':'#bbfa89'}"/>${[46,86,126].map(y=>'<rect x="442" y="'+y+'" width="130" height="34" rx="7"/><circle cx="458" cy="'+(y+17)+'" r="4" fill="#befd93"/><path d="M490 '+(y+17)+'h64"/>').join('')}<path d="${[2,3,4].includes(phase)?'M150 108H432':'M432 108H150'}" stroke="${failed?'#ff9773':'#bcfa89'}" class="${phase&&!failed?'flowing':''}"/></g><g fill="#e2fff4" text-anchor="middle" font-size="18"><text x="74" y="193">Browser</text><text x="507" y="193">Server :443</text><text x="290" y="90">${wire}</text><text x="290" y="139" fill="${failed?'#ff987e':'#bafa89'}">${failed?'Rejected':phase===6?'Connected':'Step '+(phase+1)+' / 7'}</text></g></svg>
 <label>Connection scenario<select id="caseSelect">${Object.entries({ok:'Matching certificate and key',name:'Wrong hostname',ca:'Untrusted CA',alter:'Altered leaf hash',key:'Wrong private key'}).map(([v,t])=>'<option value="'+v+'" '+(fault===v?'selected':'')+'>'+t+'</option>').join('')}</select></label><p>Choose a different endpoint under Start here.</p></div>
 <div class="side"><small>STEP 0${phase+1} / 07</small><progress max="7" value="${phase+1}"></progress><h2>${title}</h2><p>${desc}</p>${result?'<b class="'+(failed?'fail':'')+'">'+result+'</b>':''}${phase===4?'<code>ML-DSA-44 · '+proof.bytes+' B<br>Lab transcript SHA-256<br>'+proof.transcript+'</code>':''}<p role="status" id="netStatus"></p><button class="start" id="advance">${failed||phase===6?'Start over':phase===0?'Bind and connect':steps[phase+1][0]+' →'}</button><button id="restart">Reset</button></div>`;
 $('caseSelect').onchange=e=>{fault=e.target.value;resetSession()};$('restart').onclick=resetSession;
 $('advance').onclick=async()=>{
 if(failed||phase===6)return resetSession();const stamp=++epoch;$('advance').disabled=true;
 try{
 if(phase===2){const pass=await lab.verifyPath(selected,fault==='alter');if(epoch!==stamp)return;checked=pass&&name===r.name&&fault!=='ca'}
 if(phase===3){const response=await lab.prove(selected,fault==='key');if(epoch!==stamp)return;proof=response}
 phase++;network();
 }catch(e){if(stamp===epoch){$('netStatus').textContent='Verification stopped. '+e.message;$('advance').disabled=false}}
 };
}
function resetSession(){epoch++;phase=0;proof=null;checked=null;network()}
function refresh(){if(!lab)return;tour();sizes();resetSession()}

function render(){
 const n=lab?.records.length||+$('count').value,depth=Math.log2(n);
 const tree=$('tree'),w=184*depth+158,h=n*57;
 tree.replaceChildren();tree.style.width=w+'px';tree.style.height=h+'px';
 let lines='';
 for(let j=0;j<=depth;j++){
  for(let i=0;i<n>>j;i++){
   const x=j*184,y=(i+.5)*57*2**j,b=document.createElement('button');
   const first=i<<j,last=first+2**j-1;
   const name=j===depth?'Merkle root':j?'Leaves '+first+'–'+last:lab?.records[i].name||'Leaf '+i;
   b.style.left=x+'px';b.style.top=(y-24)+'px';b.title=name;
   b.textContent=name;const c=document.createElement('code');
   const digest=lab?hex(lab.levels[j][i]):'';
   c.textContent=digest.slice(0,12)||(j===depth?'Merkle root':'SHA-256');b.append(c);
   const pos=selected>>j;
   b.className=i===pos?'path':(pos^1)===i?'proof':'';
   b.onclick=()=>{if(!j){choose(i);return}
    $('digest').hidden=false;$('digest').textContent=name+' · '+(digest||'Create a tree to calculate this node.');};
   tree.append(b);
   if(j<depth)lines+='<path d="M '+(x+158)+' '+y+' h13 V '+((i>>1)+.5)*57*2**(j+1)+' h13" stroke="'+(i===pos?'#075879':'#97b3c2')+'" fill="none"/>';
  }
 }
 tree.insertAdjacentHTML('afterbegin','<svg aria-hidden="true" width="'+w+'" height="'+h+'">'+lines+'</svg>');
 $('digest').hidden=!lab;
 if(!lab)return;
 $('digest').textContent='Signed Merkle root · '+hex(lab.digest);
 $('title').textContent=lab.label+' · '+n+' leaves';
 $('hint').textContent='Choose a leaf to change the proof, or select a parent to inspect its hash.';
 const r=lab.records[selected],proof=32*depth,s=lab.signature.length;
 $('panel').hidden=false;$('selected').textContent=r.name;$('result').textContent='';
 $('stats').innerHTML='<div>Sibling hashes<b>'+depth+' × 32 B</b></div><div>Inclusion path<b>'+proof+' B</b></div><div>Standalone leaf<b>'+r.cert.length+' B</b></div>';
 $('trace').innerHTML=r.path.map((a,j)=>'<div>'+(j+1)+' · '+((selected>>j)&1?'Left':'Right')+' sibling &nbsp;<code>'+hex(a)+'</code></div>').join('');
 if($('step')){
 let level=0;
 const show=()=>{
 $('walk').textContent=(level===0?'Leaf':level===depth?'Merkle root':'Level '+level)+' · '+hex(lab.levels[level][selected>>level]);
 $('step').textContent=level===depth?'Restart path':'Combine '+((selected>>level)&1?'left':'right')+' sibling →';
 };
 $('step').onclick=()=>{level=(level+1)%(depth+1);show()};show();
 }
 $('size').textContent='Counting the signature once per batch, '+n+' individual signatures use '+n*s+' bytes versus '+(s+n*proof)+' bytes for one signature and '+n+' paths. Standalone files repeat the signature. Leaf expires '+new Date((lab.start+86400)*1000).toUTCString()+'.';
}
$('form').onsubmit=async e=>{
 e.preventDefault();if($('generate').disabled)return;generation++;$('generate').disabled=true;$('form').setAttribute('aria-busy','true');$('status').textContent='Creating fresh keys and signing the tree…';
 try{
 const next=await issue($('ca').value.trim(),$('dns').value.trim().toLowerCase(),+$('count').value);
 for(let i=0;i<next.records.length;i++)if(!await next.verifyPath(i))throw Error('Verification failed');
 lab=next;selected=0;lesson=0;fault='ok';render();refresh();$('scroll').scrollTo(0,0);
 $('status').textContent='Verified all '+lab.records.length+' paths and the shared signature · '+lab.engine+' · Select a leaf to inspect its proof.';
 }catch(e){if(!lab)switchView('build');$('status').textContent='Could not generate. '+e.message+' Use HTTPS or localhost and check access to esm.sh. Existing results are unchanged.'}
 finally{$('generate').disabled=false;$('form').removeAttribute('aria-busy')}
};
for(const id of ['ca','dns','count'])$(id).oninput=()=>{if(!lab){selected=0;render()}else $('status').textContent='Generate a new batch to apply changes. The previous batch is shown below.'};
async function check(alter){
 const i=selected,g=generation,ok=await lab.verifyPath(i,alter);
 if(i===selected&&g===generation)$('result').textContent=alter?(ok?'Unexpected acceptance':'Rejected · A one-bit change breaks the proof.'):(ok?'Passed · Path matches the root and ML-DSA-44 signature is valid.':'Failed or expired.');
}
$('verify').onclick=()=>check(false);$('tamper').onclick=()=>check(true);render();

const switchView=name=>{
 if(!lab&&['tls','sizes'].includes(name))name='tour';
 for(const view of document.querySelectorAll('[data-view]'))view.hidden=view.dataset.view!==name;
 for(const item of document.querySelectorAll('[data-page]'))item.setAttribute('aria-pressed',String(item.dataset.page===name));
};
for(const item of document.querySelectorAll('[data-page]'))item.onclick=()=>switchView(item.dataset.page);
if($('scale')){
 $('scale').oninput=()=>{const d=+$('scale').value,n=2**d;
 $('estimate').textContent=n.toLocaleString()+' leaves · '+d+' siblings · '+32*d+' bytes per path';};$('scale').oninput();
 $('idea').onsubmit=e=>{e.preventDefault();const body=$('message').value.trim();if(body)window.open('https://github.com/UdayBathoju/UdayBathojuMTC/issues/new?title=MTC%20lab%20feedback&body='+encodeURIComponent(body),'_blank','noopener,noreferrer')};
}

$('count').value='8';
$('explorer').innerHTML='<div class="stage"><small>PREPARING YOUR LAB</small><h1>Building eight leaves…</h1><p role="status">Generating ML-DSA-44 keys, signing the checkpoint and checking each proof in this tab.</p></div><div class="side"><h2>Start with one identity</h2><p>Each leaf represents an endpoint. Follow it through the tree to discover who signed the root.</p></div>';
switchView('tour');$('form').requestSubmit();
