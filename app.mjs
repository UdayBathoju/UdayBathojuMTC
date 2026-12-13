import {issue,hex} from './engine.mjs';
const $=id=>document.getElementById(id);
let lab,selected=0,generation=0;
function render(){
 const n=lab?.records.length||+$('count').value,depth=Math.log2(n);
 const tree=$('tree'),w=184*depth+158,h=n*57;
 tree.replaceChildren();tree.style.width=w+'px';tree.style.height=h+'px';
 let lines='';
 for(let j=0;j<=depth;j++){
  for(let i=0;i<n>>j;i++){
   const x=j*184,y=(i+.5)*57*2**j,b=document.createElement('button');
   const first=i<<j,last=first+2**j-1;
   const name=j===depth?(lab?.label||'Merkle root'):j?'Leaves '+first+'–'+last:lab?.records[i].name||'Leaf '+i;
   b.style.left=x+'px';b.style.top=(y-24)+'px';b.title=name;
   b.textContent=name;const c=document.createElement('code');
   const digest=lab?hex(lab.levels[j][i]):'';
   c.textContent=digest.slice(0,12)||(j===depth?'Merkle root':'SHA-256');b.append(c);
   const pos=selected>>j;
   b.className=i===pos?'path':(pos^1)===i?'proof':'';
   b.onclick=()=>{if(!j){selected=i;render();return}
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
 e.preventDefault();generation++;$('generate').disabled=true;$('form').setAttribute('aria-busy','true');$('status').textContent='Creating fresh keys and signing the tree…';
 try{
 const next=await issue($('ca').value.trim(),$('dns').value.trim().toLowerCase(),+$('count').value);
 for(let i=0;i<next.records.length;i++)if(!await next.verifyPath(i))throw Error('Verification failed');
 lab=next;selected=0;render();$('scroll').scrollTo(0,0);
 $('status').textContent='Verified all '+lab.records.length+' paths and the shared signature · '+lab.engine+' · Select a leaf to inspect its proof.';
 }catch(e){$('status').textContent='Could not generate. '+e.message+' Use HTTPS or localhost and check access to esm.sh. Existing results are unchanged.'}
 finally{$('generate').disabled=false;$('form').removeAttribute('aria-busy')}
};
for(const id of ['ca','dns','count'])$(id).oninput=()=>{if(!lab){selected=0;render()}else $('status').textContent='Generate a new batch to apply changes. The previous batch is shown below.'};
async function check(alter){
 const i=selected,g=generation,ok=await lab.verifyPath(i,alter);
 if(i===selected&&g===generation)$('result').textContent=alter?(ok?'Unexpected acceptance':'Rejected · A one-bit change breaks the proof.'):(ok?'Passed · Path matches the root and ML-DSA-44 signature is valid.':'Failed or expired.');
}
$('verify').onclick=()=>check(false);$('tamper').onclick=()=>check(true);render();

const switchView=name=>{
 for(const view of document.querySelectorAll('[data-view]'))view.hidden=view.dataset.view!==name;
 for(const item of document.querySelectorAll('[data-page]'))item.setAttribute('aria-pressed',String(item.dataset.page===name));
};
for(const item of document.querySelectorAll('[data-page]'))item.onclick=()=>switchView(item.dataset.page);
if($('scale')){
 $('scale').oninput=()=>{const d=+$('scale').value,n=2**d;
 $('estimate').textContent=n.toLocaleString()+' leaves · '+d+' siblings · '+32*d+' bytes per path';};$('scale').oninput();
 $('idea').onsubmit=e=>{e.preventDefault();const body=$('message').value.trim();if(body)window.open('https://github.com/UdayBathoju/UdayBathojuMTC/issues/new?title=MTC%20lab%20feedback&body='+encodeURIComponent(body),'_blank','noopener,noreferrer')};
}
