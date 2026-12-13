import {issue,hex} from './engine.mjs';
const $=id=>document.getElementById(id);
let lab,selected=0,urls=[],generation=0;
function render(){
 const n=lab?.records.length||+$('count').value,depth=Math.log2(n);
 const tree=$('tree'),w=184*depth+158,h=n*57;
 tree.replaceChildren();tree.style.width=w+'px';tree.style.height=h+'px';
 let lines='';
 for(let j=0;j<=depth;j++){
  for(let i=0;i<n>>j;i++){
   const x=j*184,y=(i+.5)*57*2**j,b=document.createElement('button');
   const first=i<<j,last=first+2**j-1;
   const name=j===depth?(lab?.label||'Root CA'):j?'Leaves '+first+'–'+last:lab?.records[i].name||'Leaf '+i;
   b.style.left=x+'px';b.style.top=(y-24)+'px';b.title=name;
   b.textContent=name;const c=document.createElement('code');
   const digest=lab?hex(lab.levels[j][i]):'';
   c.textContent=digest.slice(0,12)||(j===depth?'Merkle root':'SHA-256');b.append(c);
   const pos=selected>>j;
   b.className=i===pos?'path':(pos^1)===i?'proof':'';
   b.onclick=()=>{if(!j){selected=i;render();return}
    $('digest').hidden=false;$('digest').textContent=name+' · '+(digest||'Generate a batch to calculate this node.');};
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
 urls.forEach(u=>URL.revokeObjectURL(u));urls=[];$('downloads').replaceChildren();
 for(const [name,data,title] of [['udayroot.cer',lab.rootCert,'Root CA'],['udayissuer.cer',lab.issuer,'Issuer'],[r.name+'.cer',r.cert,'Leaf .cer'],[r.name+'.logentry',r.log,'Log entry'],['subtree.bin',lab.input,'Checkpoint'],['subtree.sig',lab.signature,'Signature']]){
 const a=document.createElement('a');a.className='download';a.download=name;a.textContent=title+' ↓';a.href=URL.createObjectURL(new Blob([data]));urls.push(a.href);$('downloads').append(a)}
 $('size').textContent='Counting the signature once per batch, '+n+' individual signatures use '+n*s+' bytes versus '+(s+n*proof)+' bytes for one signature and '+n+' paths. Standalone files repeat the signature. Leaf expires '+new Date((lab.start+86400)*1000).toUTCString()+'.';
}
$('form').onsubmit=async e=>{
 e.preventDefault();generation++;$('generate').disabled=true;$('status').textContent='Creating fresh keys and signing the tree…';
 try{
 const next=await issue($('ca').value.trim(),$('dns').value.trim().toLowerCase(),+$('count').value);
 for(let i=0;i<next.records.length;i++)if(!await next.verifyPath(i))throw Error('Verification failed');
 lab=next;selected=0;render();$('scroll').scrollTo(0,0);
 $('status').textContent='Verified all '+lab.records.length+' paths and the shared signature · '+lab.engine+' · Scroll down to download.';
 }catch(e){$('status').textContent='Could not generate. '+e.message+' Use HTTPS or localhost and check access to esm.sh. Existing results are unchanged.'}
 finally{$('generate').disabled=false}
};
for(const id of ['ca','dns','count'])$(id).oninput=()=>{if(!lab){selected=0;render()}else $('status').textContent='Generate a new batch to apply changes. The previous batch is shown below.'};
async function check(alter){
 const i=selected,g=generation,ok=await lab.verifyPath(i,alter);
 if(i===selected&&g===generation)$('result').textContent=alter?(ok?'Unexpected acceptance':'Rejected · A one-bit change breaks the proof.'):(ok?'Passed · Path matches the root and ML-DSA-44 signature is valid.':'Failed or expired.');
}
$('verify').onclick=()=>check(false);$('tamper').onclick=()=>check(true);render();
