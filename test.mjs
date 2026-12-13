import {issue} from './engine.mjs';
import {execFileSync} from 'node:child_process';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import assert from 'node:assert/strict';
const work=mkdtempSync(join(tmpdir(),'udaymtc-'));
try{
 for(const n of [4,8,16,32,64]){
  const a=await issue('Research CA','site.example.test',n);
  const save=(name,data)=>{const file=join(work,name);writeFileSync(file,data);return file};
  const root=save('root.cer',a.rootCert),issuer=save('issuer.cer',a.issuer);
  for(let i=0;i<n;i++){
   assert(await a.verifyPath(i));assert(!await a.verifyPath(i,true));
   if(i===0||i===n-1){
    const r=a.records[i],path=save('endpoint.cer',r.cert);
    const check=()=>execFileSync(process.execPath,['udayx509.mjs','verify',path,root,r.name,issuer],{stdio:'pipe'}).toString();
    assert.throws(()=>execFileSync(process.execPath,["udayx509.mjs","verify",path,root,"wrong.test",issuer],{stdio:"pipe"}));assert.match(check(),/PASS \|/);r.cert[r.cert.length-1]^=1;save('endpoint.cer',r.cert);assert.throws(check);
   }
  }
  console.log(n,'paths, altered leaves, DER verification and tampered signatures passed');
 }
}finally{rmSync(work,{recursive:true,force:true})}


