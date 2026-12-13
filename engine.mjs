// MIT · Uday Bathoju. Experimental DER profile shared with udayx509.mjs.
const cat=(...a)=>Uint8Array.from(a.flatMap(x=>Array.from(x)));
const bytes=(...a)=>Uint8Array.from(a);
const encode=(v,fmt)=>fmt==='hex'?Uint8Array.from(v.match(/../g),x=>parseInt(x,16)):new TextEncoder().encode(v);
export const hex=b=>Array.from(b,x=>x.toString(16).padStart(2,'0')).join('');
const hash=async b=>new Uint8Array(await crypto.subtle.digest('SHA-256',b));
const parent=(a,b)=>hash(cat(bytes(1),a,b));
function check(condition, message) {
  if (!condition) throw Error(message);
}

function uint(value, width) {
  const result=new Uint8Array(8);
  new DataView(result.buffer).setBigUint64(0,BigInt(value));
  return result.slice(8-width);
}
const vector = (body, width) => cat(uint(body.length, width), body);
function der(tag, ...parts) {
  const body = cat(...parts);
  check(body.length < 65536, 'DER field too large');
  const length = body.length < 128 ? bytes(body.length) :
    body.length < 256 ? bytes(129, body.length) : cat(bytes(130), uint(body.length, 2));
  return cat(bytes(tag), length, body);
}
const seq = (...parts) => der(48, ...parts);
const oid = value => der(6, encode(value, 'hex'));
const bitString = value => der(3, bytes(0), value);
const octets = value => der(4, value);
const version = der(160, der(2, bytes(2)));
const proofAlgorithm = seq(oid('2b06010505070643')); // 1.3.6.1.5.5.7.6.67
const keyAlgorithm = seq(oid('608648016503040311')); // ML-DSA-44
const name = (type, value) => seq(der(49, seq(type, value)));
const commonName = dns => name(oid('550403'), der(12, encode(dns)));

// Lab enterprise arc 32473 followed by a key-specific component.
async function anchor(key) {
  const fingerprint = await hash(key);
  let component = new DataView(fingerprint.buffer).getBigUint64(0);
  const encoded = [Number(component & 127n)];
  while ((component >>= 7n) > 0n) encoded.unshift(Number(component & 127n) | 128);
  const id = bytes(0x81, 0xfd, 0x59, ...encoded);
  const origin = 'oid/1.3.6.1.4.1.32473.' + new DataView(fingerprint.buffer).getBigUint64(0);
  const issuer = name(oid('2b06010505071903'), der(13, id));
  return { id, issuer, origin, fingerprint: hex(fingerprint) };
}

function utc(seconds) {
  const date = new Date(seconds * 1000);
  check(date.getUTCFullYear() >= 2000 && date.getUTCFullYear() < 2050, 'Outside lab time range');
  return der(23, encode(date.toISOString().slice(2,19).replace(/\D/g,'') + 'Z'));
}

async function entry(ca, index, key, start, dns) {
  const serial = der(2, uint((1n << 48n) + BigInt(index), 7));
  const validity = seq(utc(start), utc(start + 86400));
  const subject = commonName(dns);
  const san = seq(oid('551d11'), octets(seq(der(130, encode(dns)))));
  const usage = seq(oid('551d0f'), der(1, bytes(255)), octets(der(3, bytes(7,128))));
  const authority = seq(oid('551d23'), octets(seq(der(128, ca.id))));
  const extensions = der(163, seq(san, usage, authority));
  const tbs = seq(version, serial, proofAlgorithm, ca.issuer, validity, subject, key, extensions);
  // Section 5.2.1: empty extensions vector, type 1, then the contents of TBSCertificateLogEntry.
  const log = cat(bytes(0,0,0,1), version, ca.issuer, validity, subject, keyAlgorithm, octets(await hash(key)), extensions);
  return { tbs, log, leaf: await hash(cat(bytes(0), log)) };
}

function subtree(ca, root, count) {
  return cat(encode('subtree/v1\n\0'), vector(encode(ca.origin),1), uint(0,8),
    vector(encode(ca.origin + '.0.1'),1), uint(0,8), uint(count,8), root);
}
function certificate(ca, tbs, path, signature, count) {
  const cosigner = cat(vector(ca.id,1), vector(signature,2));
  const proof = cat(bytes(0,0), uint(0,6), uint(count,6), vector(path,2), vector(cosigner,3));
  return seq(tbs, proofAlgorithm, bitString(proof));
}

const caSignatureAlgorithm = keyAlgorithm; // RFC 9881: ML-DSA-44, absent parameters
const critical = der(1,bytes(255));
const caUsage = seq(oid('551d0f'),critical,octets(der(3,bytes(2,4))));
const basicCA = seq(oid('551d13'),critical,octets(seq(critical)));
async function conventional(rootName,serial, start, subject, key, extensions, signer, retain) {
  const validity = seq(utc(start),utc(start+30*86400));
  const tbs = seq(version,der(2,bytes(serial)),caSignatureAlgorithm,rootName,validity,subject,key,der(163,seq(...extensions)));
  const signature=await signer.sign(tbs);
  check(await signer.verify(tbs,signature),'CA signature failed');
  if(retain)retain(tbs,signature);
  return seq(tbs,caSignatureAlgorithm,bitString(signature));
}

function issuerExtensions(ca,count) {
  const range = seq(keyAlgorithm,der(2,uint(1n<<48n,7)),der(2,uint((1n<<48n)+BigInt(count-1),7)));
  return [basicCA,caUsage,seq(oid('551d0e'),octets(octets(ca.id))),
    seq(oid('2b06010505070126'),critical,octets(range))];
}


async function provider(){
 const c=crypto.subtle;
 const alg='ML-DSA-44';
 async function native(){
  const k=await c.generateKey(alg,false,['sign','verify']);
  return {spki:new Uint8Array(await c.exportKey('spki',k.publicKey)),
   sign:async m=>new Uint8Array(await c.sign(alg,k.privateKey,m)),
   verify:(m,s)=>c.verify(alg,k.publicKey,s,m)};
 }
 try {return [await native(),native,'Web Crypto']} catch {
  const {ml_dsa44:d}=await import('https://esm.sh/@noble/post-quantum@0.5.4/ml-dsa.js?bundle');
  function js(){
   const k=d.keygen();
   return {spki:seq(keyAlgorithm,bitString(k.publicKey)),sign:m=>d.sign(m,k.secretKey),verify:(m,s)=>d.verify(s,m,k.publicKey)};
  }
  return [js(),js,'@noble/post-quantum'];
 }
}
export async function issue(label,dns,n){
 check(/^[a-zA-Z0-9][a-zA-Z0-9 _-]{0,39}$/.test(label),'Use a short CA name with letters, numbers, spaces, _ or -.');
 check(dns.length<=200 && dns.includes('.') && dns.split('.').every(x=>/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(x)),'Enter a DNS name such as lab.example.test.');
 check([4,8,16,32,64].includes(n),'Invalid tree size');
 const [root,keygen,engine]=await provider(),signer=await keygen(),ca=await anchor(signer.spki);
 const start=Math.floor(Date.now()/1000),rn=commonName(label);
 const rootID=(await hash(root.spki)).slice(0,20);
 const rootCert=await conventional(rn,1,start,rn,root.spki,[basicCA,caUsage,seq(oid('551d0e'),octets(octets(rootID)))],root);
 let verifyIssuer;
 const issuer=await conventional(rn,2,start,ca.issuer,signer.spki,issuerExtensions(ca,n),root,(tbs,sig)=>{verifyIssuer=()=>root.verify(tbs,sig)});
 const records=[],keys=[];
 for(let i=0;i<n;i++){
  const name=i?'leaf'+i+'.'+dns:dns;
  const key=await keygen();
  keys.push(key);
  records.push({name,spki:key.spki,...await entry(ca,i,key.spki,start,name)});
 }
 const levels=[records.map(r=>r.leaf)];
 while(levels.at(-1).length>1){
  const row=levels.at(-1),next=[];
  for(let i=0;i<row.length;i+=2)next.push(await parent(row[i],row[i+1]));
  levels.push(next);
 }
 const digest=levels.at(-1)[0],input=subtree(ca,digest,n),signature=await signer.sign(input);
 check(signature.length===2420 && await signer.verify(input,signature),'Invalid signed subtree');
 for(const [i,r] of records.entries()){
  r.path=levels.slice(0,-1).map((a,j)=>a[(i>>j)^1]);
  r.cert=certificate(ca,r.tbs,cat(...r.path),signature,n);
 }
 async function verifyPath(i,alter=false){
  let h=await hash(cat(bytes(0),records[i].log));
  if(alter)h[0]^=1;
  for(const [j,s] of records[i].path.entries())h=(i>>j)&1?await parent(s,h):await parent(h,s);
  return hex(h)===hex(digest) && await signer.verify(subtree(ca,h,n),signature) && Date.now()/1000<start+86400;
 }
 async function prove(i,wrongKey=false){
  const nonce=crypto.getRandomValues(new Uint8Array(32));
  const transcript=await hash(cat(encode('MTC lab demonstration'),nonce,records[i].cert,issuer));
  const data=cat(new Uint8Array(64).fill(32),encode('TLS 1.3, server CertificateVerify'),bytes(0),transcript);
  const sig=await keys[wrongKey?i^1:i].sign(data);
  const valid=await keys[i].verify(data,sig);
  return {valid,nonce:hex(nonce),transcript:hex(transcript),bytes:sig.length};
 }
 async function audit(i,alter=false){
  const record=records[i],log=record.log.slice();
  if(alter)log[log.length-1]^=1;
  let h=await hash(cat(bytes(0),log));
  const steps=[{input:log.length+1,result:hex(h)}];
  for(const [j,sibling] of record.path.entries()){
   const left=(i>>j)&1,prev=h;
   h=left?await parent(sibling,h):await parent(h,sibling);
   steps.push({left:hex(left?sibling:prev),right:hex(left?prev:sibling),result:hex(h)});
  }
  const now=Date.now()/1000;
  return {steps,issuerOK:await verifyIssuer(),timeOK:now>=start&&now<start+86400,rootOK:hex(h)===hex(digest),signatureOK:await signer.verify(input,signature)};
 }
 return {audit,prove,rootPin:hex(await hash(root.spki)),rootCert,issuer,records,levels,digest,input,signature,verifyPath,engine,label,start};
}
