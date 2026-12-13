import { X509Certificate, createHash, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const cat = (...parts) => Buffer.concat(parts);
const bytes = (...values) => Buffer.from(values);
const hex = value => value.toString('hex');
const hash = value => createHash('sha256').update(value).digest();
const parent = (left, right) => hash(cat(bytes(1), left, right));
const legacyNames = ['a.uday.test', 'b.uday.test', 'c.uday.test', 'd.uday.test'];
const spki = key => key.export({ type: 'spki', format: 'der' });
function check(condition, message) {
  if (!condition) throw Error(message);
}

function uint(value, width) {
  const result = Buffer.alloc(8);
  result.writeBigUInt64BE(BigInt(value));
  return result.subarray(8 - width);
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
const oid = value => der(6, Buffer.from(value, 'hex'));
const bitString = value => der(3, bytes(0), value);
const octets = value => der(4, value);
const version = der(160, der(2, bytes(2)));
const proofAlgorithm = seq(oid('2b06010505070643')); // 1.3.6.1.5.5.7.6.67
const keyAlgorithm = seq(oid('608648016503040311')); // ML-DSA-44
const name = (type, value) => seq(der(49, seq(type, value)));
const commonName = dns => name(oid('550403'), der(12, Buffer.from(dns)));

// Lab enterprise arc 32473 followed by a key-specific component.
function anchor(key) {
  check(key.asymmetricKeyType === 'ml-dsa-44', 'Expected ML-DSA-44 trust anchor');
  const fingerprint = hash(spki(key));
  let component = fingerprint.readBigUInt64BE();
  const encoded = [Number(component & 127n)];
  while ((component >>= 7n) > 0n) encoded.unshift(Number(component & 127n) | 128);
  const id = bytes(0x81, 0xfd, 0x59, ...encoded);
  const origin = 'oid/1.3.6.1.4.1.32473.' + fingerprint.readBigUInt64BE();
  const issuer = name(oid('2b06010505071903'), der(13, id));
  return { id, issuer, origin, fingerprint: hex(fingerprint) };
}

function utc(seconds) {
  const date = new Date(seconds * 1000);
  check(date.getUTCFullYear() >= 2000 && date.getUTCFullYear() < 2050, 'Outside lab time range');
  return der(23, Buffer.from(date.toISOString().slice(2,19).replace(/\D/g,'') + 'Z'));
}

function entry(ca, index, key, start, dns) {
  const serial = der(2, uint((1n << 48n) + BigInt(index), 7));
  const validity = seq(utc(start), utc(start + 86400));
  const subject = commonName(dns);
  const san = seq(oid('551d11'), octets(seq(der(130, Buffer.from(dns)))));
  const usage = seq(oid('551d0f'), der(1, bytes(255)), octets(der(3, bytes(7,128))));
  const authority = seq(oid('551d23'), octets(seq(der(128, ca.id))));
  const extensions = der(163, seq(san, usage, authority));
  const tbs = seq(version, serial, proofAlgorithm, ca.issuer, validity, subject, key, extensions);
  // Section 5.2.1: empty extensions vector, type 1, then the contents of TBSCertificateLogEntry.
  const log = cat(bytes(0,0,0,1), version, ca.issuer, validity, subject, keyAlgorithm, octets(hash(key)), extensions);
  return { tbs, log, leaf: hash(cat(bytes(0), log)) };
}

function subtree(ca, root, count) {
  return cat(Buffer.from('subtree/v1\n\0'), vector(Buffer.from(ca.origin),1), uint(0,8),
    vector(Buffer.from(ca.origin + '.0.1'),1), uint(0,8), uint(count,8), root);
}
function certificate(ca, tbs, path, signature, count) {
  const cosigner = cat(vector(ca.id,1), vector(signature,2));
  const proof = cat(bytes(0,0), uint(0,6), uint(count,6), vector(path,2), vector(cosigner,3));
  return seq(tbs, proofAlgorithm, bitString(proof));
}

const site = 'udaymtc.test.com';
const caSignatureAlgorithm = keyAlgorithm; // RFC 9881: ML-DSA-44, absent parameters
const critical = der(1,bytes(255));
const caUsage = seq(oid('551d0f'),critical,octets(der(3,bytes(2,4))));
const basicCA = seq(oid('551d13'),critical,octets(seq(critical)));
const rootName = commonName('UdayRoot');
const pemCertificate = raw => new X509Certificate(raw).toString();

function conventional(serial, start, subject, key, extensions, signer) {
  const validity = seq(utc(start),utc(start+30*86400));
  const tbs = seq(version,der(2,bytes(serial)),caSignatureAlgorithm,rootName,validity,subject,spki(key),der(163,seq(...extensions)));
  return seq(tbs,caSignatureAlgorithm,bitString(sign(null,tbs,signer)));
}

function issuerExtensions(ca,count) {
  const range = seq(keyAlgorithm,der(2,uint(1n<<48n,7)),der(2,uint((1n<<48n)+BigInt(count-1),7)));
  return [basicCA,caUsage,seq(oid('551d0e'),octets(octets(ca.id))),
    seq(oid('2b06010505070126'),critical,octets(range))];
}

// Split at the largest power of two strictly below the current width.
const split = width => 2 ** Math.floor(Math.log2(width-1));
function build(records,offset=0) {
  if (records.length === 1) return {digest:records[0].leaf, label:records[0].dns};
  const cut = split(records.length);
  const left = build(records.slice(0,cut),offset);
  const right = build(records.slice(cut),offset+cut);
  records.forEach((record,i) => record.path.push(i<cut ? right.digest : left.digest));
  return {left,right,digest:parent(left.digest,right.digest),label:'Leaves '+offset+' to '+(offset+records.length-1)};
}

function treePage(tree, count) {
  function render(node,depth) {
    const title = '<code>'+hex(node.digest)+'</code>';
    if (!node.left) return '<li><a href="'+node.label+'.cer">'+node.label+'</a>'+title+'</li>';
    return '<li><details '+(depth<3?'open':'')+'><summary>'+node.label+'</summary>'+title+
      '<ul>'+render(node.left,depth+1)+render(node.right,depth+1)+'</ul></details></li>';
  }
  return `<!doctype html><meta charset="utf-8"><title>UdayRoot | Merkle tree</title>
  <style>body{font:16px/1.6 system-ui;color:#123047;background:#eef4f7;max-width:1050px;margin:4% auto;padding:18px}
  header{background:#11344d;color:white;padding:20px;border-radius:12px}header a{color:#8ff3dd}
  ul{list-style:none;padding-left:18px;border-left:2px solid #9dbacb}li{margin:10px 0;padding:10px;background:white;border-radius:8px}
  summary,a{font-weight:650;color:#076855;cursor:pointer}code{display:block;overflow-wrap:anywhere}</style>
  <header><h1>${site}</h1><a href="udayroot.cer">UdayRoot</a> &rarr; <a href="udayissuer.cer">ML-DSA-44 issuer</a> &rarr; ${count} leaves
  <p>UdayRoot and its issuer use ML-DSA-44. The separate HTTPS certificate has an EC endpoint key and an ML-DSA-44 signature. Select a branch to see its children or a name to inspect its MTC.</p></header>
  <h2>SHA-256 Merkle tree</h2><ul>${render(tree,0)}</ul>`;
}

function inspectRoot(file) {
  const cert = new X509Certificate(readFileSync(file));
  const fields = reader(reader(cert.raw)(48).body);
  const tbs = reader(fields(48).body);
  tbs(160);
  tbs(2);
  check(tbs(48).raw.equals(caSignatureAlgorithm) && fields(48).raw.equals(caSignatureAlgorithm),
    'Expected ML-DSA-44 certificate signature algorithm');
  const signature = fields(3).body.subarray(1);
  check(cert.ca && cert.subject===cert.issuer &&
    cert.publicKey.asymmetricKeyType==='ml-dsa-44' && cert.verify(cert.publicKey),
    'UdayRoot self-signature or public key validation failed');
  console.table({subject:cert.subject,issuer:cert.issuer,publicKey:cert.publicKey.asymmetricKeyType,
    signatureAlgorithm:'ML-DSA-44',oid:'2.16.840.1.101.3.4.3.17',selfSignature:'PASS',
    signatureBytes:signature.length,certificateBytes:cert.raw.length,sha256:hex(hash(cert.raw))});
  return cert;
}

function generate(dir, size='16') {
  const count = Number(size);
  check(Number.isInteger(count) && count>=1 && count<=1024,'Choose 1 to 1024 leaves');
  mkdirSync(dir,{mode:0o700});
  const save = (file,data) => writeFileSync(join(dir,file),data,{flag:'wx',mode:0o600});
  function newKey(label, algorithm='ml-dsa-44') {
    const pair = algorithm==='ec' ? generateKeyPairSync('ec',{namedCurve:'prime256v1'}) : generateKeyPairSync(algorithm);
    save(label+'_private.pem',pair.privateKey.export({type:'pkcs8',format:'pem'}));
    return pair;
  }
  function saveCert(label,data) {
    save(label+'.cer',data);
    save(label+'.pem',pemCertificate(data));
  }
  const start = Math.floor(Date.now()/1000);
  const root = newKey('udayroot');
  const rootID = hash(spki(root.publicKey)).subarray(0,20);
  const rootCert = conventional(1,start,rootName,root.publicKey,
    [basicCA,caUsage,seq(oid('551d0e'),octets(octets(rootID)))],root.privateKey);
  saveCert('udayroot',rootCert);
  save('udayroot_public.pem',root.publicKey.export({type:'spki',format:'pem'}));
  inspectRoot(join(dir,'udayroot.cer'));
  const signer = newKey('udayissuer');
  const ca = anchor(signer.publicKey);
  saveCert('udayissuer',conventional(2,start,ca.issuer,signer.publicKey,issuerExtensions(ca,count),root.privateKey));
  const web = newKey(site+'.tls','ec');
  const webExtensions = [seq(oid('551d13'),critical,octets(seq())),
    seq(oid('551d0f'),critical,octets(der(3,bytes(7,128)))),
    seq(oid('551d25'),octets(seq(oid('2b06010505070301')))),
    seq(oid('551d11'),octets(seq(der(130,Buffer.from(site)))))];
  saveCert(site+'.tls',conventional(3,start,commonName(site),web.publicKey,webExtensions,root.privateKey));
  const records = Array.from({length:count},(_,i)=>{
    const dns = i===0 ? site : 'leaf'+i+'.uday.test';
    const pair = newKey(dns);
    const record = entry(ca,i,spki(pair.publicKey),start,dns);
    save(dns+'.logentry',record.log);
    return {...record,dns,path:[]};
  });
  const tree = build(records);
  const input = subtree(ca,tree.digest,count);
  const signature = sign(null,input,signer.privateKey);
  save('subtree.bin',input);
  save('subtree.sig',signature);
  for (const record of records) {
    saveCert(record.dns,certificate(ca,record.tbs,cat(...record.path),signature,count));
  }
  save('tree.html',treePage(tree,count));
  console.log('Merkle root',hex(tree.digest));
  console.log(count,'MTC leaves | 1 ML-DSA-44 subtree signature | 3 separate ML-DSA-44 certificate signatures');
}

// Read just the fields needed to reproduce this exact, fixed profile.
// Full byte comparison below rejects all unsupported fields and encodings.
function reader(data) {
  let offset = 0;
  return tag => {
    const start = offset;
    check(data[offset++] === tag,'Unexpected DER tag');
    const first = data.readUInt8(offset++);
    let length = first;
    if (first >= 128) {
      check(first === 129 || first === 130,'Invalid length');
      length = data.readUIntBE(offset,first-128);
      offset += first-128;
    }
    const body = data.subarray(offset,offset+length);
    check(body.length === length,'Truncated field');
    offset += length;
    return {body,raw:data.subarray(start,offset)};
  };
}

function verifyLeaf(file, trust, expected, issuerFile) {
  const issuer = issuerFile ? new X509Certificate(readFileSync(issuerFile)) : null;
  const trustedKey = issuer ? issuer.publicKey : createPublicKey(readFileSync(trust));
  const ca = anchor(trustedKey);
  const input = readFileSync(file);
  const pem = input.toString('ascii').trim().match(/^-----BEGIN CERTIFICATE-----\s+([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----$/);
  const data = pem && input[0] === 45 ? Buffer.from(pem[1],'base64') : input;
  const cert = reader(reader(data)(48).body);
  const tbs = reader(cert(48).body);
  tbs(160);
  const serial = tbs(2).body;
  const index = serial.readUIntBE(1,6);
  tbs(48);
  tbs(48);
  const date = reader(tbs(48).body)(23).body.toString();
  const fields = date.match(/^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/);
  check(fields,'Malformed validity');
  const [year,month,day,hour,minute,second] = fields.slice(1).map(Number);
  const start = Date.UTC(2000+year,month-1,day,hour,minute,second)/1000;
  tbs(48);
  const key = tbs(48).raw;
  const parsed = createPublicKey({key,format:'der',type:'spki'});
  check(parsed.asymmetricKeyType === 'ml-dsa-44' && spki(parsed).equals(key),'Wrong endpoint key type');
  cert(48);
  const proof = cert(3).body.subarray(1);
  const count = proof.readUIntBE(8,6);
  check(count>=1 && count<=1024 && index<count,'Invalid leaf position');
  if (issuer) {
    const rootCert = inspectRoot(trust);
    const current = Date.now();
    for (const item of [issuer,rootCert]) {
      check(item.ca && Date.parse(item.validFrom)<=current && current<=Date.parse(item.validTo),'CA validity or constraints failed');
    }
    check(rootCert.verify(rootCert.publicKey) &&
      issuer.issuer===rootCert.subject && issuer.verify(rootCert.publicKey),'Untrusted issuer');
    const caBody = reader(reader(reader(issuer.raw)(48).body)(48).body);
    for (const tag of [160,2,48,48,48]) caBody(tag);
    check(caBody(48).raw.equals(ca.issuer) && caBody(48).raw.equals(spki(trustedKey)) &&
      caBody(163).body.equals(seq(...issuerExtensions(ca,count))),'CA identifier or permitted serial range mismatch');
    // Reconstruct the signed certificate below with the exact expected DNS name.
  } else {
    check(count===4 && legacyNames[index]===expected,'For new certificates supply the root and issuer certificate');
  }
  const path = proof.subarray(16,16+proof.readUInt16BE(14));
  const signature = proof.subarray(-2420);
  const record = entry(ca,index,key,start,expected);
  check(signature.length===2420 && certificate(ca,record.tbs,path,signature,count).equals(data),
    'Certificate differs from expected lab profile or issuer');
  let offset = 0;
  function reconstruct(position,width) {
    if (width===1) return record.leaf;
    const cut = split(width);
    const left = position<cut;
    const child = left ? reconstruct(position,cut) : reconstruct(position-cut,width-cut);
    const sibling = path.subarray(offset,offset+32);
    check(sibling.length===32,'Missing sibling');
    offset += 32;
    const digest = left ? parent(child,sibling) : parent(sibling,child);
    console.log(left?'Right sibling':'Left sibling',hex(sibling),'=>',hex(digest));
    return digest;
  }
  const root = reconstruct(index,count);
  check(offset===path.length,'Extra proof bytes');
  console.table({expected,index,count,issuer:ca.origin,leaf:hex(record.leaf),root:hex(root),
    validUntil:new Date((start+86400)*1000).toISOString(),proofBytes:path.length,signatureBytes:signature.length});
  check(verify(null,subtree(ca,root,count),trustedKey,signature),'Invalid subtree signature or Merkle path');
  const now = Date.now()/1000;
  check(start <= now && now < start+86400,'Certificate outside validity period');
  console.log('PASS |',expected,'| MTC inclusion and ML-DSA-44 signature verified');
}

async function httpsDemo(dir,client) {
  const https = await import('node:https');
  const read = file => readFileSync(join(dir,file));
  if (client) {
    const request = https.get({hostname:'127.0.0.1',port:8443,servername:site,headers:{Host:site},
      ca:read('udayroot.pem'),agent:false},response=>{
      console.log('HTTPS',response.statusCode,'| verified',response.socket.getPeerCertificate().subject.CN);
      response.resume();
      if (response.statusCode!==200) process.exitCode=1;
    });
    request.on('error',fail);
    return;
  }
  const server = https.createServer({key:read(site+'.tls_private.pem'),cert:read(site+'.tls.pem')},(req,res)=>{
    const file = req.url==='/' ? 'tree.html' : req.url.slice(1);
    const allowed = /^(udayroot|udayissuer|udaymtc\.test\.com|leaf[0-9]+\.uday\.test)\.cer$/;
    if (file!=='tree.html' && !allowed.test(file)) return res.writeHead(404).end();
    try {
      const data = read(file);
      res.writeHead(200,{'Content-Type':file==='tree.html'?'text/html; charset=utf-8':'application/pkix-cert'}).end(data);
    } catch { res.writeHead(404).end(); }
  });
  server.on('error',fail);
  server.listen(8443,'127.0.0.1',()=>console.log('Loopback HTTPS on port 8443. Run the probe in another terminal. Ctrl+C stops the server.'));
}
function fail(error) {
  console.error('FAIL |',error.message);
  process.exitCode = 1;
}
try {
  const [command,...args] = process.argv.slice(2);
  if (command==='generate' && [1,2].includes(args.length)) generate(...args);
  else if (command==='inspect-root' && args.length===1) inspectRoot(args[0]);
  else if (command==='verify' && [3,4].includes(args.length)) verifyLeaf(...args);
  else if (['serve','probe'].includes(command) && args.length===1) await httpsDemo(args[0],command==='probe');
  else {
    console.log('node udayx509.mjs generate lab 16\nnode udayx509.mjs inspect-root lab/udayroot.cer\nnode udayx509.mjs verify lab/udaymtc.test.com.cer lab/udayroot.cer udaymtc.test.com lab/udayissuer.cer\nnode udayx509.mjs serve lab\nnode udayx509.mjs probe lab');
    if (command && command!=='--help') process.exitCode=2;
  }
} catch (error) { fail(error); }


