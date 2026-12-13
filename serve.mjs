import http from 'node:http';
import {readFile} from 'node:fs/promises';
const files={'/':'index.html','/index.html':'index.html','/engine.mjs':'engine.mjs','/app.mjs':'app.mjs'};
http.createServer(async(req,res)=>{
 const file=files[req.url];
 if(typeof file!=='string'){res.writeHead(404).end();return}
 try{
  let data=await readFile(new URL('./'+file,import.meta.url));
  // Keep local experiments independent of the public site's OAuth and database.
  if(file==='index.html') data=data.toString().replace(/<div id="access">[\s\S]*?<div id="lab" hidden>/,'<div id="lab">').replace(/<script type="module">[\s\S]*?<\/script>/,'').replace(/src="register\.mjs[^"]*"/,'src="app.mjs"');
  res.writeHead(200,{'Content-Type':file.endsWith('mjs')?'text/javascript':file.endsWith('zip')?'application/zip':'text/html; charset=utf-8'}).end(data)}
 catch{res.writeHead(404).end()}
}).listen(8716,'127.0.0.1',()=>console.log('http://127.0.0.1:8716/'));

