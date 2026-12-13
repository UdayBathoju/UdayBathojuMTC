// UdayBathojuMTC registration. Only the publishable key belongs here.
const host='https://opudqawivifitmmlquwf.supabase.co', key='sb_publishable_g9zv7fDR31dxmp7N4dkJNQ_cnVguUZy', site='https://udaybathoju.github.io/UdayBathojuMTC/';
const id=x=>document.getElementById(x);
const lab=id('lab'), access=id('access');
const say=s=>id('feedback').textContent=s;
let token;
const b64=a=>btoa(String.fromCharCode(...new Uint8Array(a))).replaceAll('+','-').replaceAll('/','_').replaceAll('=','');
async function request(path,data){
 const headers={apikey:key,'Content-Type':'application/json'};
 if(token) headers.Authorization='Bearer '+token;
 const res=await fetch(host+path,{headers,method:data?'POST':'GET',body:data?JSON.stringify(data):undefined,cache:'no-store',referrerPolicy:'no-referrer'});
 if(!res.ok)throw Error('Request failed');
 if(res.status===201||res.status===204)return;
 return res.json();
}
id('github').onclick=async()=>{
 try{
  const verifier=b64(crypto.getRandomValues(new Uint8Array(48)));
  sessionStorage.setItem('mtc-verifier',verifier);
  const challenge=b64(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(verifier)));
  const params=new URLSearchParams({provider:'github',redirect_to:site,code_challenge:challenge,code_challenge_method:'s256',scopes:'user:email'});
  location.assign(host+'/auth/v1/authorize?'+params);
 }catch{say('Enable session storage and use HTTPS to sign in.')}
};
async function status(){
 const rows=await request('/rest/v1/mtc_registrations?select=user_id&limit=1');
 if(!rows.length){id('profile').hidden=false;say('GitHub email verified. Complete your registration.');return}
 await import('./app.mjs');
 id('profile').reset();access.hidden=true;lab.hidden=false;id('erase').hidden=false;
}
async function start(){
 const q=new URLSearchParams(location.search),code=q.get('code');
 const verifier=sessionStorage.getItem('mtc-verifier');
 if(location.search||location.hash)history.replaceState({},'',location.pathname);
 if(!code||!verifier){if(q.has('error')||code)say('Sign-in was incomplete. Please try again.');return}
 sessionStorage.removeItem('mtc-verifier');
 id('github').disabled=true;say('Checking your GitHub sign-in…');
 try{
  const s=await request('/auth/v1/token?grant_type=pkce',{auth_code:code,code_verifier:verifier});
  if(!s.access_token||s.user?.app_metadata?.provider!=='github'||!s.user.email_confirmed_at||!s.user.email)throw Error();
  token=s.access_token;id('github').hidden=true;id('logout').hidden=false;
  setTimeout(()=>location.reload(),Math.min(3600,s.expires_in||3600)*1000);
  await status();
 }catch{say('Could not confirm registration. Please sign in again with a verified GitHub email.');id('github').disabled=false;id('github').hidden=false}
}
id('profile').onsubmit=async e=>{
 e.preventDefault();const phone=id('phone').value.replace(/[ ()-]/g,''),city=id('city').value.trim(),country=id('country').value.trim();
 if(!/^\+[1-9]\d{7,14}$/.test(phone)||!city||country.length<2)return say('Enter your international phone number, city and country.');
 id('join').disabled=true;
 try{await request('/rest/v1/mtc_registrations',{phone,city,country});await status()}
 catch{say('Registration failed. Sign in again or check the entered details.')}
 finally{id('join').disabled=false}
};
id('logout').onclick=async()=>{try{await request('/auth/v1/logout?scope=local',{})}finally{location.reload()}};
id('erase').onclick=async()=>{
 if(!confirm('Permanently delete your UdayBathojuMTC registration? Your GitHub account will stay intact.'))return;
 try{if(await request('/rest/v1/rpc/remove_my_mtc_registration',{})){location.reload();return}}catch{}
 alert('Deletion could not be confirmed. Sign in again and retry within 10 minutes.');
};
start();
