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
async function login(provider){
 try{
  const verifier=b64(crypto.getRandomValues(new Uint8Array(48)));
  sessionStorage.setItem('mtc-verifier',verifier);
  const challenge=b64(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(verifier)));
  const params=new URLSearchParams({provider,redirect_to:site,code_challenge:challenge,code_challenge_method:'s256',scopes:provider==='github'?'user:email':'openid email profile'});
  location.assign(host+'/auth/v1/authorize?'+params);
 }catch{say('Enable session storage and use HTTPS to sign in.')}
};
id('github').onclick=()=>login('github');
if(id('google')){
 id('google').onclick=()=>login('google');
 request('/auth/v1/settings').then(v=>{if(v.external?.google&&!token)id('google').hidden=false}).catch(()=>{});
}
async function status(){
 const rows=await request('/rest/v1/mtc_registrations?select=user_id&limit=1');
 if(!rows.length){id('profile').hidden=false;say('Complete your profile to enter the lab.');return}
 await import('./app.mjs?v=7');
 id('profile').reset();access.hidden=true;lab.hidden=false;
}
async function start(){
 const q=new URLSearchParams(location.search),code=q.get('code');
 const verifier=sessionStorage.getItem('mtc-verifier');
 if(location.search||location.hash)history.replaceState({},'',location.pathname);
 if(!code||!verifier){if(q.has('error')||code)say('Sign-in was incomplete. Please try again.');return}
 sessionStorage.removeItem('mtc-verifier');
 id('github').disabled=true;say('Checking your sign-in…');
 try{
  const s=await request('/auth/v1/token?grant_type=pkce',{auth_code:code,code_verifier:verifier});
  if(!s.access_token||!['github','google'].includes(s.user?.app_metadata?.provider)||!s.user.email_confirmed_at||!s.user.email)throw Error();
  token=s.access_token;
  if(id('google'))id('google').hidden=true;
  if(id('username'))id('username').value=(s.user.user_metadata?.user_name||'').slice(0,60);
  if(id('email'))id('email').textContent=s.user.email;id('github').hidden=true;id('logout').hidden=false;
  setTimeout(()=>location.reload(),Math.min(3600,s.expires_in||3600)*1000);
  await status();
 }catch{say('Could not confirm registration. Please sign in again with a verified email.');id('github').disabled=false;id('github').hidden=false}
}
id('profile').onsubmit=async e=>{
 e.preventDefault();const username=id('username')?.value.trim(),city=id('city').value.trim(),country=id('country').value.trim();
 if((id('username')&&!username)||!city||country.length<2)return say('Enter a username, city and country.');
 id('join').disabled=true;
 try{await request('/rest/v1/mtc_registrations',{username,city,country});await status()}
 catch{say('Registration failed. Sign in again or check the entered details.')}
 finally{id('join').disabled=false}
};
id('logout').onclick=async()=>{try{await request('/auth/v1/logout?scope=local',{})}finally{location.reload()}};
start();
