import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createPrivateKey, createPublicKey, verify, sign, createHash } from 'node:crypto';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { device, http, random } from '../devices.mjs';
const [dir,peerPort,adminPort,issuer,credentialFile]=process.argv.slice(2);
const operator=readFileSync(credentialFile,'utf8').trim();
const a=device(),b=device('p256'),c=device('p256');
const store=join(dir,'shared.sqlite');
const pause=ms=>new Promise(done=>setTimeout(done,ms));
const config=d=>({base:issuer+'/provider',ca:join(dir,'ca.pem'),key:d.key.export({format:'jwk'}),store});
function start(d,op,fields={}){
  const proc=spawn('target/debug/device-client',[],{stdio:'pipe'});
  let text='',err='';proc.stdout.on('data',x=>text+=x);proc.stderr.on('data',x=>err+=x);
  const done=new Promise((resolve,reject)=>{
    proc.on('error',reject);proc.on('exit',(code,signal)=>{
      if(code===0)resolve(JSON.parse(text));else reject(new Error(op+' '+(err.trim()||signal)));
    });
  });
  proc.stdin.end(JSON.stringify({...config(d),op,...fields}));return {proc,done};
}
const run=(d,op,fields)=>start(d,op,fields).done;
async function admin(operation,fields={}){
  const res=await http(adminPort,'/admin/v1/operations',{body:JSON.stringify({operation,...fields}),headers:{'content-type':'application/json',authorization:'Bearer '+operator}});
  assert.equal(res.status,200,res.value?.error);return res.value;
}
const accepts=async token=>(await http(peerPort,'/fixture/observe',{body:JSON.stringify({accepts:token}),headers:{'content-type':'application/json'}})).value;
function admission(suite){
  const t=Math.floor(Date.now()/1000),encode=v=>Buffer.from(JSON.stringify(v)).toString('base64url');
  const iss='test-'+suite;
  const input=encode({alg:suite==='ed25519'?'EdDSA':'ES256',kid:suite,typ:'siwk-admission+jwt'})+'.'+encode({iss,aud:issuer,jti:random(),iat:t-1,exp:t+240,ref:'p7'});
  return {type:'issuer',token:input+'.'+sign(suite==='ed25519'?null:'sha256',Buffer.from(input),{key:createPrivateKey(readFileSync(join(dir,suite+'.pem'))),dsaEncoding:'ieee-p1363'}).toString('base64url')};
}
for(const d of [a,c]){
  const token=admission(d.suite);
  await run(d,'register',{admission:token});
  const recovered=await run(d,'register',{admission:token});
  assert.equal(recovered.account_id,d.did);assert.ok(await accepts(recovered.access_token));
}
const {enrollment_code:code}=await run(a,'authorize',{new_did:b.did});
const enrolled=await run(b,'enroll',{account:a.did,code});assert.ok(await accepts(enrolled.access_token));
await run(b,'extension',{account:a.did});
const sessions=await Promise.all(Array.from({length:5},()=>run(a,'session')));
assert.ok(sessions.every(s=>s.generation===1&&s.session.access_token===sessions[0].session.access_token));
assert.ok(await accepts(sessions[0].session.access_token));
const newer=await Promise.all(Array.from({length:4},()=>run(a,'session',{rejected:1})));
assert.ok(newer.every(s=>s.generation===2));assert.equal(await accepts(sessions[0].session.access_token),false);
await pause(8000);
const renewed=await run(a,'session',{margin:6});assert.equal(renewed.generation,3);
const marker=join(dir,'renewing');
const interrupted=start(a,'session',{marker,rejected:3});const died=assert.rejects(interrupted.done,/SIGKILL/);
for(let tries=0;tries<50&&!existsSync(marker);tries++)await pause(100);
assert.ok(existsSync(marker));interrupted.proc.kill('SIGKILL');await died;
const recovery=run(a,'session',{rejected:3});
const {kid}=await admin('publish_key',{algorithm:'ES256'});await admin('activate_key',{kid});
await admin('register_service',{registration:{client_id:'direct',direct:true,algorithm:'ES256'}});
const [first,second]=await Promise.all([run(a,'direct',{client_id:'direct'}),run(a,'direct',{client_id:'direct'})]);
assert.notEqual(first.token,second.token);
const metadata=await(await fetch(issuer+'/.well-known/openid-configuration')).json();
const jwks=await(await fetch(metadata.jwks_uri)).json();
for(const token of [first.token,second.token]){
  const [h,p,sig]=token.split('.');
  const header=JSON.parse(Buffer.from(h,'base64url')),claims=JSON.parse(Buffer.from(p,'base64url'));
  const key=createPublicKey({key:jwks.keys.find(k=>k.kid===header.kid),format:'jwk'});
  assert.ok(verify('sha256',Buffer.from(h+'.'+p),{key,dsaEncoding:'ieee-p1363'},Buffer.from(sig,'base64url')));
  assert.equal(claims.iss,issuer);assert.equal(claims.aud,'direct');assert.ok(claims.exp>Date.now()/1000);
}
const uri='https://localhost:'+new URL(issuer).port+'/return';
await admin('register_service',{registration:{client_id:'service',authorization_code:true,redirect_uris:[uri],token_endpoint_auth_method:'client_secret_basic',algorithm:'ES256'},client_secret:random()});
const query=new URLSearchParams({client_id:'service',redirect_uri:uri,response_type:'code',scope:'openid',code_challenge_method:'S256',code_challenge:createHash('sha256').update(random()).digest('base64url')});
const service='https://localhost:'+new URL(issuer).port;
for(const [cb,mode,sep] of [['http://127.0.0.1:42111/cb?app=1','query','&'],['org.example.app:/cb','query','?'],['https://example.invalid/cb?app=1','fragment','#']]){
  const state=random(); const fields={start:service+'/start?'+query,client_id:'service',callback:cb,mode,state};
  writeFileSync(join(dir,'rp','callback'),cb+sep+'code=return&state='+state);
  assert.equal((await run(a,'signin',fields)).code,'return');
  if (mode==='query' && cb.includes('?')) {
    const reordered=new URL(cb);
    reordered.search=new URLSearchParams({code:'return',state,app:'1'}).toString();
    writeFileSync(join(dir,'rp','callback'),reordered.href);
    assert.equal((await run(a,'signin',fields)).code,'return');
  }
  await assert.rejects(run(a,'signin',{...fields,state:'wrong'}),/CallbackMismatch/);
  await assert.rejects(run(a,'signin',{...fields,client_id:'wrong'}),/UntrustedDestination/);
  await assert.rejects(run(a,'signin',{...fields,start:service+'/start?'+query+'&fixture_issuer=foreign'}),/UntrustedDestination/);
  await assert.rejects(run(a,'signin',{...fields,start:service+'/html'}),/BrowserRequired/);
  await assert.rejects(run(a,'signin',{...fields,start:service+'/loop'}),/RedirectLimit/);
  await assert.rejects(run(a,'signin',{...fields,start:issuer+'/authorize?'+query}),/UntrustedDestination/);
}
const restored=await recovery;assert.equal(restored.generation,4);assert.ok(await accepts(restored.session.access_token));
console.log('P7 signed HTTP, P-256 DER, issuer retry, persistent renewal after process death, non-rotating direct tokens, cookie-bound redirects and callbacks passed');
