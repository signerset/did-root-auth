import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, existsSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { createPublicKey, generateKeyPairSync, verify, webcrypto } from 'node:crypto';
import * as oidc from 'openid-client';
import { createLocalJWKSet, jwtVerify } from 'jose';
import { execFileSync } from 'node:child_process';
import { client, device, http, random } from '../devices.mjs';

const [scenario, dir, providerPort, adminPort, issuer, credentialFile] = process.argv.slice(2);
const credential=readFileSync(credentialFile,'utf8').trim();
const api=client(providerPort,issuer);
const result=r=>{assert.equal(r.status,200,r.value?.error);return r.value;};
const denied=(r,err)=>assert.equal(r.value?.error,err);
const call=(operation,fields={})=>http(adminPort,'/admin/v1/operations',{body:JSON.stringify({operation,...fields}),headers:{'content-type':'application/json',authorization:'Bearer '+credential}});
const admin=async(op,fields)=>result(await call(op,fields));
const uri='https://localhost:'+new URL(issuer).port+'/return';
const direct=(d,account,client_id,options)=>api.post(d,'token',{account_id:account,client_id},options);
const idToken=async(d,account,id)=>result(await direct(d,account,id)).access_token;
const signup=async(d)=>result(await api.post(d,'register',{}));
const jwks=async()=>await (await fetch(issuer+'/jwks')).json();
function claims(token,keys){
  const [hdr,payload,sig]=token.split('.');
  const header=JSON.parse(Buffer.from(hdr,'base64url')), body=JSON.parse(Buffer.from(payload,'base64url'));
  const jwk=keys.keys.find(j=>j.kid===header.kid);
  assert.ok(jwk);assert.equal(jwk.alg,header.alg);
  const key=createPublicKey({key:jwk,format:'jwk'});
  assert.ok(verify('sha256',Buffer.from(hdr+'.'+payload),{key,dsaEncoding:'ieee-p1363'},Buffer.from(sig,'base64url')));
  assert.equal(body.iss,issuer);assert.ok(body.iat<=Math.floor(Date.now()/1000)+1);
  return body;
}
const expectNoPrivate=keys=>keys.keys.forEach(k=>{for(const member of ['d','p','q','dp','dq','qi'])assert.ok(!(member in k));});
const service=(client_id,extra={})=>({client_id,direct:true,...extra});
const install=reg=>admin('register_service',{registration:reg});
const edit=reg=>call('change_service',{registration:reg});
const pause=ms=>new Promise(done=>setTimeout(done,ms));
async function logout(file,n){
  for(let i=0;i<60;i++){
    if(existsSync(file)){const lines=readFileSync(file,'utf8').trim().split('\n');if(lines.length>=n)return lines;}
    await pause(200);
  }
  assert.fail('logout delivery timed out');
}
function sql(statement){
  return execFileSync('docker',['exec','-i',process.env.TEST_PG,'psql','-XqAt','-v','ON_ERROR_STOP=1','-U','postgres','-d','didlogin'],{input:statement,encoding:'utf8'}).trim();
}
async function race(table,change,attempts){
  assert.ok(['accounts','enrollments'].includes(table));
  sql(`CREATE OR REPLACE FUNCTION test_transition() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(2); RETURN NEW; END; $$;
       CREATE TRIGGER test_pause BEFORE UPDATE OF state ON ${table} FOR EACH ROW EXECUTE FUNCTION test_transition();`);
  try{
    const changing=change();
    let held=false;
    for(let i=0;i<20;i++){if(sql("SELECT count(*) FROM pg_stat_activity WHERE datname='didlogin' AND wait_event='PgSleep'")!=='0'){held=true;break;}await pause(40);}
    assert.ok(held,'state transition did not enter the test barrier');
    const results=await Promise.all(attempts.map(fn=>fn()));await changing;return results;
  }finally{sql(`DROP TRIGGER test_pause ON ${table}; DROP FUNCTION test_transition();`);}
}
if(scenario==='restart'){
  const prior=JSON.parse(readFileSync(join(dir,'continuity'),'utf8'));
  const d=device();
  const code=await admin('recovery_code',{account_id:prior.account,new_did:d.did});
  result(await api.post(d,'keys/enroll',{account_id:prior.account,enrollment_code:code.enrollment_code}));
  await admin('remove_service',{client_id:'pair'});
  await install(service('pair',{subject_type:'pairwise'}));
  assert.equal(claims(await idToken(d,prior.account,'pair'),await jwks()).sub,prior.subject);
  console.log('P6A restart, rotated derivation secret and registration continuity passed');
  process.exit(0);
}
if(scenario==='collision'){
  const original=JSON.parse(readFileSync(join(dir,'continuity'),'utf8'));
  const d=device();await signup(d);
  const sub=claims(await idToken(d,d.did,'pair'),await jwks()).sub;
  writeFileSync(join(dir,'collision'),JSON.stringify({d:d.key.export({format:'jwk'}),did:d.did,sub,other:original.account}),{mode:0o600});
  process.exit(0);
}
if(scenario==='collided'){
  const fixture=JSON.parse(readFileSync(join(dir,'collision'),'utf8'));
  const {createPrivateKey}=await import('node:crypto');
  const d={did:fixture.did,suite:'ed25519',key:createPrivateKey({key:fixture.d,format:'jwk'})};
  denied(await direct(d,d.did,'pair'),'operation_conflict');
  console.log('P6A injected namespace collision refused issuance');
  process.exit(0);
}
if(scenario==='required'){
  denied(await call('register_service',{registration:service('no-logout')}),'invalid_request');
  await install(service('mandatory',{backchannel_logout_uri:'https://rp.siwk.test/logout'}));
  denied(await edit(service('mandatory')),'invalid_request');
  const fresh=device(),account=(await signup(fresh)).account_id;
  const secret=random(),client_id='brief-code';
  await admin('register_service',{registration:{client_id,authorization_code:true,token_lifetime:2,redirect_uris:[uri],backchannel_logout_uri:'https://rp.siwk.test/logout',token_endpoint_auth_method:'client_secret_basic'},client_secret:secret});
  const verifier=oidc.randomPKCECodeVerifier(),challenge=await oidc.calculatePKCECodeChallenge(verifier);
  const q=new URLSearchParams({client_id,redirect_uri:uri,response_type:'code',scope:'openid',code_challenge:challenge,code_challenge_method:'S256'});
  const begin=async()=>(await(await fetch(issuer+'/authorize?'+q,{headers:{accept:'application/json'}})).json()).request_id;
  const complete=request_id=>api.post(fresh,'authorize',{account_id:account,request_id});
  const redeem=code=>fetch(issuer+'/oauth/token',{method:'POST',
    headers:{authorization:'Basic '+Buffer.from(client_id+':'+secret).toString('base64')},
    body:new URLSearchParams({grant_type:'authorization_code',code_verifier:verifier,redirect_uri:uri,code})});
  const issueCode=async()=>new URL(result(await complete(await begin())).redirect_to).searchParams.get('code');
  const tokenSet=await (await redeem(await issueCode())).json();
  assert.equal(tokenSet.expires_in,2);
  const readInfo=()=>fetch(issuer+'/userinfo',{headers:{authorization:'Bearer '+tokenSet.access_token}});
  assert.equal((await readInfo()).status,200);
  const expires=await begin(),code=await issueCode();
  await pause(2200);
  denied(await complete(expires),'authorization_request_invalid');
  assert.equal((await (await redeem(code)).json()).error,'invalid_grant');
  assert.equal((await readInfo()).status,401);
  console.log('P6A required logout setting, request, code and UserInfo bearer expiry passed');
  process.exit(0);
}
const md=await(await fetch(issuer+'/.well-known/openid-configuration')).json();
assert.equal(md.issuer,issuer);assert.deepEqual(md.response_types_supported,['code']);
assert.deepEqual(md.grant_types_supported,['authorization_code']);assert.deepEqual(md.code_challenge_methods_supported,['S256']);
assert.ok(md.backchannel_logout_supported&&md.backchannel_logout_session_supported&&md.authorization_response_iss_parameter_supported);
assert.deepEqual(md.siwk_versions_supported,['1']);assert.deepEqual(md.siwk_admission_types_supported,[]);
for(const key of ['siwk_register_endpoint','siwk_token_endpoint','siwk_authorize_endpoint','siwk_key_authorization_endpoint','siwk_key_enrollment_endpoint','siwk_key_removal_endpoint']){
  assert.equal(new URL(md[key]).origin,issuer);const res=await fetch(md[key],{method:'POST'});assert.notEqual(res.status,404);
}
const a=device(),b=device('p256'),outsider=device(),account=(await signup(a)).account_id;
const enrol=result(await api.post(a,'keys/authorize',{account_id:account,new_did:b.did}));
result(await api.post(b,'keys/enroll',{account_id:account,enrollment_code:enrol.enrollment_code}));
for(const alg of ['RS256','ES256']){
  const {kid}=await admin('publish_key',{algorithm:alg});assert.ok((await jwks()).keys.some(k=>k.kid===kid));
  await admin('activate_key',{kid});
}
const publicReg=id=>service(id,{subject_type:'public'});
const logoutUri='https://rp.siwk.test/logout';
await install(service('pair',{backchannel_logout_uri:logoutUri}));
await install(service('pair2',{algorithm:'ES256',backchannel_logout_uri:logoutUri}));
await install(publicReg('public1'));await install(publicReg('public2'));
denied(await call('register_service',{registration:{...service('override'),aud:'other'}}),'invalid_request');
denied(await direct(a,account,'unknown'),'client_unknown');
denied(await direct(outsider,account,'pair'),'key_not_enrolled');
const now=Math.floor(Date.now()/1000);
denied(await api.post(a,'token',{account_id:account,client_id:'pair',audience:'https://other.test'}),'audience_mismatch');
denied(await direct(a,account,'pair',{created:now-100,expires:now-65}),'signature_expired');
const badSig=api.make(a,'token',{account_id:account,client_id:'pair'});
badSig.headers.Signature=badSig.headers.Signature.replace(/(:)([A-Za-z0-9+/])/,(m,x,y)=>x+(y==='A'?'B':'A'));
denied(await api.send(badSig),'signature_invalid');
const saved=api.make(b,'token',{account_id:account,client_id:'pair'});
const original=result(await api.send(saved)).access_token;
denied(await api.send(saved),'replay');
const keys=await jwks();expectNoPrivate(keys);
const {payload:first}=await jwtVerify(original,createLocalJWKSet(keys),{
  issuer,audience:'pair',algorithms:['RS256'],requiredClaims:['sub','exp','iat','auth_time','sid','jti'],
});
assert.deepEqual(first.amr,['pop']);assert.equal(first.aud,'pair');assert.match(first.sub,/^[0-9a-f]{64}$/);
assert.ok(first.sid&&first.jti&&first.auth_time&&first.exp-first.iat===300);assert.ok(!('nonce' in first));
assert.ok(!JSON.stringify(first).includes('did:'));
const forA=claims(await idToken(a,account,'pair'),keys);
assert.equal(first.sub,forA.sub);assert.notEqual(first.sid,forA.sid);
const other=claims(await idToken(a,account,'pair2'),keys);assert.notEqual(forA.sub,other.sub);assert.notEqual(forA.sid,other.sid);
const publicSub=claims(await idToken(a,account,'public1'),keys).sub;
assert.equal(claims(await idToken(b,account,'public2'),keys).sub,publicSub);
const different=await signup(outsider);
assert.notEqual(claims(await idToken(outsider,different.account_id,'public1'),keys).sub,publicSub);

const signing=await webcrypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
const publicKey=await webcrypto.subtle.exportKey('jwk',signing.publicKey);
publicKey.kid='rp';publicKey.alg='ES256';
const reg={client_id:'rpc',authorization_code:true,redirect_uris:[uri],token_endpoint_auth_method:'private_key_jwt',jwks:{keys:[publicKey]}};
await install(reg);
denied(await direct(a,account,'rpc'),'client_unknown');
denied(await edit({...reg,subject_type:'public'}),'registration_conflict');
denied(await edit({...reg,redirect_uris:['https://elsewhere.test/return']}),'registration_conflict');
denied(await call('register_service',{registration:{...reg,client_id:'multi',redirect_uris:[uri,'https://another.test/return']}}),'invalid_request');
denied(await call('register_service',{registration:{...reg,client_id:'sector',sector_identifier_uri:uri}}),'invalid_request');
result(await edit({...reg,redirect_uris:[uri,uri+'/same-host']}));
denied(await edit({...reg,direct:true,authorization_code:false,redirect_uris:[],jwks:undefined,token_endpoint_auth_method:undefined}),'registration_conflict');
denied(await call('register_service',{registration:{...reg,client_id:'no-host',redirect_uris:['org.example.app:/cb']}}),'invalid_request');
const config=await oidc.discovery(new URL(issuer),reg.client_id,{token_endpoint_auth_method:'private_key_jwt'},oidc.PrivateKeyJwt({key:signing.privateKey,kid:'rp'}));
oidc.enableNonRepudiationChecks(config);
async function prepare(d=a){
  const verifier=oidc.randomPKCECodeVerifier(), challenge=await oidc.calculatePKCECodeChallenge(verifier);
  const state=oidc.randomState(),nonce=oidc.randomNonce();
  const url=oidc.buildAuthorizationUrl(config,{redirect_uri:uri,scope:'openid profile',state,nonce,code_challenge:challenge,code_challenge_method:'S256',prompt:'login',max_age:'0'});
  const res=await fetch(url,{headers:{accept:'application/json'},redirect:'manual'});assert.equal(res.status,200);assert.equal(res.headers.get('set-cookie'),null);
  const request=await res.json();assert.equal(request.issuer,issuer);assert.equal(request.client_id,'rpc');assert.ok(request.expires_in>0);
  const fields={account_id:account,request_id:request.request_id};
  const completion=result(await api.post(d,'authorize',fields));denied(await api.post(d,'authorize',fields),'authorization_request_invalid');
  const cb=new URL(completion.redirect_to);assert.equal(cb.searchParams.get('iss'),issuer);
  return {url,cb,redeem:(client=config,callback=cb,proof=verifier)=>oidc.authorizationCodeGrant(client,callback,{pkceCodeVerifier:proof,expectedState:state,expectedNonce:nonce,idTokenExpected:true})};
}
const grant=await prepare();
const set=await grant.redeem(),id=set.claims();assert.equal(id.aud,'rpc');assert.ok(id.nonce);assert.equal(set.refresh_token,undefined);
assert.deepEqual(await oidc.fetchUserInfo(config,set.access_token,id.sub),id);
assert.ok(/^[A-Za-z0-9_-]{43}$/.test(set.access_token),'expected a 256-bit opaque bearer');
await assert.rejects(jwtVerify(set.access_token,createLocalJWKSet(keys),{issuer,audience:'rpc'}),
  {code:'ERR_JWS_INVALID'});
assert.equal((await fetch(issuer+'/userinfo',{headers:{authorization:'Bearer '+set.id_token}})).status,401);
await assert.rejects(grant.redeem,e=>e.cause?.error==='invalid_grant');
const alternate=await prepare();
const altered=new URL(alternate.cb);
altered.pathname+='/same-host';
await assert.rejects(()=>alternate.redeem(config,altered),e=>e.cause?.error==='invalid_grant');
const invalidVerifier=await prepare();
await assert.rejects(()=>invalidVerifier.redeem(config,invalidVerifier.cb,oidc.randomPKCECodeVerifier()),e=>e.cause?.error==='invalid_grant');
for(const [field,value,reason] of [['prompt','none','login_required'],['response_type','token','unsupported_response_type'],['scope','profile','invalid_scope'],['code_challenge_method','plain','invalid_request']]){
  const u=new URL(grant.url);u.searchParams.set(field,value);
  const bad=await fetch(u,{headers:{accept:'application/json'},redirect:'manual'});
  assert.equal(bad.status,302);assert.equal(new URL(bad.headers.get('location')).searchParams.get('error'),reason);
}
for(const [field,value] of [['client_id','unknown'],['redirect_uri','https://another.test/return']]){
  const u=new URL(grant.url);u.searchParams.set(field,value);const bad=await fetch(u,{redirect:'manual'});assert.equal(bad.status,400);assert.equal(bad.headers.get('location'),null);
}
for(const grant_type of ['refresh_token','password','client_credentials']){
  const bad=await fetch(md.token_endpoint,{method:'POST',body:new URLSearchParams({grant_type})});assert.equal((await bad.json()).error,'unsupported_grant_type');
}
await install({...reg,client_id:'sector-mate',direct:true});
assert.equal(claims(await idToken(b,account,'sector-mate'),keys).sub,id.sub);
const otherConfig=await oidc.discovery(new URL(issuer),'sector-mate',{token_endpoint_auth_method:'private_key_jwt'},oidc.PrivateKeyJwt({key:signing.privateKey,kid:'rp'}));
const bound=await prepare();
await assert.rejects(()=>bound.redeem(otherConfig),e=>e.cause?.error==='invalid_grant');
const secondCode=await prepare(a), beforeLock=await prepare(b);
const down=join(dir,'rp','down');writeFileSync(down,'1');
const pending=async()=>(await(await fetch(grant.url,{headers:{accept:'application/json'}})).json()).request_id;
const forRemoval=await pending(),forLock=await pending();
const blockedRemoval=await race('enrollments',
  async()=>result(await api.post(b,'keys/remove',{account_id:account,remove_did:a.did})),
  [()=>direct(a,account,'pair'),()=>api.post(a,'authorize',{account_id:account,request_id:forRemoval})]);
for(const r of blockedRemoval)denied(r,'key_not_enrolled');
denied(await direct(a,account,'pair'),'key_not_enrolled');
await assert.rejects(secondCode.redeem,e=>e.cause?.error==='invalid_grant');
await logout(join(dir,'rp','attempts'),2);unlinkSync(down);
const byDevice=(await logout(join(dir,'rp','delivered'),2)).map(v=>claims(v,keys));
for(const [aud,sid] of [['pair',forA.sid],['pair2',other.sid]]){
  assert.ok(byDevice.some(v=>v.aud===aud&&v.sid===sid&&v.sub===undefined&&v.nonce===undefined&&v.events['http://schemas.openid.net/event/backchannel-logout']));
}
const blockedLock=await race('accounts',()=>admin('set_state',{account_id:account,state:'locked'}),
  [()=>direct(b,account,'pair'),()=>api.post(b,'authorize',{account_id:account,request_id:forLock})]);
for(const r of blockedLock)denied(r,'account_locked');
await assert.rejects(beforeLock.redeem,e=>e.cause?.error==='invalid_grant');
denied(await direct(b,account,'pair'),'account_locked');
const byAccount=(await logout(join(dir,'rp','delivered'),4)).map(v=>claims(v,keys));assert.ok(byAccount.some(v=>v.aud==='pair'&&v.sub===first.sub&&v.sid===undefined));
await admin('set_state',{account_id:account,state:'active'});
assert.equal(claims(await idToken(b,account,'pair'),keys).sub,first.sub);
const replacement=await admin('publish_key',{algorithm:'RS256'});
assert.ok((await jwks()).keys.some(k=>k.kid===replacement.kid));await admin('activate_key',{kid:replacement.kid});
claims(original,await jwks());
const old=(await admin('publish_key',{algorithm:'ES256'})).kid;
await admin('activate_key',{kid:old});
await install(service('brief',{algorithm:'ES256',token_lifetime:2}));
const brief=await idToken(b,account,'brief');await admin('retire_key',{kid:old});claims(brief,await jwks());
await pause(2200);assert.ok(!(await jwks()).keys.some(k=>k.kid===old));
writeFileSync(join(dir,'continuity'),JSON.stringify({account,subject:first.sub}),{mode:0o600});
console.log('P6A '+scenario+' discovery, direct and code flows, independent RP, stored subjects, operator policy and logout passed');
