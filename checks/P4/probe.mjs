import assert from 'node:assert/strict';
import {createPrivateKey,sign} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {client,device,http,random} from '../devices.mjs';

const [scenario,dir,port,peerPort,issuer]=process.argv.slice(2);
const api=client(port,issuer);
const ok=r=>{assert.equal(r.status,200,r.value?.error??'unexpected HTTP status');return r.value;};
function refused(r,status,error){assert.equal(r.status,status,error);assert.equal(r.value.error,error);assert.equal('message' in r.value,false);}
const control=(action)=>http(peerPort,'/fixture/observe',{body:JSON.stringify(action),headers:{'Content-Type':'application/json'}}).then(ok);
const login=(d,account=d.did)=>api.post(d,'login',{account_id:account});
const open=(d,username)=>api.post(d,'register',{username});
function admission(suite,subject,jti=random()){
  const t=Math.floor(Date.now()/1000);
  const b=v=>Buffer.from(JSON.stringify(v)).toString('base64url');
  const input=b({typ:'siwk-admission+jwt',alg:suite==='ed25519'?'EdDSA':'ES256',kid:suite})+'.'+
    b({iss:'test-'+suite,aud:issuer,jti,iat:t-1,exp:t+90,sub:subject,ref:'reference-'+suite});
  const key=createPrivateKey(readFileSync(join(dir,suite+'.pem')));
  const signature=sign(suite==='ed25519'?null:'sha256',Buffer.from(input),{key,dsaEncoding:'ieee-p1363'}).toString('base64url');
  return {type:'issuer',token:input+'.'+signature};
}
if (scenario==='integrated'){
  const metadata=ok(await http(port,'/.well-known/openid-configuration'));
  assert.equal(metadata.issuer,issuer);
  assert.equal(metadata.test_integration.base_url,issuer+'/provider');
  for(const suite of ['ed25519','p256']){
    const d=device(suite);
    const message=api.make(d,'register',{username:'key-'+random()});
    message.headers.Host='rewritten.internal';
    const initial=ok(await api.send(message));
    assert.equal(initial.account_id,d.did);
    assert.equal(initial.account_status,'active');
    assert.ok(await control({accepts:initial.access_token}));
    refused(await api.send(message),401,'replay');
    const [a,b]=await Promise.all([login(d),login(d)]);
    const logins=[ok(a),ok(b)];
    for(const value of logins){assert.equal(value.device_id,initial.device_id);assert.equal(value.user_id,initial.user_id);}
    const retained=await Promise.all(logins.map(x=>control({accepts:x.access_token})));
    assert.equal(retained.filter(Boolean).length,1);
    const final=ok(await login(d));
    assert.equal(final.device_id,initial.device_id);
    assert.ok(await control({accepts:final.access_token}));
    refused(await open(d,'different-name'),409,'key_already_enrolled');
    assert.equal(ok(await open(d)).device_id,initial.device_id);
    refused(await login(device(),d.did),403,'key_not_enrolled');
    refused(await api.post(d,'login',{account_id:d.did,audience:'https://elsewhere.test'}),403,'audience_mismatch');
    refused(await api.post(d,'login',{account_id:d.did,did:device().did}),403,'identity_mismatch');
    refused(await api.post(d,'login',{account_id:d.did,type:'Other'}),400,'invalid_request');
    refused(await api.post(d,'login',{account_id:d.did,version:undefined}),400,'invalid_request');
    refused(await api.post(d,'login',{account_id:d.did,type:undefined}),400,'invalid_request');
    const bad=api.make(d,'login',{account_id:d.did});bad.body=Buffer.concat([bad.body,Buffer.from(' ')]);
    refused(await api.send(bad),401,'digest_mismatch');
    const broken=api.make(d,'login',{account_id:d.did});
    broken.headers.Signature='s=:'+Buffer.alloc(64).toString('base64')+':';
    refused(await api.send(broken),401,'signature_invalid');
    const now=Math.floor(Date.now()/1000);
    refused(await api.post(d,'login',{account_id:d.did},{created:now-90,expires:now-31}),401,'signature_expired');
    const late=api.make(d,'login',{account_id:d.did},{created:now-45,expires:now-1});
    ok(await api.send(late));refused(await api.send(late),401,'replay');
  }
  const same='race-'+random();
  const r=await Promise.all([open(device(),same),open(device(),same)]);
  assert.deepEqual(r.map(x=>x.status).sort(),[200,409]);
  refused(r.find(x=>x.status===409),409,'username_taken');
  const d=device();const n='pending-'+random();
  await control({delay_next_lookup:350});
  const first=open(d,n);
  await new Promise(done=>setTimeout(done,100));
  const concurrent=await open(d,n);refused(concurrent,409,'operation_in_progress');assert.ok(concurrent.headers['retry-after']);
  const completed=ok(await first);
  assert.equal(ok(await open(d,n)).device_id,completed.device_id);
  // The upstream commits account creation and drops its response before the provider records it.
  const lost=device();const lostName='resume-'+random();
  const lostSession=device();
  await control('lose_session_response');
  refused(await open(lostSession),503,'upstream_unavailable');
  const recovered=ok(await open(lostSession));
  assert.ok(await control({accepts:recovered.access_token}));
  assert.equal(ok(await open(lostSession)).device_id,recovered.device_id);
  await control({lose_next_write:true});
  refused(await open(lost,lostName),503,'upstream_unavailable');
  refused(await open(lost,'conflict-'+random()),409,'operation_conflict');
  const large=await http(port,'/did-root-auth/v1/register',{body:'x'.repeat(70*1024)});
  refused(large,400,'invalid_request');
  const {writeFileSync}=await import('node:fs');
  writeFileSync(join(dir,'resume.json'),JSON.stringify({did:lost.did,key:lost.key.export({type:'pkcs8',format:'pem'}),name:lostName}),{mode:0o600});
} else if(scenario==='resume'){
  const fixture=JSON.parse(readFileSync(join(dir,'resume.json')));
  const d={did:fixture.did,key:createPrivateKey(fixture.key),suite:'ed25519'};
  const resumed=ok(await open(d,fixture.name));
  assert.ok(await control({accepts:resumed.access_token}));
  assert.equal(ok(await open(d,fixture.name)).device_id,resumed.device_id);
} else if(['locked','pending','deactivated','removed','retired','abandoned'].includes(scenario)){
  const fixture=JSON.parse(readFileSync(join(dir,'resume.json')));
  const d={did:fixture.did,key:createPrivateKey(fixture.key),suite:'ed25519'};
  if(['removed','retired','abandoned'].includes(scenario)) {
    refused(await open(d),409,'account_id_reserved');
    refused(await login(d),403,'key_not_enrolled');
    const alias='did:jwk:'+Buffer.from(JSON.stringify({...JSON.parse(Buffer.from(d.did.slice(8),'base64url')),kid:'alias'})).toString('base64url');
    refused(await open({...d,did:alias}),409,'account_id_reserved');
  } else {
    refused(await login(d),403,'account_'+scenario);
    refused(await open(d),403,'account_'+scenario);
  }
} else if(scenario==='issuer' || scenario==='standalone'){
  const integrated=scenario==='issuer';
  for(const suite of ['ed25519','p256']){
    const d=device(suite), other=device(suite);
    const ticket=admission(suite,undefined);
    const name=integrated?'issuer-'+random():'shared';
    const signed=await api.post(d,'register',{username:name,admission:ticket});
    const result=ok(signed);
    assert.equal(result.account_id,d.did);
    assert.equal(result.account_status,'active');
    assert.equal('sid' in result,false);
    if(integrated)assert.ok(await control({accepts:result.access_token}));
    else{assert.equal('access_token' in result,false);refused(await login(d),400,'invalid_request');}
    const retry=ok(await open(d,name));
    assert.equal(retry.account_id,d.did);
    refused(await api.post(other,'register',{admission:ticket}),403,'admission_invalid');
    refused(await api.post(other,'register',{admission:admission(suite,d.did)}),403,'admission_invalid');
  }
  const d=device();const issued=admission('ed25519',d.did);
  ok(await api.post(d,'register',{admission:issued}));
  const third=device();ok(await api.post(third,'register',{admission:admission('ed25519',third.did)}));
  const over=device();refused(await api.post(over,'register',{admission:admission('ed25519',over.did)}),429,'admission_limit_reached');
  refused(await api.post(device(),'register',{admission:{type:'issuer',token:'bad'}}),403,'admission_invalid');
  refused(await open(device()),403,'signup_closed');
} else if(scenario==='closed'){
  refused(await open(device()),403,'signup_closed');
} else if(scenario==='rate'){
  let responses=await Promise.all(Array.from({length:6},()=>open(device())));
  const limited=responses.find(r=>r.status===429);assert.ok(limited);refused(limited,429,'rate_limited');assert.ok(limited.headers['retry-after']);
} else {throw new Error('unknown P4 test scenario');}
console.log('P4 '+scenario+' passed');
