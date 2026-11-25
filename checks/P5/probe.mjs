import assert from 'node:assert/strict';
import {createPrivateKey,createHash} from 'node:crypto';
import {readFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {client,device,http,random} from '../devices.mjs';
const [scenario,dir,port,peerPort,issuer]=process.argv.slice(2);
const api=client(port,issuer);
const ok=r=>{assert.equal(r.status,200,r.value?.error);return r.value;};
const refused=(r,status,error)=>{assert.equal(r.status,status,error);assert.equal(r.value.error,error);};
const control=async action=>ok(await http(peerPort,'/fixture/observe',{body:JSON.stringify(action),headers:{'Content-Type':'application/json'}}));
const start=d=>api.post(d,'register',{username:'enrollment-'+random()});
const auth=(d,account,target)=>api.post(d,'keys/authorize',{account_id:account,new_did:target?.did});
const enroll=(d,a,c)=>api.post(d,'keys/enroll',{account_id:a,enrollment_code:c});
const remove=(d,a,target)=>api.post(d,'keys/remove',{account_id:a,remove_did:target.did});
const login=(d,a)=>api.post(d,'login',{account_id:a});
const path=join(dir,'keys.json');
function enc(d){return {did:d.did,suite:d.suite,key:d.key.export({format:'pem',type:'pkcs8'})};}
function dec(d){return {...d,key:createPrivateKey(d.key)};}
if(scenario==='initial'){
  const a=device(),b=device('p256'), outsider=device(),c=device();
  const account=ok(await start(a));
  const code=ok(await auth(a,a.did,b));
  assert.ok(Buffer.from(code.enrollment_code,'base64url').length>=16);
  assert.ok(code.expires_in>0 && code.expires_in<=600);
  refused(await enroll(b,a.did,'no-code'),403,'enrollment_code_invalid');
  refused(await enroll(outsider,a.did,code.enrollment_code),403,'enrollment_code_invalid');
  refused(await api.post(outsider,'keys/enroll',{account_id:a.did,did:b.did,enrollment_code:code.enrollment_code}),403,'identity_mismatch');
  refused(await login(b,a.did),403,'key_not_enrolled');
  const added=ok(await enroll(b,a.did,code.enrollment_code));
  assert.equal(added.account_id,a.did);assert.equal(added.user_id,account.user_id);
  assert.notEqual(added.device_id,account.device_id);
  assert.ok(await control({accepts:added.access_token}));
  assert.ok(await control({accepts:account.access_token}));
  assert.equal(ok(await enroll(b,a.did,code.enrollment_code)).device_id,added.device_id);
  refused(await enroll(outsider,a.did,code.enrollment_code),403,'enrollment_code_invalid');
  const alien=ok(await start(outsider));const alienCode=ok(await auth(outsider,alien.account_id));
  refused(await enroll(c,a.did,alienCode.enrollment_code),403,'enrollment_code_invalid');
  const authFirst=ok(await auth(a,a.did,c));ok(await start(c));
  refused(await enroll(c,a.did,authFirst.enrollment_code),409,'key_already_enrolled');
  const before=await control('inspection_count');
  const extension=api.make(b,'inspect-device',{account_id:a.did});
  assert.equal(ok(await api.send(extension)).exists,true);
  refused(await api.send(extension),401,'replay');
  refused(await api.post(outsider,'inspect-device',{account_id:a.did}),403,'key_not_enrolled');
  refused(await api.post(b,'inspect-device',{account_id:a.did,type:'Wrong'}),400,'invalid_request');
  assert.equal(await control('inspection_count'),before+1);
  refused(await remove(outsider,a.did,a),403,'key_not_enrolled');
  const pending=device();const reservation=ok(await auth(a,a.did,pending));
  await control('lose_session_response');
  refused(await enroll(pending,a.did,reservation.enrollment_code),503,'upstream_unavailable');
  refused(await enroll(pending,alien.account_id,alienCode.enrollment_code),409,'operation_conflict');
  ok(await enroll(pending,a.did,reservation.enrollment_code));
  ok(await remove(pending,a.did,pending));
  refused(await enroll(pending,a.did,reservation.enrollment_code),403,'enrollment_code_invalid');
  await control({lose_next_write:true});
  refused(await remove(b,a.did,a),503,'upstream_unavailable');
  refused(await login(a,a.did),403,'key_not_enrolled');
  const exp=ok(await auth(b,a.did));
  writeFileSync(path,JSON.stringify({a:enc(a),b:enc(b),account,added,exp:exp.enrollment_code,code:code.enrollment_code}),{mode:0o600});
} else if(scenario==='standalone'){
  const a=device('p256'),b=device();
  ok(await start(a));const code=ok(await auth(a,a.did,b));const joined=ok(await enroll(b,a.did,code.enrollment_code));
  assert.deepEqual(joined,{account_id:a.did,account_status:'active'});
  ok(await remove(b,a.did,a));refused(await api.post(a,'register',{}),409,'account_id_reserved');
  const again=ok(await auth(b,a.did,a));ok(await enroll(a,a.did,again.enrollment_code));
  ok(await remove(a,a.did,b));
} else {
  const fixture=JSON.parse(readFileSync(path));
  const a=dec(fixture.a), b=dec(fixture.b);
  if(scenario==='reconciled'){
    assert.equal(await control({device_exists:[fixture.account.user_id,fixture.account.device_id]}),false);
    assert.equal(await control({accepts:fixture.account.access_token}),false);
    refused(await api.post(a,'register',{}),409,'account_id_reserved');
    refused(await login(a,a.did),403,'key_not_enrolled');
    assert.equal(ok(await login(b,a.did)).user_id,fixture.account.user_id);
    refused(await enroll(device(),a.did,fixture.exp),403,'enrollment_code_invalid');
    const fresh=ok(await auth(b,a.did,a));const recovered=ok(await enroll(a,a.did,fresh.enrollment_code));
    assert.equal(recovered.account_id,a.did);assert.equal(recovered.user_id,fixture.account.user_id);
    assert.notEqual(recovered.device_id,fixture.account.device_id);
  } else if(scenario==='locked'){
    refused(await enroll(b,a.did,fixture.code),403,'account_locked');
  } else {throw new Error('unknown P5 scenario');}
}
console.log('P5 '+scenario+' passed');
