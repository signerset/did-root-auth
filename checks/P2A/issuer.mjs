// P2A-01/02/07. Independent ephemeral issuer; keys and tokens stay in memory.
import { generateKeyPairSync, sign } from 'node:crypto';
import { spawnSync } from 'node:child_process';
const exe=process.argv[2];
const did='did:jwk:test-signer', issuer='test-admission-issuer', audience='https://login.example.org', now=1000;
const base={iss:issuer,aud:audience,iat:995,exp:1100,jti:'sample'};
const encode=v=>Buffer.from(JSON.stringify(v)).toString('base64url');
for (const alg of ['EdDSA','ES256']) {
  const generate=()=>alg==='EdDSA'?generateKeyPairSync('ed25519'):generateKeyPairSync('ec',{namedCurve:'P-256'});
  const key=generate();
  const header={typ:'siwk-admission+jwt',kid:'test',alg};
  const public_pem=key.publicKey.export({type:'spki',format:'pem'});
  function test(name, claims, h=header, expected=false, signingKey=key.privateKey) {
    const msg=encode(h)+'.'+encode(claims);
    const sig=sign(alg==='EdDSA'?null:'sha256',Buffer.from(msg),{key:signingKey,dsaEncoding:'ieee-p1363'});
    const input={jwt:msg+'.'+sig.toString('base64url'),alg,issuer,audience,did,now,public_pem,expected,reference:claims.ref};
    const check=spawnSync(exe,[],{input:JSON.stringify(input),stdio:['pipe','ignore','ignore']});
    if(check.status!==0)throw Error(alg+' '+name+' failed');
  }
  test('unbound',base,header,true);
  test('bound',{...base,sub:did,ref:'opaque-ref'},header,true);
  for(const delta of [{iss:'other'},{aud:'other'},{iat:1001},{exp:1000},{exp:994},{exp:1700},{sub:'other'}]) {
    test('invalid '+Object.keys(delta)[0],{...base,...delta});
  }
  for(const field of Object.keys(base)){
    const claims={...base};delete claims[field];test('missing '+field,claims);
  }
  for(const delta of [{alg:'HS256'},{kid:'absent'},{typ:'JWT'},{typ:undefined}])test('header '+Object.keys(delta)[0],base,{...header,...delta});
  test('untrusted signer',base,header,false,generate().privateKey);
  test('untrusted key reference',base,{...header,jku:'https://untrusted.invalid/jwks'},false,generate().privateKey);
}
console.log('P2A-01/02/07 issuer admission vectors passed for EdDSA and ES256');
