// Disposable P2B keys only. Private material stays under the ignored instance directory.
import { generateKeyPairSync, randomBytes, createHash, createPrivateKey, sign } from 'node:crypto';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';

const [command, dir, suite, path='/did-root-auth/v1/authorize'] = process.argv.slice(2);
const issuer = 'https://issuer.siwk.test:18984';
const kc = 'https://kc.siwk.test:18984';
const callback = 'http://127.0.0.1:49720/callback?app=proof';
const save = (name, value) => writeFileSync(join(dir, name), value, { mode: 0o600 });
if (command === 'init') {
  mkdirSync(join(dir,'issuer'));
  mkdirSync(join(dir,'devices'));
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
  save('issuer/id.pem', rsa.privateKey.export({ type:'pkcs8', format:'pem' }));
  const devices = ['ed25519','p256'].map((type) => {
    const key = type === 'ed25519' ? generateKeyPairSync('ed25519') : generateKeyPairSync('ec',{namedCurve:'P-256'});
    const {crv,kty,x,y} = key.publicKey.export({format:'jwk'});
    const did = 'did:jwk:'+Buffer.from(JSON.stringify({crv,kty,x,y})).toString('base64url');
    save('devices/'+type+'.json',JSON.stringify({did,jwk:key.privateKey.export({format:'jwk'})}));
    return did;
  });
  const secret = randomBytes(32).toString('hex');
  save('issuer/peer.json',JSON.stringify({issuer,client_id:'keycloak',secret,
    redirect:kc+'/realms/proof/broker/siwk/endpoint',account_id:devices[0],devices,
    subject_secret:randomBytes(32).toString('base64url'),
    jwk:{...rsa.publicKey.export({format:'jwk'}),kid:'proof-rsa',alg:'RS256',use:'sig'}}));
  save('realm.json',JSON.stringify({realm:'proof',enabled:true,sslRequired:'all',
    registrationAllowed:false,verifyEmail:false,loginWithEmailAllowed:false,
    requiredActions:[{alias:'VERIFY_PROFILE',name:'Verify Profile',providerId:'VERIFY_PROFILE',
      enabled:false,defaultAction:false,priority:90}],
    authenticationFlows:[{alias:'proof-first-login',description:'Create a new local broker identity',
      providerId:'basic-flow',topLevel:true,builtIn:false,authenticationExecutions:[
        {authenticator:'idp-create-user-if-unique',authenticatorFlow:false,requirement:'REQUIRED',priority:10}]}],
    identityProviders:[{alias:'siwk',providerId:'oidc',enabled:true,trustEmail:false,
      firstBrokerLoginFlowAlias:'proof-first-login',config:{
        clientId:'keycloak',clientSecret:secret,clientAuthMethod:'client_secret_basic',
        authorizationUrl:issuer+'/authorize',tokenUrl:issuer+'/oauth/token',userInfoUrl:issuer+'/userinfo',
        jwksUrl:issuer+'/jwks',issuer,useJwksUrl:'true',validateSignature:'true',
        pkceEnabled:'true',pkceMethod:'S256',defaultScope:'openid profile',syncMode:'IMPORT'}}],
    clients:[{clientId:'probe',protocol:'openid-connect',publicClient:true,standardFlowEnabled:true,
      directAccessGrantsEnabled:false,redirectUris:[callback],attributes:{'pkce.code.challenge.method':'S256'}}]}));
  save('public.json',JSON.stringify({devices,account:devices[0],issuer,kc,callback}));
} else if (command === 'sign') {
  const body=readFileSync(0);
  const {did,jwk}=JSON.parse(readFileSync(join(dir,'devices',suite+'.json')));
  const key=createPrivateKey({key:jwk,format:'jwk'});
  const digest='sha-256=:'+createHash('sha256').update(body).digest('base64')+':';
  const created=Math.floor(Date.now()/1000);
  const nonce=randomBytes(16).toString('hex');
  const alg=suite==='ed25519'?'ed25519':'ecdsa-p256-sha256';
  const params='("@method" "@path" "content-digest");created='+created+';expires='+(created+60)+';keyid="'+did+'";nonce="'+nonce+'";tag="siwk-v1";alg="'+alg+'"';
  const data='"@method": POST\n"@path": '+path+'\n"content-digest": '+digest+'\n"@signature-params": '+params;
  const sig=sign(suite==='ed25519'?null:'sha256',Buffer.from(data),{key,dsaEncoding:'ieee-p1363'});
  process.stdout.write(JSON.stringify({'Content-Digest':digest,'Signature-Input':'siwk='+params,'Signature':'siwk=:'+sig.toString('base64')+':'}));
} else {
  process.exitCode=2;
}
