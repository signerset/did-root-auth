// Independent Node signer for real HTTP acceptance checks. No credential is logged.
import { createHash,generateKeyPairSync,randomBytes,sign } from 'node:crypto';
import { request } from 'node:http';

export const random = () => randomBytes(18).toString('hex');
export function device(suite='ed25519'){
  const pair=suite==='ed25519'?generateKeyPairSync('ed25519'):generateKeyPairSync('ec',{namedCurve:'P-256'});
  const {crv,kty,x,y}=pair.publicKey.export({format:'jwk'});
  const did='did:jwk:'+Buffer.from(JSON.stringify({crv,kty,x,y})).toString('base64url');
  return {did,suite,key:pair.privateKey,publicKey:pair.publicKey};
}
export function wire(d,path,message,{created=Math.floor(Date.now()/1000),expires=created+60,nonce=random(),keyid=d.did}={}){
  const body=Buffer.from(JSON.stringify(message));
  const digest='sha-256=:'+createHash('sha256').update(body).digest('base64')+':';
  const algorithm=d.suite==='ed25519'?'ed25519':'ecdsa-p256-sha256';
  const params='("@method" "@path" "content-digest");created='+created+';expires='+expires+';keyid="'+keyid+'";nonce="'+nonce+'";tag="siwk-v1";alg="'+algorithm+'"';
  const input='"@method": POST\n"@path": '+path+'\n"content-digest": '+digest+'\n"@signature-params": '+params;
  const signature=sign(d.suite==='ed25519'?null:'sha256',Buffer.from(input),{key:d.key,dsaEncoding:'ieee-p1363'});
  return {path,body,headers:{'Content-Type':'application/json','Content-Digest':digest,'Signature-Input':'s='+params,'Signature':'s=:'+signature.toString('base64')+':'}};
}
export async function http(port,path,{body,headers={},method=body?'POST':'GET'}={}){
  return new Promise((resolve,reject)=>{
    const req=request({hostname:'127.0.0.1',port,path,method,headers,timeout:10000},res=>{
      let data='';res.setEncoding('utf8');res.on('data',s=>{data+=s;});
      res.on('end',()=>{let value;try{value=JSON.parse(data);}catch{value=data;}
        resolve({status:res.statusCode,headers:res.headers,value});});
    });
    req.on('error',reject); req.on('timeout',()=>req.destroy(new Error('HTTP timeout')));req.end(body);
  });
}
export function client(port,issuer){
  const prefix='/did-root-auth/v1/';
  const types={register:'RegisterRequest',login:'LoginRequest','keys/authorize':'KeyAuthorizationRequest',
    'keys/enroll':'KeyEnrollmentRequest','keys/remove':'KeyRemovalRequest','inspect-device':'InspectDeviceRequest',token:'TokenRequest',authorize:'AuthorizeRequest'};
  function make(d,route,body,options){
    return wire(d,prefix+route,{version:'1',type:types[route],audience:issuer,did:d.did,...body},options);
  }
  const send=req=>http(port,req.path,req);
  return {make,send,post:(d,route,body,options)=>send(make(d,route,body,options))};
}
