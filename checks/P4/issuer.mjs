import {writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {device} from '../devices.mjs';
const dir=process.argv[2];
const list=['ed25519','p256'].map(suite=>{
  const d=device(suite);
  writeFileSync(join(dir,suite+'.pem'),d.key.export({type:'pkcs8',format:'pem'}),{mode:0o600});
  return {issuer:'test-'+suite,alg:suite==='ed25519'?'EdDSA':'ES256',kid:suite,
    public_pem:d.publicKey.export({type:'spki',format:'pem'}),limit:suite==='ed25519'?3:20};
});
writeFileSync(join(dir,'admission-keys'),JSON.stringify(list));
