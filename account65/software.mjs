// Lab-only keys. Archive signatures and public keys, never signing keys.
import { generateKeyPairSync, sign, verify, createPrivateKey, createPublicKey } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
const [mode, dir, file] = process.argv.slice(2);
const read = f => JSON.parse(readFileSync(f));
const emit = v => console.log(JSON.stringify(v));
if (mode === 'keys') {
  emit(['a','b'].map(label => {
    const {publicKey, privateKey} = generateKeyPairSync('ml-dsa-65');
    writeFileSync(`${dir}/${label}.key`, privateKey.export({format:'der',type:'pkcs8'}), {flag:'wx',mode:0o600});
    const publicKeyHex = Buffer.from(publicKey.export({format:'jwk'}).pub, 'base64url').toString('hex');
    return {label,publicKey:publicKeyHex};
  }));
} else if (mode === 'sign') {
  emit(read(file).map(({label,id,challenge})=>{
    const sk = createPrivateKey({key:readFileSync(`${dir}/${label}.key`),type:'pkcs8',format:'der'});
    const msg = Buffer.from(challenge,'hex');
    const sig = sign(null, msg, sk);
    if(msg.length!==32 || sig.length!==3309 || !verify(null,msg,createPublicKey(sk),sig)) throw Error(id);
    return {label,id,challenge,signature:sig.toString('hex')};
  }));
} else throw Error(mode);
