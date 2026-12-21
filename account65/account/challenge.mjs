// Plan a deterministic sequence on a fresh synthetic account. gen.mjs checks
// every anticipated state against the generated Account contract.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

export const hex = b => Buffer.from(b).toString('hex');
export const bytes = x => Buffer.from(x,'hex');
export const sha = (...parts) => createHash('sha256').update(Buffer.concat(parts.map(p => Buffer.from(p)))).digest();
export const read = p => JSON.parse(readFileSync(p, 'utf8'));
export const load = (dir, path) => import(pathToFileURL(resolve(dir, path)).href);
const element = (x, n) => {
  const b = Buffer.from(x.toString(16).padStart(2*n,'0'), 'hex').reverse();
  assert.equal(b.length,n);
  return b;
};
const pad = (s,n) => Buffer.concat([Buffer.from(s), Buffer.alloc(n - Buffer.byteLength(s))]);
const fixture = (...xs) => sha('Passport #243 local synthetic test / ' + JSON.stringify(xs));
export const network = fixture('network');
export const address = label => fixture('address',label);
export const salt = label => fixture('salt',label);

export function plan(pure, vectors) {
  const intents = [];
  for (const {label,credential} of vectors) {
    assert.match(label,/^[a-zA-Z0-9_-]+$/);
    const key = credential.map(BigInt);
    assert.equal(key.length,3);
    const account = address(label);
    for (const [step,action] of ['rotate_enc_key','rotate_enc_key','append_inbox'].entries()) {
      const operation = action + '_with_mldsa65';
      const id = label+'-'+(step+1);
      const payload = Buffer.concat(Array.from({length:step===2?6:1}, (_,i)=>fixture(id,'payload',i)));
      const nonce = BigInt(step);
      const viewing = [0n,2n,3n][step];
      const domain = pure.device_approval_domain(network,{bytes:account},0n,0n,0n,viewing);
      const challenge = pure.bind_device_challenge(0n, pure['challenge_'+operation](domain,key,payload,nonce));
      // Cross-check Compact's byte encoding independently using Node/OpenSSL.
      const d = sha(pad('passport:device:domain:v8',32),network,account,Buffer.alloc(16),element(viewing,8));
      assert.equal(hex(d),hex(domain.bytes));
      const dst = sha(pad('midnight:account:auth:mldsa65:v1:'+action,64));
      assert.equal(hex(sha(dst,d,...key.map(k=>element(k,32)),payload,element(nonce,8))),hex(challenge));
      intents.push({id,label,credential,operation,challenge:hex(challenge),payload:hex(payload),
        network:hex(network),address:hex(account),device_id:0,device_epoch:0,use_counter:step,
        nonce:step,view_revision:Number(viewing),round:step+1});
    }
  }
  assert.equal(new Set(intents.map(r=>r.id)).size,intents.length);
  return intents;
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href===import.meta.url) {
  const [dir,vectors] = process.argv.slice(2);
  const {pureCircuits} = await load(dir,'managed/contract/index.js');
  console.log(JSON.stringify(plan(pureCircuits,read(vectors)),null,2));
}
