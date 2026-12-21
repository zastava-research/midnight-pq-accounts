// Public fixture only. Verify each exact signed challenge in a separate implementation.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createPublicKey, verify } from 'node:crypto';
const load=f=>JSON.parse(readFileSync(new URL('./data/'+f+'.json',import.meta.url)));
const keys=load('keys'), calls=load('intents'), signed=load('signed');
assert.equal(new Set(keys.map(k=>k.publicKey)).size,2);
assert.equal(new Set(calls.map(x=>x.challenge)).size,6);
assert.equal(new Set(signed.map(x=>x.id)).size,6);
const key = k => createPublicKey({format:'jwk',key:{kty:'AKP',alg:'ML-DSA-65',pub:Buffer.from(k.publicKey,'hex').toString('base64url')}});
for(const {id,label,challenge,signature} of signed) {
  const request = calls.find(c=>c.id===id);
  assert.equal(request.label,label);
  assert.equal(request.challenge,challenge);
  const msg=Buffer.from(challenge,'hex'), sig=Buffer.from(signature,'hex');
  const pk=key(keys.find(k=>k.label===label));
  assert.equal(msg.length,32);
  assert.equal(sig.length,3309);
  assert(verify(null,msg,pk,sig));
  assert(!verify(null,msg,key(keys.find(k=>k.label!==label)),sig));
  for (const other of calls.filter(c=>c.id!==id)) {
    assert(!verify(null,Buffer.from(other.challenge,'hex'),pk,sig));
  }
  sig[0]^=1;
  assert(!verify(null,msg,pk,sig));
  console.log(id,request.operation,'valid, other key, five other requests and mutated signature rejected');
}
