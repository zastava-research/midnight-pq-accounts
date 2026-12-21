// Confirm the new, software-signed request independent of circuit evaluation.
import assert from 'node:assert/strict';
import { createPublicKey, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
const data = path => JSON.parse(readFileSync(path));
const {id, label, challenge, publicKey, signature} = data(new URL('./plain.json', import.meta.url));
const pk = Buffer.from(publicKey, 'hex');
const key = createPublicKey({ format: 'jwk', key: {
  kty: 'AKP', alg: 'ML-DSA-65', pub: pk.toString('base64url'),
}});
const msg = Buffer.from(challenge, 'hex'), sig = Buffer.from(signature, 'hex');
assert.equal(id, 'plain-1');
assert.equal(label, 'plain');
assert.equal(pk.length, 1952);
assert.equal(msg.length, 32);
assert.equal(sig.length, 3309);
if (process.argv[2]) {
  const request = data(process.argv[2])[0];
  assert.equal(request.operation,'rotate_enc_key_with_mldsa65');
  assert.equal(request.credential[2],'1');
  assert.equal(request.challenge,challenge);
}
assert(verify(null, msg, key, sig));
msg[0] ^= 1;
assert(!verify(null, msg, key, sig));
msg[0] ^= 1;
sig[0] ^= 1;
assert(!verify(null, msg, key, sig));
console.log('OpenSSL', process.versions.openssl, id, 'valid, changed challenge and signature rejected');
