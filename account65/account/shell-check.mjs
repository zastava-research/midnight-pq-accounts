// Controls on the pre-link Account program. Signature-only changes must
// continue to pass here and fail only after verifier composition.
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import assert from 'node:assert/strict';
import { load, read, sha, hex } from './challenge.mjs';

const [dir,positive,negative] = process.argv.slice(2);
const wasm = await load(dir,'node_modules/@midnightntwrk/zkir-v3/midnight_zkir_wasm.js');
const ir = new Map();
const summaries = [];
async function check(d,id,op,expected) {
  if (!ir.has(op)) ir.set(op,wasm.jsonIrToBinary(
    readFileSync(resolve(dir,'managed/zkir',op+'.zkir'),'utf8')));
  const pre = readFileSync(resolve(d,id+'.bin'));
  let result = 'accepted';
  try {
    await wasm.check(pre, {
      async lookupKey(name) {
        assert.equal(name,op);
        return {ir:ir.get(name),proverKey:new Uint8Array(),verifierKey:new Uint8Array()};
      },
      async getParams() { throw new Error('unexpected parameters request'); },
    });
  } catch (e) {
    const message = String(e.message || e).split('\n')[0].slice(0,200);
    assert.match(message,id==='unknown-device' ? /^Public transcript input mismatch/ : /^Failed direct assertion/);
    assert.doesNotMatch(message,/communications commitment|unexpected parameters/i);
    result = 'rejected';
  }
  assert.equal(result,expected,id);
  summaries.push({id,operation:op,sha256:hex(sha(pre)),shell:result});
}
for (const {id,operation} of read(resolve(positive,'states.json'))) {
  await check(positive,id,operation,'accepted');
}
if (negative) {
  const verifierOnly = new Set(['bad-signature','bad-opening','other-opening','other-request']);
  for (const {id} of read(resolve(negative,'cases.json'))) {
    await check(negative,id,'rotate_enc_key_with_mldsa65',verifierOnly.has(id)?'accepted':'rejected');
  }
}
console.log(JSON.stringify(summaries,null,2));
