// Serialize invalid calls through the same onchain runtime as the positives.
// The original ledger transcript stays fixed. The runtime recalculates the
// input/output commitment. Changing private witness outputs alone leaves the
// exact original public instance intact. No signature or setup secrets needed.
import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { hex, sha } from './challenge.mjs';

export function negatives(dir, snapshots, rt) {
  const first = snapshots.get('a-1'), next = snapshots.get('a-2'), other = snapshots.get('b-1');
  assert.ok(first && next && other);
  const a = first.t;
  const summary = [];
  mkdirSync(dir, {recursive:true});
  const mutations = {
    'bad-signature': t => { t.input.value[5][0] ^= 1; },
    'bad-opening': t => { t.privateTranscriptOutputs[0].value[1][0] ^= 1; },
    'other-opening': t => {
      for (let i=0; i<842; i++) {
        const w=i>>8,j=i%256;
        t.privateTranscriptOutputs[w].value[j] = other.t.privateTranscriptOutputs[w].value[j];
      }
    },
    'bad-message': t => { t.input.value[3][0] ^= 1; },
    'bad-target': t => { t.input.value[112][0] ^= 1; },
    'unknown-device': t => { t.input.value[114] = Uint8Array.of(1); },
    'other-key': t => {
      // Copy a *valid* operation from B into A's ledger context.
      t.input = other.t.input;
      t.privateTranscriptOutputs = other.t.privateTranscriptOutputs;
    },
    'stale-signature': t => {
      // Give the original, valid approvals to the successor state.
      t.publicTranscript = next.t.publicTranscript;
    },
    'other-request': t => {
      // Next call has a valid signature and advice for a different message.
      // Keep the original account's unsigned state and claimed challenge.
      for (let i=5; i<112; i++) t.input.value[i] = next.t.input.value[i];
      t.privateTranscriptOutputs = next.t.privateTranscriptOutputs;
    },
    'other-approval': t => {
      // The next signed statement, signature and advice belong together,
      // but the nonce, view revision and requested key belong to the first.
      for (let i=0; i<112; i++) t.input.value[i] = next.t.input.value[i];
      t.privateTranscriptOutputs = next.t.privateTranscriptOutputs;
    },
  };
  const make = t => rt.proofDataIntoSerializedPreimage(t.input,t.output,t.publicTranscript,
    t.privateTranscriptOutputs,'rotate_enc_key_with_mldsa65');
  assert.deepEqual(make(a),first.pre);
  assert.equal(a.input.value.length,115);
  for (const [id,mutate] of Object.entries(mutations)) {
    const t = structuredClone(a);
    mutate(t);
    const pre = make(t);
    assert.notDeepEqual(pre,first.pre);
    const fixed = t.input.value.every((x,i)=>hex(x)===hex(a.input.value[i]));
    writeFileSync(resolve(dir,id+'.bin'),pre,{flag:'wx'});
    summary.push({id,same_inputs:fixed,bytes:pre.length,sha256:hex(sha(pre))});
  }
  writeFileSync(resolve(dir,'cases.json'),JSON.stringify(summary,null,2)+'\n',{flag:'wx'});
}
