// Drive the compiled Compact ledger shell and replay its transcript on the modified verifier IR.
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const [entries, trial, mode = 'both'] = process.argv.slice(2).map((s, i) => i <= 1 ? resolve(s) : s);
const require = createRequire(resolve(entries, 'package.json'));
const rt = await import(require.resolve('@midnight-ntwrk/compact-runtime'));
const { check } = await import(require.resolve('@midnightntwrk/zkir-v3'));
const { Contract, ledger } = await import(pathToFileURL(resolve(trial, 'contract/index.js')));
const fixtures = JSON.parse(readFileSync(resolve(entries, 'fixtures.json')));
function provider(id) {
  const ir = readFileSync(resolve(trial, 'zkir', id + '.bzkir'));
  const empty = new Uint8Array();
  return { lookupKey: async () => ({ ir, proverKey: empty, verifierKey: empty }) };
}
const reg = provider('certify');
const sign = provider('combined');
const coinPk = { bytes: new Uint8Array(32) };
const context = (circuitId, contractState) => rt.createCircuitContext({
  circuitId, contractAddress: '77'.repeat(32), coinPublicKeyOrZswapState: coinPk, contractState,
  privateState: {},
});
const serialize = (trace, name) => rt.proofDataIntoSerializedPreimage(
  trace.input, trace.output, trace.publicTranscript, trace.privateTranscriptOutputs, name,
);
const record = [];
let firstRegistration;
for (const f of fixtures) {
  let index = 842;  // Public ledger read replaces the 842-field hint.
  const next = (state, n) => {
    index += n;
    return [state.privateState, f.hints.slice(index - n, index).map(BigInt)];
  };
  const pk = f.certificationOpening.map(BigInt);
  const statement = f.statement.map(BigInt);
  statement[2] = 1n;  // Distinct active marker. The third field no longer represents a digest.
  const sig = f.signature.map(BigInt);
  const c = new Contract({ chunk: s => next(s, 256), tail: s => next(s, 132) });
  const contract = c.impureCircuits;
  const init = await c.initialState(rt.createConstructorContext({}, coinPk), statement.slice(0, 2));
  const pending = init.currentContractState;
  if (f.name === 'valid') {
    await assert.rejects(contract.verify(context('verify', pending), statement, sig), /uncertified key/);
    const wrong = [...pk];
    wrong[841] ^= 1n;
    await assert.rejects(contract.certify(context('certify', pending), wrong), /incorrect durable credential/);
    record.push(['JS', 'no registration', false], ['JS', 'wrong opening', false]);
  }
  const { context: cert } = await contract.certify(context('certify', pending), pk);
  const state = cert.callContext.currentQueryContext.state;
  const t = cert.callProofDataTrace.at(-1);
  assert.deepEqual(ledger(state).openingRegistered, pk);
  assert.deepEqual(ledger(state).credential, statement.slice(0, 3));
  if (f.name === 'valid' || f.name === 'second registered key') {
    const pre = serialize(t, 'certify');
    await check(pre, reg);
    record.push(['WASM', f.name + ' registration', true]);
    if (f.name === 'valid') {
      firstRegistration = t;
      writeFileSync(resolve(trial, 'certify.bin'), pre);
      await assert.rejects(contract.certify(context('certify', state), pk), /already registered/);
      const wrong = [...statement];
      wrong[0] ^= 1n;
      await assert.rejects(contract.verify(context('verify', state), wrong, sig), /wrong registered key/);
      record.push(['JS', 'repeat registration', false], ['JS', 'wrong ID', false]);
    } else {
      const bad = serialize({ ...firstRegistration, input: t.input }, 'certify');
      await assert.rejects(check(bad, reg), /constraint|assert|equality/i);
      record.push(['WASM', 'second opening on first registration', false]);
    }
  }
  assert.equal(index, 842);
  const { context: out } = await contract.verify(context('verify', state), statement, sig);
  assert.equal(index, 47822);
  assert.deepEqual(ledger(out.callContext.currentQueryContext.state).accepted, statement);
  const bytes = serialize(out.callProofDataTrace.at(-1), 'verify');
  const ok = f.expectValid ?? (f.name === 'valid');
  if (ok) writeFileSync(resolve(trial, 'valid-' + fixtures.indexOf(f) + '.bin'), bytes);
  if (mode === 'both') {
    if (ok) await check(bytes, sign);
    else await assert.rejects(check(bytes, sign), /constraint|assert|not equal|equality|bit bound failed/i);
    record.push(['WASM', f.name, ok]);
  }
}
console.log(JSON.stringify(record, null, 2));
