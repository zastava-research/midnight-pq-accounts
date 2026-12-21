import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
import {readFileSync, writeFileSync} from 'node:fs';
import assert from 'node:assert/strict';
const require = createRequire(resolve('package.json'));
const rt = await import(require.resolve('@midnight-ntwrk/compact-runtime'));
const {check, jsonIrToBinary} = await import(require.resolve('@midnightntwrk/zkir-v3'));
const {Contract} = await import(pathToFileURL(resolve('managed/contract/index.js')));
const contract = new Contract({x: c => [c.privateState,false], y: c => [c.privateState,true]});
const coin = {bytes:new Uint8Array(32)};
const ctx = await contract.initialState(rt.createConstructorContext({},coin));
const call = await contract.impureCircuits.check(rt.createCircuitContext({
  circuitId:'check', contractAddress:rt.sampleContractAddress(), coinPublicKeyOrZswapState:coin,
  contractState:ctx.currentContractState,privateState:{}
}));
const trace = call.context.callProofDataTrace.at(-1);
const pre = rt.proofDataIntoSerializedPreimage(trace.input, trace.output, trace.publicTranscript,
  trace.privateTranscriptOutputs, 'check');
writeFileSync('bits.bin',pre);
const ir = JSON.parse(readFileSync('managed/zkir/check.zkir','utf8'));
const base = ir.instructions;
const logic = [];
const names = [];
for (let i=0; i<2; ++i) {
  const hint = base[2*i];
  assert.equal(hint.op,'private_input');
  const output = '%b'+i;
  logic.push({...hint, type:'Bool', output});
  logic.push({op:'encode', input:output, outputs:[hint.output]});
  names.push([output,i]);
}
// Use distinct wires even for identical logical values.
for (let i=0; i<4; ++i) {
  const [a,v] = names[i];
  const output = '%neg'+i;
  logic.push({op:'neg', a, output});
  names.push([output,1-v]);
}
let checks = 0;
function expect([input,value]) {
  const a = '%out'+checks++;
  logic.push({op:'encode', input, outputs:[a]});
  logic.push({op:'constrain_eq', a, b:value?'0x01':'0x00'});
}
let gates = 0;
function gate(op,...wires) {
  const output = '%g'+gates++;
  logic.push({op, inputs:wires.map(x => x[0]), output});
  return [output,wires.map(x=>x[1]).reduce((a,b)=>op==='xor'?a^b:op==='or'?a|b:a&b)];
}
for (const a of names) {
  expect(a);
  for (const b of names) {
    for (const op of ['xor','and','or']) {
      const pair = gate(op,a,b);
      expect(pair);
      expect(gate('xor',pair,a,b,a,b));
      expect(gate('and',a,b,pair));
      expect(gate('or',b,a,pair));
    }
  }
}
ir.instructions = [...logic, ...base.slice(4)];
const validate = ir => check(pre, {lookupKey:async()=>({ir:jsonIrToBinary(JSON.stringify(ir)),
  proverKey:new Uint8Array(),verifierKey:new Uint8Array()})});
await validate(ir);
writeFileSync('bits.zkir',JSON.stringify(ir));
const last = logic.at(-1);
assert.equal(last.op,'constrain_eq');
last.b = last.b==='0x00'?'0x01':'0x00';
await assert.rejects(validate(ir));
writeFileSync('wrong.zkir',JSON.stringify(ir));
console.log(JSON.stringify({gates,checks,wasm:'ok',changed_result:'rejected'}));
