// Offline test. Only proof-erased transactions are applied, to an in-memory,
// fee-free ledger. The provider intentionally stops before generating proofs.
import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { load, read, sha, salt, network, hex, bytes } from '../account/challenge.mjs';

const [mode, dir, lab, programs, source, artifacts, labKeys] = process.argv.slice(2);
assert.ok(mode === 'record' || mode === 'replay');
assert.equal(Boolean(labKeys), mode === 'record');
const local = part => fileURLToPath(new URL(part, import.meta.url));
const file = name => resolve(artifacts, name);
const fresh = (path, data) => writeFileSync(path, data, {flag:'wx'});
const scratch = mkdtempSync(resolve(dir,'ledger-run-'));
const L = await load(dir,'ledger/node_modules/@midnightntwrk/ledger-v9/midnight_ledger_wasm_v9_fs.js');
const W = await load(dir,'node_modules/@midnightntwrk/zkir-v3/midnight_zkir_wasm.js');
const rt = await load(dir,'node_modules/@midnight-ntwrk/compact-runtime/dist/index.js');
const { Contract, ledger:view, pureCircuits:pure } = await load(dir,'managed/contract/index.js');
assert.equal(read(resolve(dir,'ledger/node_modules/@midnightntwrk/ledger-v9/package.json')).version,'1.0.0-rc.5');
const vectors = resolve(programs,'vectors.json');
const v = read(vectors).find(v=>v.label==='a');
const pub = createPublicKey({format:'jwk',key:{kty:'AKP',alg:'ML-DSA-65',pub:bytes(v.publicKey).toString('base64url')}});
const credentials = v.credential.map(BigInt);
const asLE = b => BigInt('0x' + hex(Buffer.from(b).reverse()));
const pack = b => Array.from({length:Math.ceil(b.length/31)},(_,i)=>asLE(b.subarray(i*31,(i+1)*31)));
const net = 'undeployed', coin = {bytes:sha('synthetic coin key')};
const activation = 'activate_initial_device_with_mldsa65', rotation = 'rotate_enc_key_with_mldsa65';
const boot = pure.derive_boot_commitment_with_mldsa65(salt(v.label),credentials.slice(0,2));
const time = 1800000000, now = new Date(time*1000), ttl = new Date((time+600)*1000);
const block = {secondsSinceEpoch:BigInt(time),secondsSinceEpochErr:0,
  parentBlockHash:'00'.repeat(32),lastBlockTime:BigInt(time-1)};
const strict = new L.WellFormedStrictness();
strict.enforceBalancing = false;
strict.verifyContractProofs = false;
assert.ok(strict.enforceLimits && strict.verifySignatures && strict.verifyNativeProofs);
let chain = L.LedgerState.blank(net);
function apply(tx) {
  const erased = L.Transaction.deserialize('signature','no-proof','no-binding',tx.eraseProofs().serialize());
  const verified = erased.wellFormed(chain,strict,now);
  const [next,result] = chain.apply(verified,new L.TransactionContext(chain,block));
  assert.equal(result.type,'success',result.error);
  chain = next;
}
function contract(advice = []) {
  const names = ['held_coin','auth_grant_jubjub_proof','auth_grant_k256_proof','auth_grant_cofactor_chain'];
  const witnesses = Object.fromEntries(names.map(n=>[n,()=>{throw new Error(n);} ]));
  const take = (ctx,n) => {
    const words = advice.splice(0,n);
    assert.equal(words.length,n);
    return [ctx.privateState,words];
  };
  return new Contract({...witnesses,chunk:ctx=>take(ctx,256),tail:ctx=>take(ctx,206)});
}
function operation(raw) {
  // Pinned ledger-v9 encoding for VK lengths in SCALE compact mode 01.
  assert.ok(raw.length>=64 && raw.length<16384);
  const size = Buffer.alloc(2);
  size.writeUInt16LE(raw.length*4+1);
  const op = new L.ContractOperation();
  const tagged = Buffer.concat([Buffer.from('midnight:verifier-key[v7]:'),size,raw]);
  op.verifierKey = tagged;
  assert.deepEqual(Buffer.from(op.verifierKey),tagged);
  return op;
}
const irFile = op => resolve(dir,'managed/zkir',op+'.zkir');
const program = op => resolve(programs,op===activation?'activation.bzkir':'main.bzkir');
const summary = [];
async function step(addr, op, args, advice = []) {
  const prior = chain.index(addr);
  const ctx = rt.createCircuitContext({circuitId:op,contractAddress:addr,coinPublicKeyOrZswapState:coin,
    contractState:rt.ContractState.deserialize(prior.serialize()),privateState:{},time});
  const result = await contract(advice).impureCircuits[op](ctx,...args);
  assert.equal(advice.length,0);
  assert.equal(result.context.callProofDataTrace.length,1);
  const t = result.context.callProofDataTrace.at(-1);
  const q = new L.QueryContext(prior.data,addr);
  q.block = t.initialQueryContext.block;
  const call = new L.PrePartitionContractCall(addr,op,prior.operation(op),
    new L.PreTranscript(q,t.publicTranscript,t.commCommData?.commComm),
    t.privateTranscriptOutputs,t.input,t.output,
    t.commCommData?.commCommRand??L.communicationCommitmentRandomness(),op);
  const proposal = L.Transaction.fromParts(net).addCalls({tag:'first'},[call],chain.parameters,ttl);
  const ir = W.jsonIrToBinary(readFileSync(irFile(op),'utf8'));
  let captured;
  let checked = false;
  const provider = {
    async lookupKey(){return {ir,verifierKey:prior.operation(op).verifierKey,proverKey:new Uint8Array()};},
    async getParams(){throw new Error('unexpected params');},
    async check(pre,location){
      assert.equal(location,op);
      const offsets = await W.check(pre,this);
      checked = true;
      return offsets;
    },
    async prove(pre,location,binding){
      assert.equal(location,op);
      assert.equal(typeof binding,'bigint');
      assert.notEqual(binding,0n);
      captured = pre;
      throw new Error('stopped before proof generation');
    },
  };
  await assert.rejects(()=>proposal.prove(provider,chain.parameters.transactionCostModel.runtimeCostModel),
    /stopped before proof generation/);
  assert.ok(checked && captured);
  const trace = resolve(scratch,summary.length+'.bin');
  fresh(trace,captured);
  // This checks the actual ledger-generated witness and transcript, including
  // the linked ML-DSA verifier. No final binding overwrite or proof is made.
  const vm = execFileSync(lab,['check',program(op),trace],{encoding:'utf8'}).trim();
  assert.match(vm,/^ok,\d+,\d+$/);
  apply(proposal);
  const state = rt.ContractState.deserialize(chain.index(addr).serialize());
  const after = view(state.data.state);
  const expected = view(result.context.callContext.currentQueryContext.state.state);
  const count = BigInt(summary.length);
  for (const snapshot of [after,expected]) {
    assert.equal(snapshot.booted,true);
    assert.equal(snapshot.device_count,1n);
    assert.equal(snapshot.device_epoch,0n);
    assert.equal(snapshot.device_nonces.lookup(0n),count);
    assert.equal(hex(snapshot.devices.lookup(0n)),hex(pure.derive_device_entry_with_mldsa65({bytes:bytes(addr)},credentials,0n,count)));
    assert.equal(hex(snapshot.enc_key),hex(count===0n?sha('initial view key'):args[2]));
    assert.equal(snapshot.round,count+1n);
    assert.equal(snapshot.view_revision,count===0n?0n:count+1n);
    assert.equal(hex(snapshot.network_context),hex(network));
  }
  summary.push({operation:op,vm,nonzeroBindingRequested:true,step:Number(count),round:Number(after.round),view_revision:Number(after.view_revision),
    nonce:Number(after.device_nonces.lookup(0n)),enc_key:hex(after.enc_key),device:hex(after.devices.lookup(0n))});
}
async function run() {
  const initial = await contract().initialState(rt.createConstructorContext({},coin),boot,sha('initial view key'),
    {x:0n,y:1n},new Uint8Array(64),60n,0n,new Uint8Array(32),network);
  const all = L.ContractState.deserialize(initial.currentContractState.serialize());
  const state = new L.ContractState();
  state.data = all.data;
  state.maintenanceAuthority = all.maintenanceAuthority;
  assert.equal(all.balance.size,0);
  const keys = {}, binaries = {};
  for (const [op,src] of [[activation,'activation'],[rotation,'primary']]) {
    const raw = readFileSync(local('../receipts/'+src+'/vk'));
    keys[op] = hex(sha(raw));
    const expectedHash = readFileSync(local('../receipts/'+src+'/ir.sha256'),'utf8').split(' ')[0];
    binaries[op] = createHash('sha256').update(readFileSync(program(op))).digest('hex');
    assert.equal(binaries[op],expectedHash);
    state.setOperation(op,operation(raw));
  }
  assert.notEqual(keys[activation],keys[rotation]);
  if (mode==='record') {
    mkdirSync(artifacts);
    const tx = L.Transaction.fromParts(net,undefined,undefined,L.Intent.new(ttl).addDeploy(new L.ContractDeploy(state)));
    fresh(file('deploy.bin'),tx.serialize());
  }
  const deployment = L.Transaction.deserialize('signature','pre-proof','pre-binding',readFileSync(file('deploy.bin')));
  const actions = [...deployment.intents.values()].flatMap(i=>i.actions);
  assert.equal(actions.length,1);
  const addr = actions[0].address;
  assert.deepEqual(actions[0].initialState.serialize(),state.serialize());
  apply(deployment);
  await step(addr,activation,[v.opening.map(BigInt),salt(v.label)]);
  const calls = [];
  for (let i=0; i<2; ++i) {
    const key = sha('ledger-v9 synthetic enc_key '+i);
    const domain = pure.device_approval_domain(network,{bytes:bytes(addr)},0n,0n,0n,i===0?0n:2n);
    const challenge = pure.bind_device_challenge(0n,pure.challenge_rotate_enc_key_with_mldsa65(domain,credentials,key,BigInt(i)));
    calls.push({label:v.label,id:'ledger-'+i,challenge:hex(challenge),key:hex(key)});
  }
  if (mode==='record') {
    const intents = resolve(scratch,'intents.json');
    fresh(intents,JSON.stringify(calls));
    const signed = execFileSync(process.execPath,[local('../software.mjs'),'sign',labKeys,intents]);
    fresh(file('signed.json'),signed);
  }
  const signed = read(file('signed.json'));
  assert.equal(signed.length,2);
  for (let i=0; i<2; ++i) {
    const {id,label,challenge} = signed[i];
    assert.deepEqual({id,label,challenge},{id:calls[i].id,label:v.label,challenge:calls[i].challenge});
    assert.ok(verify(null,bytes(challenge),pub,bytes(signed[i].signature)));
  }
  const fixtures = JSON.parse(execFileSync('python3',['-B',local('../advice.py'),source,vectors,
    file('signed.json'),irFile(rotation)],{maxBuffer:6*1024*1024}));
  assert.equal(fixtures.length,2);
  for (let i=0; i<2; ++i) {
    const args = [[...credentials,...pack(bytes(calls[i].challenge))],pack(bytes(signed[i].signature)),
      bytes(calls[i].key),BigInt(i),0n];
    assert.equal(fixtures[i].id,calls[i].id);
    assert.deepEqual(args[1],fixtures[i].sig.map(BigInt));
    await step(addr,rotation,args,fixtures[i].advice.map(BigInt));
  }
  const report = {mode:'proof-erased state simulation',verifyContractProofs:false,enforceBalancing:false,
    network:net,address:addr,keys,binaries,operations:summary};
  if (mode==='record') fresh(file('results.json'),JSON.stringify(report,null,2)+'\n');
  assert.deepEqual(read(file('results.json')),report);
  console.log(JSON.stringify(report,null,2));
}
try { await run(); } finally { rmSync(scratch,{recursive:true,force:true}); }
