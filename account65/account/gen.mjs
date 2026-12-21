// Serialize Account execution traces. The stock generated JS deliberately
// reserves private signature inputs and advice. Only the composed ZKIR checks
// their ML-DSA relation. Never deploy a key for the temporary skeleton.
import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { plan, address, bytes, hex, load, network, read, salt, sha } from './challenge.mjs';

import { negatives } from './negative.mjs';

const snapshots = new Map();
const [dir, vectorsPath, inputPath, out, negativeDir] = process.argv.slice(2);
const rt = await load(dir,'node_modules/@midnight-ntwrk/compact-runtime/dist/index.js');
const { Contract, ledger, pureCircuits: pure } = await load(dir,'managed/contract/index.js');
const vectors = read(vectorsPath);
const intents = plan(pure, vectors);
const calls = new Map(read(inputPath).map(v => [v.id,v]));
assert.ok(calls.size && [...calls.keys()].every(id=>intents.some(r=>r.id===id)));
const coin = { bytes: sha('synthetic coin key') };
const time = 1800000000;
const activation = 'activate_initial_device_with_mldsa65';
const state = s => ledger(s.state ?? s);
const little = x => BigInt('0x'+hex(Buffer.from(x).reverse()));
const split = msg => [little(msg.subarray(0,31)),BigInt(msg[31])];
const records = [];
const controls = [];
mkdirSync(out,{recursive:true});
const save = (name,data) => writeFileSync(resolve(out,name),data,{flag:'wx'});
const record = (id,operation,pre,s) => {
  save(id+'.bin',pre);
  const a = state(s);
  records.push({
    id,operation,bytes:pre.length,sha256:hex(sha(pre)),round:a.round,
    enc_key:hex(a.enc_key),inbox_count:a.inbox_count,view_revision:a.view_revision,
    device_count:a.device_count,device_nonce:a.device_nonces.lookup(0n),
    device_entry:hex(a.devices.lookup(0n)),device_epoch:a.device_epoch,
  });
};

function makeContract(advice) {
  let pos = 0;
  const take = (ctx,n) => {
    const value = advice.slice(pos,pos+n).map(BigInt);
    assert.equal(value.length,n);
    pos += n;
    return [ctx.privateState,value];
  };
  const names = ['held_coin','auth_grant_jubjub_proof','auth_grant_k256_proof','auth_grant_cofactor_chain'];
  const witnesses = Object.fromEntries(names.map(n=>[n,()=>{throw new Error('unexpected witness '+n);}]));
  const contract = new Contract({...witnesses,chunk:ctx=>take(ctx,256),tail:ctx=>take(ctx,advice.length%256)});
  return {contract,done:()=>assert.equal(pos,advice.length)};
}
async function call(s,addr,op,args,advice=[]) {
  const {contract,done} = makeContract(advice);
  const ctx = rt.createCircuitContext({circuitId:op,contractAddress:hex(addr),
    coinPublicKeyOrZswapState:coin,contractState:s,privateState:{},time});
  const result = await contract.impureCircuits[op](ctx,...args);
  done();
  const t = result.context.callProofDataTrace.at(-1);
  const pre = rt.proofDataIntoSerializedPreimage(t.input,t.output,t.publicTranscript,t.privateTranscriptOutputs,op);
  return {s:result.context.callContext.currentQueryContext.state,pre,t};
}
async function deploy(vector,net=network) {
  const {label,credential} = vector;
  const boot = pure.derive_boot_commitment_with_mldsa65(salt(label),credential.slice(0,2).map(BigInt));
  const init = await makeContract([]).contract.initialState(rt.createConstructorContext({},coin),
    boot,sha('initial view key'),{x:0n,y:1n},new Uint8Array(64),60n,0n,new Uint8Array(32),net);
  return init.currentContractState.data;
}
async function reject(id,reason,invoke,pattern) {
  await assert.rejects(invoke,pattern);
  controls.push({id,reason,layer:'generated Account JS',result:'rejected'});
}

for (const v of vectors) {
  const {label,credential,opening} = v;
  if (!calls.has(label+'-1')) continue;
  const account = address(label);
  const activationArgs = [opening.map(BigInt),salt(label)];
  const init = await deploy(v);
  const active = await call(init,account,activation,activationArgs);
  assert.equal(state(active.s).device_nonces.lookup(0n),0n);
  assert.equal(state(active.s).booted,true);
  record(label+'-activate',activation,active.pre,active.s);
  let current = active.s;
  for (const intent of intents.filter(x=>x.label===label && calls.has(x.id))) {
    const {id,operation,challenge,payload}=intent;
    const input = calls.get(id);
    const before = state(current);
    const count = BigInt(intent.use_counter);
    const device = n => pure.derive_device_entry_with_mldsa65({bytes:account},credential.map(BigInt),0n,n);
    assert.equal(hex(before.devices.lookup(0n)),hex(device(count)));
    assert.equal(before.view_revision,BigInt(intent.view_revision));
    assert.equal(before.round,BigInt(intent.round));
    assert.equal(before.device_epoch,0n);
    assert.equal(before.device_nonces.lookup(0n),count);
    assert.equal(hex(before.network_context),hex(network));
    const statement = [...credential.map(BigInt),...split(bytes(challenge))];
    if (input.statement) assert.deepEqual(input.statement.map(BigInt),statement);
    const sig = (input.sig ?? input.signature).map(BigInt);
    const advice = input.advice ?? input.hints;
    const args = [statement,sig,bytes(payload),count,0n];
    const actual = await call(current,account,operation,args,advice);
    const after = state(actual.s);
    assert.equal(after.round,before.round+1n);
    assert.equal(after.device_nonces.lookup(0n),count+1n);
    assert.equal(hex(after.devices.lookup(0n)),hex(device(count+1n)));
    assert.equal(after.device_epoch,0n);
    assert.equal(after.device_count,1n);
    if (operation==='rotate_enc_key_with_mldsa65') {
      assert.equal(hex(after.enc_key),payload);
      assert.equal(after.view_revision,after.round);
      assert.equal(after.inbox_count,before.inbox_count);
    } else {
      assert.equal(hex(after.enc_key),hex(before.enc_key));
      assert.equal(after.view_revision,before.view_revision);
      assert.equal(after.inbox_count,before.inbox_count+1n);
      assert.equal(hex(after.inbox.lookup(before.inbox_count)),payload);
    }
    record(id,operation,actual.pre,actual.s);
    if (negativeDir && ['a-1','a-2','b-1'].includes(id)) snapshots.set(id,actual);
    const invoke = (s=current, a=args, addr=account) => call(s,addr,operation,a,advice);
    const changed = (i,value) => args.map((x,j)=>i===j?value:x);
    const badMessage = statement.slice(); badMessage[3] ^= 1n;
    const badKey = statement.slice(); badKey[2] ^= 1n;
    const badPayload = bytes(payload); badPayload[0] ^= 1;
    await reject(id,'edited message',()=>invoke(current,changed(0,badMessage)),/incorrect ML-DSA message/);
    await reject(id,'edited payload',()=>invoke(current,changed(2,badPayload)),/incorrect ML-DSA message/);
    await reject(id,'edited registered key',()=>invoke(current,changed(0,badKey)),/unknown device entry/);
    await reject(id,'unregistered device',()=>invoke(current,changed(4,1n)),/unknown device entry/);
    await reject(id,'replayed approval',()=>invoke(actual.s),/unknown device entry/);
    await reject(id,'old message with successor counter',()=>invoke(actual.s,changed(3,count+1n)),/incorrect ML-DSA message/);
    if (count===0n) {
      const wrongNetwork = await call(await deploy(v,sha('another network')),account,activation,activationArgs);
      await reject(id,'another network',()=>invoke(wrongNetwork.s),/incorrect ML-DSA message/);
      const addr = sha('another account');
      const other = await call(init,addr,activation,activationArgs);
      await reject(id,'another account',()=>invoke(other.s,args,addr),/incorrect ML-DSA message/);
      const wrong = opening.map(BigInt); wrong[1] ^= 1n;
      await reject(id,'wrong opening at activation',()=>call(init,account,activation,[wrong,salt(label)]),/boot commitment mismatch/);
    }
    current = actual.s;
  }
}
assert.equal(records.filter(x=>x.operation!==activation).length,calls.size);
save('states.json',JSON.stringify(records,(_,x)=>typeof x==='bigint'?x.toString():x,2)+'\n');
save('controls.json',JSON.stringify(controls,null,2)+'\n');
console.log(records.length,'traces and',controls.length,'rejections');
if (negativeDir) negatives(negativeDir,snapshots,rt);
