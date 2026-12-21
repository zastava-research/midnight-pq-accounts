// Reconstruct Passport's two independent Apple test statements, never sign new requests as Apple.
import { readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { createPublicKey, verify } from 'node:crypto';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import assert from 'node:assert/strict';
const [work, src, dest] = process.argv.slice(2).map(p=>resolve(p));
const read = f=>JSON.parse(readFileSync(f));
const require = createRequire(resolve(work,'package.json'));
const rt = await import(require.resolve('@midnight-ntwrk/compact-runtime'));
const {Contract,ledger} = await import(pathToFileURL(resolve(work,'managed/contract/index.js')));
const fixtures = read(resolve(work,'fixtures.json'));
for (const [label,name] of [['apple','valid'],['other-key','second registered key']]) {
  const v=read(resolve(src,label+'-65.json')), f=fixtures.find(x=>x.name===name);
  assert.equal(v.algorithm,'ML-DSA-65');
  assert.equal(v.context,'');
  const pk = createPublicKey({format:'jwk',key:{kty:'AKP',alg:'ML-DSA-65',pub:Buffer.from(v.publicKey,'hex').toString('base64url')}});
  const message=Buffer.from(v.message,'hex'), sig=Buffer.from(v.signature,'hex');
  assert.equal(sig.length,3309);
  assert(verify(null,message,pk,sig));
  const pack = bs => Array.from({length:Math.ceil(bs.length/31)},(_,i)=>BigInt('0x'+Buffer.from(bs.subarray(i*31,i*31+31)).reverse().toString('hex')));
  assert.deepEqual(f.signature.map(BigInt),pack(sig));
  assert.deepEqual(f.statement.slice(3).map(BigInt),pack(message));
  let pos=0;
  const take=(s,n)=>[s.privateState,f.hints.slice(pos,(pos+=n)).map(BigInt)];
  const c=new Contract({chunk:s=>take(s,256),tail:s=>take(s,f.hints.length%256)});
  const coin={bytes:new Uint8Array(32)};
  const init=await c.initialState(rt.createConstructorContext({},coin),f.initialCredential.slice(0,2).map(BigInt));
  let state=init.currentContractState;
  for (const [op,args] of [['certify',[f.certificationOpening]],['verify',[f.statement,f.signature]]]) {
    const ctx=rt.createCircuitContext({circuitId:op,contractAddress:'cd'.repeat(32),coinPublicKeyOrZswapState:coin,
      contractState:state,privateState:{},time:1800000000});
    const {context}=await c.impureCircuits[op](ctx,...args.map(a=>a.map(BigInt)));
    const t=context.callProofDataTrace.at(-1);
    state=context.callContext.currentQueryContext.state;
    const bin=rt.proofDataIntoSerializedPreimage(t.input,t.output,t.publicTranscript,t.privateTranscriptOutputs,op);
    writeFileSync(resolve(dest,label+'-'+op+'.bin'),bin,{flag:'wx'});
    console.log([label,op,bin.length].join(','));
  }
  assert.equal(pos,f.hints.length);
  assert.deepEqual(ledger(state).accepted,f.statement.map(BigInt));
}
