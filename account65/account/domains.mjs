// Test the pure Compact encoders against an independent byte-level SHA-256
// implementation. No signature or state transitions are inferred from this.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {load} from './challenge.mjs';
const {pureCircuits:pure} = await load(process.argv[2],'managed/contract/index.js');
const digest = (...parts) => createHash('sha256').update(Buffer.concat(parts)).digest();
const tag = (s,n=32) => Buffer.concat([Buffer.from(s),Buffer.alloc(n-s.length)]);
const le = (x,n) => Buffer.from(x.toString(16).padStart(2*n,'0'),'hex').reverse();
const eq = (actual,expected) => assert.deepEqual(Buffer.from(actual),expected);
const context = digest(Buffer.from('network'));
const account = digest(Buffer.from('address'));
const credential = [(1n<<247n)+27n,0xf5n,(1n<<252n)+17n];
const seed = digest(Buffer.from('enrollment salt'));
eq(pure.derive_boot_commitment_with_mldsa65(seed,credential.slice(0,2)),
   digest(tag('passport:boot:mldsa65:v1'),seed,le(credential[0],32),le(credential[1],32)));
const results = [];
const max = n => (1n << n) - 1n;
const cases = [
  ['base',0n,0n,0n,0n,0n], ['id',3n,0n,0n,0n,0n],
  ['epoch',0n,1234567n,0n,0n,0n], ['view',0n,0n,2345678n,0n,0n],
  ['nonce',0n,0n,0n,3456789n,0n], ['counter',0n,0n,0n,0n,4567890n],
  ['max-encoding',max(16n),max(32n),max(64n),max(64n),max(64n)],
];
for (const action of ['rotate_enc_key','append_inbox']) {
  const values = new Map();
  for (const [name,id,epoch,view,nonce,counter] of cases) {
    const domain = digest(tag('passport:device:domain:v8'),context,account,le(epoch,4),Buffer.alloc(12),le(view,8));
    const computed = pure.device_approval_domain(context,{bytes:account},epoch,0n,0n,view);
    eq(computed.bytes,domain);
    const payload = Buffer.alloc(action==='rotate_enc_key'?32:192,0xa7);
    const c = credential.map(w=>le(w,32));
    const inner = digest(digest(tag('midnight:account:auth:mldsa65:v1:'+action,64)),
      domain,...c,payload,le(nonce,8));
    const entry = digest(tag('passport:device:mldsa65:v1'), account,...c, le(epoch,4),le(counter,8));
    const bound = (x,dst) => id===0n ? x : digest(tag(dst),le(id,2),x);
    const message = bound(inner,'passport:device:approval:v7');
    const device = bound(entry,'passport:device:entry:v7');
    const actual = pure['challenge_'+action+'_with_mldsa65'](computed,credential,payload,nonce);
    eq(actual,inner);
    eq(pure.bind_device_challenge(id,actual),message);
    const actualEntry = pure.derive_device_entry_with_mldsa65({bytes:account},credential,epoch,counter);
    eq(actualEntry,entry);
    eq(pure.bind_device_entry(id,actualEntry),device);
    if (name!=='base') {
      // The use counter occurs in the device entry only. The live nonce
      // occurs in the signed message only. Epoch and ID affect both.
      assert.equal(message.equals(values.get('base').message),name==='counter');
      assert.equal(device.equals(values.get('base').device),name==='view'||name==='nonce');
    }
    values.set(name,{message,device});
    results.push({action,name,device:device.toString('hex'),message:message.toString('hex')});
  }
}
console.log(JSON.stringify(results,null,2));
