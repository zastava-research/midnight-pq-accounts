// One software key, kept in memory only. Save only its public input and signature.
import { generateKeyPairSync, sign, verify } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { pathToFileURL } from 'node:url';

const [src, account, variant] = process.argv.slice(2);
const { plan, load } = await import(pathToFileURL(resolve(variant, 'challenge.mjs')));
const { pureCircuits } = await load(account, 'managed/contract/index.js');
const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-65');
const pk = Buffer.from(publicKey.export({format:'jwk'}).pub, 'base64url').toString('hex');
const helper = fileURLToPath(new URL('./plain.py', import.meta.url));
const keys = JSON.parse(execFileSync('python3',['-IB',helper,src,pk]));
const { id, label, challenge } = plan(pureCircuits, keys)[0];
const request = Buffer.from(challenge,'hex');
const sig = sign(null, request, privateKey);
if (sig.length !== 3309 || !verify(null, request, publicKey, sig)) throw Error(id);
console.log(JSON.stringify({publicKey:pk,id,label,challenge,signature:sig.toString('hex')}));
