"""Get the complete Passport call, including the ledger transcript, from its JS runner."""
from pathlib import Path
import hashlib
import json
import os
import subprocess as sp
import sys

assert __debug__
d=Path(sys.argv[1]).resolve()
b=Path(sys.argv[2]).resolve()
ref=json.loads(Path(__file__).with_name('slh.json').read_text())['check']
p=d/'program'
out=d/'inputs'
out.mkdir()
def digest(f):
    return hashlib.sha256(f.read_bytes()).hexdigest()
ir=p/'managed/zkir/verify.zkir'
fixture=p/'fixture.json'
v=json.loads(fixture.read_text())
assert v['profile']['layers']==7 and len(bytes.fromhex(v['vector']['signature']))==16224
assert digest(fixture)==ref['fixture_sha'] and digest(ir)==ref['sha']==ref['reference']['ir_sha256']
binary=out/'B.bzkir'
sp.run([b/'lab','encode',ir,binary],check=True)
assert digest(binary)==ref['binary_sha']
source=d/'experiments/pq-signatures/runtime.mjs'
text=source.read_text()
needle='await evaluate(trace.input);'
assert text.count(needle)==1
(out/'export.mjs').write_text("import {writeFileSync} from 'node:fs';\n"+text.replace(needle,needle+"""
writeFileSync("slh.bin",rt.proofDataIntoSerializedPreimage(trace.input,trace.output,trace.publicTranscript,
    trace.privateTranscriptOutputs,"verify"));"""))
reply=json.loads(sp.check_output(['node','export.mjs',p,binary],cwd=out))
assert reply==ref['runtime']
pre=out/'slh.bin'
checks={}
for side in ('original','shared'):
    env=dict(os.environ,W8_BACKEND=side)
    checks[side]=sp.check_output([b/'low','check',binary,pre],env=env,text=True).strip()
    sp.run([b/'low','instance',binary,pre,out/(side+'.pi')],env=env,check=True)
assert checks['original']==checks['shared'] and checks['original'].startswith('ok,')
assert (out/'original.pi').read_bytes()==(out/'shared.pi').read_bytes()
result=dict(ir=digest(ir),binary=digest(binary),fixture=digest(fixture),runtime=digest(source),
            preimage=digest(pre),instance=digest(out/'shared.pi'),instance_bytes=(out/'shared.pi').stat().st_size,
            evaluator=reply,checks=checks)
reference=Path(__file__).resolve().parents[1]/'experiments/slh/input.json'
assert result==json.loads(reference.read_text())
print(json.dumps(result,indent=2))
(out/'input.json').write_text(json.dumps(result,indent=2)+'\n')
