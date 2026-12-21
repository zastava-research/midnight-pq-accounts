"""Invoke Passport's own verifier generator for each new signed intent, without resynthesizing its fixed IR."""
import json
from pathlib import Path
import sys
src, keys, signed, shell = map(Path, sys.argv[1:5])
sys.path.insert(0, str(src.resolve()))
import benchmark as b
from circuit import NATIVE

def derive(_, tools, words, public, verify, cases, *, witness_tail, circuit_factory, **kw):
    global result
    args = words[:-witness_tail]
    assert len(args) == 112 and public == 5 and witness_tail == 842
    c = circuit_factory(None, dict(instructions=[], inputs=metadata['inputs'][:112]), args)
    for n in words[len(args):]:
        c.witness.append(n)
        c.inputs.append(c.output("private_input", n, type=NATIVE, guard=None))
    verify(c)
    assert args[:3] == list(map(int,v['credential']))
    assert args[3:5] == b.pack(bytes.fromhex(t['challenge']))
    assert c.witness[:842] == list(map(int,v['opening']))
    result = dict(id=t['id'], sig=list(map(str,args[5:])), advice=list(map(str,c.witness)))
    return {}

metadata = json.loads(shell.read_bytes())
b.measure_entry = derive
vectors = {v['label']: v for v in json.loads(keys.read_bytes())}
other = json.loads((src/'apple-65.json').read_bytes())
fixtures = []
calls = json.loads(signed.read_bytes())
assert not sys.flags.optimize
if sys.argv[5:] not in ([], ['--first']):
    raise ValueError('expected an optional --first')
for t in (calls[:1] if sys.argv[5:] else calls):
    companion = next(q for q in calls if q['label']==t['label'] and q['challenge']!=t['challenge'])
    v = vectors[t['label']]
    entry = dict(other, publicKey=v['publicKey'], signer='Node.OpenSSL', message=t['challenge'],
                 signature=t['signature'], secondMessage=companion['challenge'], secondSignature=companion['signature'])
    # Only the requested software call reaches derive. Upstream uses the Apple record as a separate key control.
    b.measure(None,None,65, entry, other, certified_cache=True, minocrab=True)
    fixtures.append(result)
    print(t['id'], len(result['advice']), file=sys.stderr, flush=True)
print(json.dumps(fixtures, separators=(',',':')))
