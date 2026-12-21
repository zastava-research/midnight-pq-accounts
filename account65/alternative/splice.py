"""Use the ledger copy of the opening as the operand source in the pinned verifier."""
import gzip
import json
from hashlib import sha256
from pathlib import Path
import re
import sys

assert __debug__
decoded = Path(sys.argv[1]) / 'managed/zkir'
dest = Path(sys.argv[2])
entry = sys.argv[3] if len(sys.argv)>3 else 'verify'
assert entry in ('verify','rotate_enc_key_with_mldsa65','append_inbox_with_mldsa65')
src = decoded / 'verify.zkir'
source = src.read_bytes() if src.exists() else gzip.open(src.with_suffix('.zkir.gz'), 'rb').read()
# Only the measured byte-decoded, tuned Passport ML-DSA-65 IR.
assert sha256(source).hexdigest() == '8aae86fcf93629b820bfe7d374fbd2b3f42a260c759c6274ffc9dbbad6976be8'
shell = json.loads((dest / (entry + '.zkir')).read_bytes())
prefix, payload = source.split(b'"instructions":[', 1)
head = json.loads(prefix + b'"version":{"major":3,"minor":1},"outputs":[]}')
ops = shell.pop('instructions')
assert shell['inputs'][:112] == head['inputs']
assert dict(shell, inputs=head['inputs']) == head

# The final ledger read provides the exact 842 packed fields checked at registration.
reads = [i['output'] for i in ops if i['op'] == 'public_input']

impact, = (i for i in ops if i['op'] == 'impact' and len(i['inputs']) > 842)
public = impact['inputs'][-842:]
assert impact['inputs'][:-842] == ['0x0c','0x4a03']+['-0x02']*842
assert impact['guard']=='0x01'
assert set(public).issubset(reads)
assert all(x['guard'] is None for x in ops if x.get('output') in public)
assert len(set(public)) == 842
private = [i for i in ops if i['op'] == 'private_input']
assert len(private) == 46980
assert all(i['guard'] is None and i['type'] == 'Scalar<BLS12-381>' for i in private)
retained = [i for i in ops if i['op'] != 'private_input']
keep = json.dumps([shell,retained])
assert 'transient_hash' not in keep
assert not re.search(r'"%w[0-9]',keep)
assert not set(x['output'] for x in private).intersection(re.findall(r'"(%[^"]+)"',keep))

# Remove the old entry transcript, including the cached credential checks.
# The complete verifier ends immediately before the first public input.
tail = b',{"guard":null,"op":"public_input"'
assert payload.count(tail) == 4
core = payload[:payload.index(tail)]
inputs_end = core.index(b',{"inputs":["%statement.3"]')
advice = json.loads(b'[' + core[:inputs_end] + b']')
opening = [f'%w{i}' for i in range(842)]
assert advice == [dict(op='private_input', guard=None, type='Scalar<BLS12-381>', output=x)
                  for x in opening]
core = core[inputs_end+1:]
cache_end = core.index(b',{"inputs":["%w1"],"len":30')
cache_start = core.rindex(b'{"inputs":', 0, core.index(b'"transient_hash"'))
cache = json.loads(b'[' + core[cache_start:cache_end] + b']')
tag = '0x' + b'Passport/MLDSA/cache/v1'.hex()
assert cache == [dict(op='transient_hash', inputs=[tag, *opening], output='%w7633'),
                 dict(op='constrain_eq', a='%w7633', b='%statement.2')]
core = core[:cache_start] + core[cache_end+1:]
assert b'"%w7633"' not in core and b'"transient_hash"' not in core
assert b'"%t.' not in core and core.count(b'"op":"private_input"') == len(private)
sub = {k.encode(): v.encode() for k, v in zip(opening, public)}
used = set()


def remap(match):
    word = match[1]
    if word in sub:
        used.add(word)
        return b'"' + sub[word] + b'"'
    return match[0]


core = re.sub(rb'"(%w[0-9]{1,3})"', remap, core)
assert used == sub.keys()
# Retain the shell's complete public transcript, binding the proof's public
# inputs to ledger cells. Move it before the computations that read them.
with (dest / 'combined.zkir').open('wb') as f:
    dump = lambda x: json.dumps(x, separators=(',', ':')).encode()
    f.write(dump(shell)[:-1] + b',"instructions":[')
    f.write(dump(retained)[1:-1] + b',')
    f.write(core)
    f.write(b']}')
print('ledger_words', len(public), 'private_hints', len(private), 'remaining_core_ops', core.count(b'"op":'))
