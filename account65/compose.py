"""Link a pinned MinoCrab verification prefix to a compiled Passport operation.

This linker accepts two pinned, compact JSON encodings, and no general ZKIR.
The five statement and 107 signature inputs are shared by name, type and order.
No verification result comes from the host.
"""
import argparse
from hashlib import sha256
import gzip
import json
from pathlib import Path
import re

PINS = {
    'base': ('6f1b491a80d304c1e6f48a6707fba78af0249bfaf2527f149fa9a442bd93bbcd',51227),
    'bytes': ('8aae86fcf93629b820bfe7d374fbd2b3f42a260c759c6274ffc9dbbad6976be8',47822),
}
def compact(x):
    return json.dumps(x,separators=(',',':')).encode()


def compose(profile, donor, shell, destination):
    assert __debug__
    raw = gzip.decompress(donor.read_bytes()) if donor.suffix == '.gz' else donor.read_bytes()
    expected, count = PINS[profile]
    if sha256(raw).hexdigest() != expected:
        raise ValueError('Unrecognized verifier build')
    head, body = raw.split(b',"instructions":[')
    prefix, end = body.split(b',{"guard":null,"op":"public_input"',1)
    original = json.loads(head+b',"instructions":[{"guard":null,"op":"public_input"'+end)
    assert original['outputs']==[] and len(original['inputs'])==112
    assert b'"op":"impact"' not in prefix and b'"op":"public_input"' not in prefix
    assert prefix.count(b'"op":"private_input"') == count and b'"%t.' not in prefix
    assert prefix.count(b'"op":"transient_hash"')==1
    # The durable ID is bound by the account. The verifier must consume the
    # cached digest, both message limbs and every signature limb.
    used=set(re.findall(rb'"(%(?:sig|statement)\.\d+)"',prefix))
    assert used=={i['name'].encode() for i in original['inputs'][2:]}
    app = json.loads(shell.read_bytes())
    for name in ('version','do_communications_commitment'):
        assert app[name]==original[name]
    assert app['inputs'][:112]==original['inputs']
    assert app['outputs']==[]
    ins=app.pop('instructions')
    reads=[i for i in ins if i['op']=='private_input']
    assert len(reads)==count and all(x['guard'] is None and x['type']=='Scalar<BLS12-381>' for x in reads)
    # Reserve %w for the verifier. Free reads in the shell must have no users.
    keep = [i for i in ins if i['op']!='private_input']
    kept = compact([app,keep])
    assert not re.search(rb'"%w[0-9]', kept)
    assert not {x['output'] for x in reads}.intersection(re.findall(r'"(%[^"]+)"',kept.decode()))
    # As in Passport's generator, consume the private advice first and emit
    # the complete Compact transcript (including public reads and impacts) last.
    tail = compact(keep)
    assert all(b'"'+i['name'].encode()+b'"' in tail for i in original['inputs'][:5])
    with destination.open('xb') as f:
        f.write(compact(app)[:-1]+b',"instructions":[')
        f.write(prefix)
        f.write(b','+tail[1:]+b'}')
    print(json.dumps(dict(profile=profile,operation=shell.stem,donor=expected,
          prefix=sha256(prefix).hexdigest(),advice=count,shell=sha256(shell.read_bytes()).hexdigest(),
          remaining=len(keep),linked=sha256(destination.read_bytes()).hexdigest())))


if __name__=='__main__':
    if not __debug__:
        raise SystemExit('Run with assertions enabled')
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('profile',choices=PINS)
    for name in ('donor','shell','destination'):
        p.add_argument(name,type=Path)
    compose(**vars(p.parse_args()))
