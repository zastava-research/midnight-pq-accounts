"""Translation check for the specific emitted account programs. Independent of compose.py."""
import gzip
import json
import re
import sys
import hashlib
from pathlib import Path
from collections import Counter

def flatten(x):
    if isinstance(x,str):
        yield x
    elif isinstance(x,dict):
        for v in x.values():
            yield from flatten(v)
    elif isinstance(x,list):
        for v in x:
            yield from flatten(v)

def review(name, src, skeleton, candidate):
    # Work from the linked suffix length, independently of the linker's first-public-read rule.
    donor=gzip.decompress(src.read_bytes())
    header,raw=donor.split(b'"instructions":[')
    app=json.loads(skeleton.read_bytes())
    base=json.loads(header+b'"instructions":[],"outputs":[],"version":{"major":3,"minor":1}}')
    assert base['inputs']==app['inputs'][:112]
    assert [i['name'] for i in base['inputs']]==['%statement.'+str(i) for i in range(5)]+['%sig.'+str(i) for i in range(5,112)]
    data=candidate.read_bytes()
    meta,payload=data.split(b'"instructions":[')
    assert json.loads(meta+b'"instructions":[]}')==dict(app,instructions=[])
    keep=[i for i in app['instructions'] if i['op']!='private_input']
    chunks=payload[:-2].rsplit(b'},{"op":',len(keep))
    end=json.loads(b'[{"op":'+b'},{"op":'.join(chunks[1:])+b']')
    assert end==keep
    verifier=chunks[0]+b'}'
    assert raw.startswith(verifier+b',')
    wrapper=json.loads(b'['+raw[len(verifier)+1:].split(b'],"outputs":')[0]+b']')
    counts=Counter(i['op'] for i in wrapper)
    assert counts=={'public_input':4,'impact':9,'test_eq':4,'assert':2,'cond_select':2},counts
    assert not any(n.startswith('%w') for n in flatten(wrapper))
    assert not any(n.startswith('%w') for n in flatten(end))
    # Ensure no signature limb is merely declared. Check actual verifier operands.
    uses=Counter(re.findall(rb'"(%(?:sig|statement)\.\d+)"',verifier))
    assert {x.decode() for x in uses}=={x['name'] for x in base['inputs'][2:]}
    assert re.search(rb'"b":"%statement\.2","op":"constrain_eq"',verifier)
    assert verifier.count(b'"op":"private_input"')==len(app['instructions'])-len(end)
    # Both exact message limbs must be jointly asserted, even with no JS.
    gates=[]
    for j in (3,4):
        cond,=[i for i in end if i['op']=='test_eq' and i.get('a')=='%statement.'+str(j)]
        gates.append(cond['output'])
    joint,=[i['output'] for i in end if i['op']=='cond_select' and
            [i['bit'],i['a'],i['b']]==gates+['0x00']]
    assert dict(op='assert',cond=joint) in end
    for j in range(3):
        hits=[i for i in end if i['op']=='persistent_hash' and '%statement.'+str(j) in i['inputs']]
        assert len(hits)>=3  # intent and both device entries
    print(name,hashlib.sha256(data).hexdigest(),len(keep),len(wrapper),len(uses),joint)

if __name__=='__main__':
    assert __debug__
    s,w=map(Path,sys.argv[1:3])
    for name,src,sub,op in [('initial','cached65','base','rotate_enc_key'),
                            ('main','extra65','account','rotate_enc_key'),
                            ('append','extra65','account','append_inbox')]:
        review(name,s/src/'managed/zkir/verify.zkir.gz',
               w/sub/'managed/zkir'/(op+'_with_mldsa65.zkir'),w/(name+'.zkir'))
