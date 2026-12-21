"""Replay the SHA-2 layout comparison on the seven-layer Passport SLH-DSA-192s fixture."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import os
import subprocess as sp
import sys

here = Path(__file__).resolve().parent
name = 'SLH-DSA-SHA2-192s'
pin = '4ff58c89b4fd4ce857988f12cf83423e02f5b30a'
assert __debug__
records = json.loads((here/'slh.json').read_text())
ref = records['check']
raw, shared = records['native'], records['controls']
assert raw['sha']==shared['sha']==ref['sha']==ref['reference']['ir_sha256']
assert raw['alpha']==shared['alpha']==ref['alpha']
assert raw['rows']==ref['reference']['rows']==23449894
assert raw['k']==25 and shared['k']==24 and shared['rows']==13438350
assert raw['repeated']==shared['repeated']==5371
assert raw['rows']-shared['rows']==5371*1864
assert ref['runtime']['binary_ir']=={'valid':'accepted','changed WOTS':'rejected'}
assert all(v==('accepted' if k=='valid' else 'rejected') for k,v in ref['runtime']['contract'].items())
archive=here.parent/'experiments/slh'
proof_input=json.loads((archive/'input.json').read_text())
assert proof_input['ir']==ref['sha'] and proof_input['evaluator']==ref['runtime']
assert proof_input['fixture']==ref['fixture_sha'] and proof_input['binary']==ref['binary_sha']
for field,file in [('binary','B.bzkir'),('preimage','slh.bin'),('instance','shared.pi'),('instance','original.pi')]:
    assert sha256((archive/file).read_bytes()).hexdigest()==proof_input[field]
assert (archive/'check.log').read_text().strip()==proof_input['checks']['original']==proof_input['checks']['shared']=='ok,678,12'
assert (archive/'inputs.sha256').read_text().splitlines()==[
    sha256((archive/name).read_bytes()).hexdigest()+'  '+name for name in ['B.bzkir','slh.bin','shared.pi','original.pi']]
assert proof_input['instance_bytes']==(archive/'shared.pi').stat().st_size==1312
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--rebuild',type=Path,help='new scratch directory')
p.add_argument('--inputs-only', action='store_true')
p.add_argument('--measure',type=Path,help='measure the previously generated IR')
args=p.parse_args()
assert not (args.rebuild and args.measure)
if args.rebuild:
    d=args.rebuild.resolve()
    d.mkdir()
    passport, tools, donors, bins = (Path(os.environ[k]).resolve() for k in ('PASSPORT','TOOLS','DONORS','BINS'))
    assert sp.check_output(['git','-C',passport,'rev-parse','HEAD'],text=True).strip()==pin
    sources=sp.check_output(['git','-C',passport,'archive',pin,'experiments/pq-signatures'])
    sp.run(['tar','xf','-','-C',d],input=sources,check=True)
    for sub in ('wide-signatures','ml-dsa'):
        (d/'experiments'/sub).symlink_to(donors/'experiments'/sub,target_is_directory=True)
    sys.path.insert(0,str(d/'experiments/pq-signatures'))
    from benchmark import PROFILES,Verifier,prepare,fixture
    from slicing import optimise
    work=d/'program'
    work.mkdir()
    profile=PROFILES[name]
    prepare(work,profile,fixture(name))
    (work/'verify.compact').write_text(Verifier(profile).build())
    assert sha256((work/'verify.compact').read_bytes()).hexdigest()==ref['source_sha']
    sp.run([tools/'compactc','--skip-zk','verify.compact','managed'],cwd=work,check=True)
    ir=work/'managed/zkir/verify.zkir'
    optimise(ir,24)
    assert sha256(ir.read_bytes()).hexdigest()==raw['sha']
if args.measure or (args.rebuild and not args.inputs_only):
    d=(args.measure or args.rebuild).resolve()
    bins=Path(os.environ['BINS']).resolve()
    ir=d/'program/managed/zkir/verify.zkir'
    assert sha256(ir.read_bytes()).hexdigest()==raw['sha']
    with (d/'models.csv').open('x') as out:
        print('arm,k,assigned,lookup,reserved,instructions,model_ms',file=out)
        for side,expected in [('original',raw),('shared',shared)]:
            k=str(expected['k'])
            result=sp.check_output([bins/'low','size',ir,k],env=dict(os.environ,W8_BACKEND=side),text=True)
            data=result.strip().split(',')
            assert data[:3]==['size',k,k]
            assert list(map(int,data[2:7]))==expected['samples'][k][:5]
            print(','.join([side]+data[2:]),file=out,flush=True)
    print((d/'models.csv').read_text(),end='')
print('Archived SLH-DSA-SHA2-192s layout, 23,449,894 to 13,438,350 rows (-42.69%).')
