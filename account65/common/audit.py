"""Recheck one common-VK run, including rejection of the crossed public instances."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess as sp
import tempfile

ROOT = Path(__file__).resolve().parents[1]
NAMES = ['a-1','a-2']


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fields(path):
    return dict(p.split('=',1) for p in path.read_text().split())


def inventory(path):
    lines = [line.split() for line in path.read_text().splitlines()]
    result = {name: sha for sha, name in lines}
    assert len(result)==len(lines) and all(re.fullmatch('[a-f0-9]{64}',s) for s in result.values())
    return result


def cryptographic_replay(d, lab):
    raw = sp.check_output([lab,'verify',*NAMES],cwd=d,text=True)
    for name in NAMES:
        assert re.search(rf'^verify,{name},[\d.]+,3$',raw,re.M)
    # First verify both files intact above. A crash or I/O error is not a rejection.
    with tempfile.TemporaryDirectory() as temp:
        for f in ('params','vk'):
            shutil.copyfile(d/f,Path(temp)/f)
        for i,name in enumerate(NAMES):
            shutil.copyfile(d/(name+'.proof'), Path(temp)/'swap.proof')
            shutil.copyfile(d/(NAMES[1-i]+'.pi'),Path(temp)/'swap.pi')
            p=sp.run([lab,'verify','swap'],cwd=temp,capture_output=True,text=True)
            assert p.returncode==101 and re.search(r'on an \x60Err\x60 value: Opening\b',p.stderr),p.stderr
    return raw


def check(d, lab):
    files=inventory(d/'receipt.sha256')
    assert set(files)=={'params','vk','a-1.proof','a-2.proof','a-1.pi','a-2.pi'}
    for name,expected in files.items():
        assert digest(d/name)==expected
    for ext in ('.pi','.proof'):
        assert files['a-1'+ext]!=files['a-2'+ext]
    programs=inventory(d/'inputs.sha256')
    assert set(programs)=={'main.bzkir','preimages/a-1.bin','preimages/a-2.bin'}
    assert set(inventory(d/'binaries.sha256'))=={'lab','common-prover'}
    assert (d/'check.log').read_text().splitlines()==['ok,116,80']*2
    env=(d/'environment.txt').read_text().splitlines()
    assert env[2]=='runner=common-prover k=21 rayon=3 tokio=1 arenas=2'
    states={item['id']:item for item in json.loads((ROOT/'data/states.json').read_text())}
    intents={item['id']:item for item in json.loads((ROOT/'data/intents.json').read_text())}
    signed={item['id']:item for item in json.loads((ROOT/'data/signed.json').read_text())}
    assert signed['a-1']['signature']!=signed['a-2']['signature']
    assert intents['a-1']['challenge']!=intents['a-2']['challenge']
    assert all(intents['a-1'][k]==intents['a-2'][k] for k in (
        'label','network','address','device_id','device_epoch','operation','credential'))
    # The committed preimages are exactly the inputs of the separately keyed controls.
    previous=states['a-activate']
    for name,control in zip(NAMES,['primary','second'],strict=True):
        base=ROOT/'receipts'/control
        assert programs['main.bzkir']==inventory(base/'ir.sha256')['main.bzkir']
        assert programs['preimages/'+name+'.bin']==inventory(base/'preimage.sha256')[name+'.bin']==states[name]['sha256']
        assert (d/(name+'.pi')).read_bytes()==(base/'expected.pi').read_bytes()
        assert (d/'vk').read_bytes()!=(base/'vk').read_bytes()
        intent=intents[name]
        assert intent['challenge']==signed[name]['challenge']
        assert int(previous['device_nonce'])==intent['nonce']==intent['use_counter']
        assert int(previous['round'])==intent['round'] and int(previous['view_revision'])==intent['view_revision']
        assert states[name]['enc_key']==intent['payload']!=previous['enc_key']
        assert int(states[name]['device_nonce'])==intent['nonce']+1
        assert int(states[name]['view_revision'])==int(states[name]['round'])==intent['round']+1
        previous=states[name]
    log=(d/'prove.log').read_text()
    common,=re.findall(r'^common,21,([\d.]+),([\d.]+),(\d+),(\d+)$',log,re.M)
    setup,vk,params_bytes,vk_bytes=common
    assert (d/'params').stat().st_size==int(params_bytes) and (d/'vk').stat().st_size==int(vk_bytes)
    keys=re.findall(r'^key,([\d.]+),(\d+)$',log,re.M)
    proofs=re.findall(r'^prove,(a-[12]),([\d.]+),([\d.]+),(\d+),(\d+)$',log,re.M)
    verified=re.findall(r'^verify,(a-[12]),([\d.]+),3$',(d/'verify.log').read_text(),re.M)
    assert [r[0] for r in proofs]==[r[0] for r in verified]==NAMES and len(keys)==2
    assert [x for x in log.splitlines() if x.startswith('layout,')]==[
        'layout,n=2097152,fixed=16,selectors=18,advice=8,lookup=6,ext=8388608']*2
    assert [r.split(',')[0] for r in log.splitlines() if not r.startswith('phase,')]==[
        'common','layout','key','prove','layout','key','prove']
    stats=fields(d/'prover.txt')
    assert stats['exit']==fields(d/'verifier.txt')['exit']=='0'
    report={'k':21,'parameters_ms':float(setup),'vk_ms':float(vk),'vk_bytes':int(vk_bytes),
            'vk_sha256':files['vk'],'parameters_sha256':files['params'],
            'peak_KiB':int(stats['maxrss_KiB']),'wall_s':float(stats['wall_s']),'requests':[]}
    for key,proof,verify in zip(keys,proofs,verified,strict=True):
        name,check_ms,prove_ms,n,m=proof
        assert (d/(name+'.proof')).stat().st_size==int(n)
        assert (d/(name+'.pi')).stat().st_size==int(m)
        report['requests'].append(dict(name=name,pk_ms=float(key[0]),pk_bytes=int(key[1]),
            check_ms=float(check_ms),prove_ms=float(prove_ms),proof_bytes=int(n),instance_bytes=int(m),
            verify_ms=float(verify[1])))
    assert report['wall_s']+0.02 >= (float(setup)+float(vk)+sum(
        r['pk_ms']+r['check_ms']+r['prove_ms'] for r in report['requests']))/1000
    if lab:
        cryptographic_replay(d,lab)
    return report


if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('folder',type=Path)
    ap.add_argument('--lab',type=Path)
    args=ap.parse_args()
    if not __debug__:
        ap.error('assertions must be enabled')
    print(json.dumps(check(args.folder.resolve(),args.lab and args.lab.resolve()),indent=2))
