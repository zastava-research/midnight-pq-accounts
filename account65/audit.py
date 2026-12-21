"""Audit model and proof records. Optional independent verification and PI reconstruction."""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
def sha(f):
    return hashlib.sha256(f.read_bytes()).hexdigest()

def one(text, pattern):
    item, = re.findall(pattern, text, re.M)
    return item

def read(name):
    with (ROOT/name).open() as f:
        return list(csv.DictReader(f))

def exposed_model():
    values = (ROOT/'alternative/results/account.log').read_text().strip().split(',')
    ir, = [r for r in read('alternative/results/manifest.csv') if r['operation']=='rotation']
    pi, = [r for r in read('alternative/results/checks.csv') if r['case']=='plain-1.pi']
    return dict(trial_k=values[1], returned_k=values[2], assigned=values[3], lookup=values[4],
                unusable=values[5], ir_sha256=ir['sha256'], instance_sha256=pi['sha256'])

def verify(d, lab, work, alt, name, model):
    for line in (d/'receipt.sha256').read_text().splitlines():
        digest, filename = line.split()
        assert sha(d/filename) == digest
    pre, program = [(d/f).read_text().split() for f in ('preimage.sha256','ir.sha256')]
    assert pre[1] == name+'.bin' and program[0] == model['ir_sha256']
    if name == 'plain-1':
        item, = [r for r in read('alternative/results/checks.csv') if r['case']==name]
        assert item['sha256']==pre[0] and item['result']=='accepted'
    elif not name.startswith('apple-'):
        record, = [r for r in read('logs/linked.csv') if r['trace']==name]
        assert (record['preimage_sha256'], record['result']) == (pre[0], 'accepted')
    proof = (d/'prove.log').read_text()
    k,setup,total,pv,vk,pk = one(proof,r'^setup,(\d+),([\d.]+),([\d.]+),(\d+),(\d+),(\d+),[\d.]+$')
    assert model['trial_k']==model['returned_k']==k
    assert (d/'params').stat().st_size==int(pv) and (d/'vk').stat().st_size==int(vk)
    vk_ms = one(proof, r'^phase,pk,vk_ms=([\d.]+)$')
    pk_ms = one(proof, r'^phase,pk.done,pk_ms=([\d.]+)$')
    assert abs(float(total)-float(vk_ms)-float(pk_ms)) < 0.01
    check,prove,proof_bytes,pi_bytes = one(proof,rf'^prove,{name},([\d.]+),([\d.]+),(\d+),(\d+)$')
    assert (d/(name+'.proof')).stat().st_size==int(proof_bytes)
    pi=d/(name+'.pi')
    assert pi.stat().st_size==int(pi_bytes) and pi.read_bytes()==(d/'expected.pi').read_bytes()
    assert pi.read_bytes()[:32]==bytes(32)
    if name=='a-2':
        assert sha(pi)=='5718fc6f1dc5fb11409eddc34ed6f679c41f68aa70ab513f83f902fb4c53802c'
    else:
        assert sha(pi)==model['instance_sha256']
    re_verify=rf'^verify,{name},([\d.]+),3$'
    ms=one((d/'verify.log').read_text(),re_verify)
    mac=one((d/'mac.verify').read_text(),re_verify)
    if lab:
        fresh=sp.check_output([lab,'verify',name],cwd=d,text=True)
        one(fresh,re_verify)
    if (work and name!='plain-1') or (alt and name=='plain-1'):
        if name=='plain-1':
            base=alt/'account/managed/zkir'
            path=alt/'plain'/pre[1]
        elif name.startswith('apple-'):
            base=work/'apple'
            path=base/pre[1]
        else:
            base=work
            path=work/'preimages'/pre[1]
        assert sha(base/program[1])==program[0] and sha(path)==pre[0]
        with tempfile.TemporaryDirectory() as tmp:
            dst=Path(tmp)/'expected.pi'
            sp.run([lab.parent/'paired-lab','instance',base/program[1],path,dst],
                   check=True,env=dict(os.environ,W8_BACKEND="original"))
            assert pi.read_bytes()==dst.read_bytes()
    stats = dict(x.split('=') for x in (d/'prover.txt').read_text().split())
    assert stats['exit']=='0' and (d/'verifier.txt').read_text().strip().endswith('exit=0')
    return [d.name,name,k,model['assigned'],model['lookup'],model['unusable'],setup,vk_ms,pk_ms,check,prove,
            ms,mac,stats['maxrss_KiB'],pk,vk,proof_bytes,pi_bytes,stats['wall_s'],stats['major_faults']]

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lab', type=Path)
    parser.add_argument('--work',type=Path)
    parser.add_argument('--alternative',type=Path)
    parser.add_argument('--emit', action='store_true',help='write CSV to stdout instead of comparing it')
    args=parser.parse_args()
    if not __debug__ or ((args.work or args.alternative) and not args.lab):
        parser.error('use ordinary Python with assertions and provide --lab with --work')
    # These are VM input checks. Cryptographic replay is performed by --lab below.
    traces=read('logs/linked.csv')
    valid={f'{dev}-{call}' for dev in 'ab' for call in ('activate','1','2','3')}
    invalid={'bad-message','bad-opening','bad-signature','bad-target','other-approval',
             'other-key','other-opening','other-request','stale-signature','unknown-device'}
    assert len(traces)==len(valid)+len(invalid)
    assert {r['trace'] for r in traces if r['result']=='accepted'}==valid
    assert {r['trace'] for r in traces if r['result']=='rejected' and r['program']=='main.bzkir'}==invalid
    models=read('logs/matrix.csv')
    rebuilt=read('logs/rebuilt-matrix.csv')
    assert len(models)==len(rebuilt)==16
    for old,new in zip(models,rebuilt):
        assert old.keys()==new.keys() and float(new['model_ms'])>0
        assert all(old[k]==new[k] for k in old if k!='model_ms')
    for r in models:
        margin=(1<<int(r['trial_k']))-int(r['unusable'])-max(int(r['assigned']),int(r['lookup']))
        assert margin==int(r['headroom']) and (margin>=0)==(r['trial_k']==r['returned_k'])
    rotations=[r for r in models if r['relation']=='rotate']
    assert len({r['instance_sha256'] for r in rotations})==1
    assert {r['arm'] for r in rotations}=={'base','bytes','base+lower','bytes+lower'}
    states=json.loads((ROOT/'data/states.json').read_bytes())
    for label in 'ab':
        seq=[s for s in states if s['id'].startswith(label+'-')]
        assert [int(s['round']) for s in seq]==[1,2,3,4]
        assert [int(s['device_nonce']) for s in seq]==[0,1,2,3]
        assert [int(s['view_revision']) for s in seq]==[0,2,3,3]
        assert len({s['device_entry'] for s in seq})==4
        assert seq[2]['enc_key']==seq[3]['enc_key'] and seq[3]['inbox_count']=='1'
    records=[['trial','case','k','assigned','lookup','unusable','params_ms','vk_ms','pk_ms','check_ms',
              'prove_ms','verify_linux_ms','verify_mac_ms','rss_KiB','pk_bytes','vk_bytes','proof_bytes',
              'instance_bytes','wall_s','major_faults']]
    cases=[('activation','a-activate','activate','account','0'),
           ('primary','a-1','rotate','bytes','0'),
           ('apple','apple-verify','verify','base','0'),
           ('second','a-2','rotate','bytes','0'),
           ('inbox','a-3','append','bytes','1'),
           ('exposed','plain-1','rotate','public','0')]
    runners={}
    for trial,name,relation,arm,polarity in cases:
        d=ROOT/'receipts'/trial
        assert d.is_dir()
        if arm=='public':
            model=exposed_model()
        else:
            model, = [r for r in models if (r['relation'],r['arm'],r['polarity'])==(relation,arm,polarity)]
        # Match the Linux log to the selected cost-model variant. The replay host
        # can use another architecture, so its executable digest need not match.
        runner='logic' if polarity=='1' else 'low'
        report=(d/'environment.txt').read_text().splitlines()
        assert f"runner={runner} k={model['trial_k']} rayon=3 tokio=1" in report
        stamps=[line.split() for line in (d/'runner.sha256').read_text().splitlines()]
        assert [exe for _,exe in stamps]==['lab',runner]
        for digest,exe in stamps:
            assert re.fullmatch('[0-9a-f]{64}',digest) and runners.setdefault(exe,digest)==digest
        records.append(verify(d, args.lab and args.lab.resolve(), args.work and args.work.resolve(), args.alternative and args.alternative.resolve(), name, model))
    if args.emit:
        csv.writer(sys.stdout,lineterminator='\n').writerows(records)
    else:
        with (ROOT/'logs/proofs.csv').open() as f:
            assert list(csv.reader(f))==records
        print(len(records)-1,'receipts matched, verifier replay',bool(args.lab),'reconstructed account PI',bool(args.work),'public variant PI',bool(args.alternative))

if __name__=='__main__':
    main()
