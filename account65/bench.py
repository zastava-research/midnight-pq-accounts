"""Regression checks for a linked Passport account on a fixed set of signed requests."""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess as sp
import tempfile

ROOT = Path(__file__).resolve().parent
PROGRAMS = {'rotate': ('main', 'a-1', 'primary'), 'append': ('append', 'a-3', 'inbox')}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def records(name):
    with (ROOT / 'logs' / name).open() as f:
        return list(csv.DictReader(f))


def traces(op):
    name = PROGRAMS[op][0] + '.bzkir'
    return {r['trace']: r for r in records('linked.csv') if r['program'] == name}


def reference(op, logic):
    row, = [r for r in records('matrix.csv') if
            (r['relation'], r['arm'], r['polarity'], r['trial_k']) ==
            (op, 'bytes', str(int(logic)), '21')]
    return row


def receipt(folder, name, model, lab):
    """Only attach time/RSS after checking the exact workload and rerunning verification."""
    for f, key in [('ir', 'ir_sha256'), ('preimage', 'preimage_sha256')]:
        require((folder / (f + '.sha256')).read_text().split()[0] == model[key], f + ' mismatch')
    pi = folder / (name + '.pi')
    require(sha(pi) == model['instance_sha256'] == sha(folder/'expected.pi'), 'instance mismatch')
    setup, = re.findall(r'^setup,(\d+),', (folder/'prove.log').read_text(), re.M)
    require(int(setup) == model['returned_k'] == 21, 'unexpected proof domain')
    times, = re.findall(rf'^prove,{re.escape(name)},[\d.]+,([\d.]+),(\d+),(\d+)$',
                        (folder/'prove.log').read_text(), re.M)
    require((folder/(name+'.proof')).stat().st_size == int(times[1])
            and pi.stat().st_size == int(times[2]), 'size mismatch')
    env = (folder/'environment.txt').read_text().splitlines()
    runner = model['engine']
    require(env[2] == f'runner={runner} k=21 rayon=3 tokio=1', 'runner mismatch')
    stats = dict(x.split('=') for x in (folder/'prover.txt').read_text().split())
    require(stats['exit'] == '0', 'unsuccessful run')
    result = sp.check_output([lab, 'verify', name], cwd=folder, text=True)
    require(re.fullmatch(rf'verify,{re.escape(name)},[\d.]+,3\s*', result), 'unverified proof')
    return dict(prove_ms=float(times[0]), peak_KiB=int(stats['maxrss_KiB']),
                proof_bytes=int(times[1]), environment=env, public_controls_rejected=3)


def probe(work, bins, op, candidate, logic, proof):
    stem, name, _ = PROGRAMS[op]
    ir = candidate or work/(stem+'.bzkir')
    ref = reference(op, logic)
    engine = 'logic' if logic else 'low'
    lab = bins/'lab'
    env = dict(os.environ, W8_BACKEND='original', RAYON_NUM_THREADS='3', TOKIO_WORKER_THREADS='1')
    size = sp.check_output([bins/'logic' if logic else lab, 'size', ir, '21'],
                           env=env, text=True).strip().split(',')
    require(size[:2] == ['size', '21'], 'unexpected model response')
    keys = ('returned_k', 'assigned', 'lookup', 'unusable')
    result = dict(zip(keys, map(int, size[2:6]), strict=True))
    result['headroom'] = 2**21 - max(result['assigned'], result['lookup']) - result['unusable']
    result['delta_vs_archived'] = {k: result[k]-int(ref[k]) for k in (*keys, 'headroom')}
    cases = traces(op)
    pre = work/'preimages'/(name+'.bin')
    with tempfile.TemporaryDirectory() as tmp:
        pi = Path(tmp)/'instance'
        sp.run([bins/'low', 'instance', ir, pre, pi], env=env, check=True)
        require(sha(pi) == ref['instance_sha256'], 'public statement changed')
        result.update(operation=op, engine=engine, ir_sha256=sha(ir), instance_sha256=sha(pi),
                      preimage_sha256=sha(pre), cases={})
    # All positive calls, not just the first one, must preserve their public fields.
    result['instances'] = {name: result['instance_sha256']}
    with tempfile.TemporaryDirectory() as tmp:
        for trace,row in cases.items():
            if row['result']!='accepted' or trace==name:
                continue
            fixture=work/'preimages'/(trace+'.bin')
            for program,tag in [(work/(stem+'.bzkir'),'reference'),(ir,'candidate')]:
                sp.run([bins/'low','instance',program,fixture,Path(tmp)/tag],env=env,check=True)
            require(sha(Path(tmp)/'reference')==sha(Path(tmp)/'candidate'), 'instance changed: '+trace)
            result['instances'][trace]=sha(Path(tmp)/'candidate')
    for trace, row in cases.items():
        valid = row['result'] == 'accepted'
        f = work/('preimages' if valid else 'account/negative')/(trace+'.bin')
        require(sha(f) == row['preimage_sha256'], f'fixture changed: {trace}')
        p = sp.run([lab,'check',ir,f],env=env,text=True,capture_output=True)
        if p.returncode == 0 and re.fullmatch(r'ok,\d+,\d+\s*', p.stdout):
            actual = 'accepted'
        else:
            error = re.search(r'on an \x60Err\x60 value: ([^\n]+)',p.stderr)
            require(p.returncode == 101 and error and re.search(
                'constraint|assert|equal|range|compar|less than|boolean|public transcript input mismatch',
                error[1], re.I), 'unclassified VM error: ' + trace + ' ' + p.stderr[-240:])
            actual = 'rejected'
        result['cases'][trace] = actual
    require(len(cases) == (14 if op == 'rotate' else 2), 'incomplete controls')
    failures = [t for t in cases if result['cases'][t] != cases[t]['result']]
    result['unexpected'] = failures
    if proof and not failures:
        result['proof'] = receipt(proof, name, result, lab)
    return result


def compare(before, after):
    for k in ('operation', 'preimage_sha256', 'instance_sha256', 'instances'):
        require(before[k] == after[k], 'different workloads: ' + k)
    expected={t for t,r in traces(before['operation']).items() if r['result']=='accepted'}
    require(set(before['instances'])==expected, 'wrong number of public instances')
    require(not before['unexpected'] and not after['unexpected'], 'unexpected VM outcomes')
    require(before['cases'] == after['cases'] ==
            {t:r['result'] for t,r in traces(before['operation']).items()}, 'case mismatch')
    delta = {k:after[k]-before[k] for k in ('assigned','lookup','unusable','returned_k','headroom')}
    if 'proof' in before and 'proof' in after:
        a,b = before['proof'],after['proof']
        # Never turn an absent timing into a zero or compare across unlike hosts.
        def context(env):
            return [x for x in env[1:] if not x.startswith('MemAvailable:')]
        require(context(a['environment']) == context(b['environment']), 'different host or runner')
        delta['single_run_only'] = {k:b[k]-a[k] for k in ('prove_ms','peak_KiB','proof_bytes')}
    return delta


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest='command',required=True)
    diff = subs.add_parser('diff')
    diff.add_argument('paths',type=Path,nargs=2)
    run = subs.add_parser('run')
    run.add_argument('work',type=Path)
    run.add_argument('bins',type=Path)
    run.add_argument('operation',choices=PROGRAMS)
    run.add_argument('--ir',type=Path,help='linked binary IR compatible with the recorded witness ABI')
    run.add_argument('--logic',action='store_true',help='model the polarity build')
    run.add_argument('--receipt',type=Path,help='optional prove.sh output for the first fixture')
    args = parser.parse_args()
    if args.command == 'diff':
        out = compare(*(json.loads(path.read_text()) for path in args.paths))
    else:
        out = probe(args.work.resolve(),args.bins.resolve(),args.operation,args.ir,args.logic,args.receipt)
    print(json.dumps(out,sort_keys=True,indent=2))
    if out.get('unexpected'):
        raise SystemExit(1)


if __name__ == '__main__':
    main()
