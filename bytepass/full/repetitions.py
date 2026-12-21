"""Audit the order and summarize only the four fresh pairs. See collect.py for proof replay."""
import csv
from datetime import datetime
import hashlib
from pathlib import Path
import re
from statistics import median, stdev
import sys
ROOT = Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
from contrast import data, measurements, condition
assert __debug__

def order():
    for i in range(1,5):
        seq = ('original','shared') if i%2 else ('shared','original')
        yield from [f'r{i}-{mode}' for mode in seq]

def inspect():
    # Keep pilot binaries distinct. The entire repeat series runs on a single rebuild.
    files = {f:sha for sha,f in (s.split('  ') for s in (ROOT/'repeat.sha256').read_text().splitlines())}
    assert set(files) == {'lab','paired-lab','full/linux.sh','full/repeat.sh'}
    for name in ['full/linux.sh','full/repeat.sh']:
        assert hashlib.sha256((ROOT.parent/name).read_bytes()).hexdigest() == files[name]
    raw = (ROOT/'repeat.log').read_text()
    assert raw.endswith('repeat-ok\n')
    assert re.findall('^(?:start|done) (.+)$',raw,re.M) == [name for name in order() for _ in range(2)]
    meta = (ROOT/'repeat-meta.log').read_text().split('repeat-meta/')[1:]
    stamps = {part.splitlines()[0]:part.splitlines()[1:] for part in meta}
    assert len(stamps) == len(meta) == 16
    last = None
    affinity = set()
    for name in order():
        row = data[name]
        assert row['ir']=='B' and row['backend']==name.split('-')[1]
        assert (row['k'],row['backend']) in [('21','original'),('20','shared')]
        p = ROOT/'receipts'/name
        body = raw.split('start '+name+'\n')[1].split('done '+name+'\n')[0]
        for scan in ['prove.log','prover.txt','verify.log','verifier.txt']:
            assert (p/scan).read_text() in body
        for file in ['params','vk','w8.pi','w8.proof']:
            assert hashlib.sha256((p/file).read_bytes()).hexdigest()+'  '+file+'\n' in body
        assert (p/'mac.verify').read_text().strip().endswith(',3')
        config, results = measurements(name)
        assert config == condition, 'pilot and repeat host/instance differ'
        for stage in ['start','end']:
            lines = stamps[name+'.'+stage]
            stamp = datetime.strptime(lines[0],'%Y-%m-%dT%H:%M:%SZ')
            if last:
                assert stamp >= last
            if stage == 'end':
                elapsed = (stamp-last).total_seconds()
                assert elapsed + 1 >= results['prover_wall_s']
            last = stamp
            affinity.add(next(s for s in lines if s.startswith('Cpus_allowed_list:')))
        results['major_faults'] = int(re.search(r'major_faults=(\d+)',(p/'prover.txt').read_text())[1])
        for key in ('setup_ms','vk_ms','pk_ms','check_ms','verify_ms'):
            results[key] = float(row[key])
        yield name, results
    assert len(affinity)==1


def main():
    seen = dict(inspect())
    out = csv.writer(sys.stdout,lineterminator='\n')
    if sys.argv[1:] == ['pairs']:
        out.writerow(['pair','first','original_s','shared_s','saved_s','saved_percent','speedup','rss_original_B','rss_shared_B'])
        for i in range(1,5):
            a,b = [seen[f'r{i}-{m}'] for m in ['original','shared']]
            x,y = a['prove_s'],b['prove_s']
            out.writerow([i,list(seen)[(i-1)*2].split('-')[1],x,y,f'{x-y:.6f}',f'{100*(x-y)/x:.6f}',
                          f'{x/y:.6f}',a['maxrss_B'],b['maxrss_B']])
        return
    assert len(sys.argv)==1
    out.writerow(['metric','arm','n','median','min','max','sample_sd','cv_percent'])
    for key in next(iter(seen.values())):
        a,b = [[seen[f'r{i}-{m}'][key] for i in range(1,5)] for m in ['original','shared']]
        series = [('original',a),('shared',b)]
        if all(a) and key!='major_faults':
            series.append(('paired_drop_percent',[100*(x-y)/x for x,y in zip(a,b)]))
        for arm,values in series:
            avg = sum(values)/len(values)
            cv = f'{100*stdev(values)/avg:.4f}' if avg>0 and arm!='paired_drop_percent' else ''
            out.writerow([key,arm,len(values),*(f'{v:.6f}' for v in (median(values),min(values),max(values),stdev(values))),cv])


if __name__ == '__main__':
    main()
