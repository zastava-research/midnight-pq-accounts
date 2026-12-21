"""Render the measured matrix or a candidate snapshot without attributing old timings to new IR."""
import csv
import json
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]/'account65'
path = Path(sys.argv[1]) if len(sys.argv)>1 else root/'logs/matrix.csv'
if path.suffix=='.json':
    r=json.loads(path.read_text())
    p=r.get('proof',{})
    print('| Operation | Assigned | Change | Lookup | Model k | k21 margin | Proof B | Prove ms | Peak KiB |')
    print('|---|---:|---:|---:|---:|---:|---:|---:|---:|')
    print('|',r['operation'],'|',r['assigned'],'|',r['delta_vs_archived']['assigned'],'|',r['lookup'],
          '|',r['returned_k'],'|',r['headroom'],'|',p.get('proof_bytes','—'),'|',
          p.get('prove_ms','—'),'|',p.get('peak_KiB','—'),'|')
    print('\nVM cases checked', len(r['cases']), '· Unexpected', len(r['unexpected']))
    sys.exit(bool(r['unexpected']))

def read(p):
    with p.open() as f:
        return list(csv.DictReader(f))

def key(r):
    return tuple(r[k] for k in ('relation','arm','polarity','trial_k'))

ref={key(r):r for r in read(root/'logs/matrix.csv')}
rows=read(path)
if len(rows)!=len(ref) or set(map(key,rows))!=set(ref):
    raise ValueError('missing or duplicate benchmark rows')
print('| Operation | Decoder / account pass | Polarity | Assigned | Δ vs archived | Lookup | Reserved | Model k | Margin at requested k |')
print('|---|---|---|---:|---:|---:|---:|---:|---:|')
for r in rows:
    a=ref[key(r)]
    if r['instance_sha256'] != a['instance_sha256']:
        raise ValueError('public instance changed')
    if r['trial_k']=='22':
        continue
    room=(1<<int(r['trial_k']))-int(r['unusable'])-max(int(r['assigned']),int(r['lookup']))
    if room!=int(r['headroom']):
        raise ValueError('incorrect headroom')
    print('|',r['relation'],'|',r['arm'],'|',r['polarity'],'|',r['assigned'],'|',
          int(r['assigned'])-int(a['assigned']),'|',r['lookup'],'|',r['unusable'],'|',
          r['returned_k'],'|',room,'|')
print('\nRequested k is 21 for authorization and 20 for activation and certification. The CSV retains k=22 retries. The table contains layout estimates only.')
