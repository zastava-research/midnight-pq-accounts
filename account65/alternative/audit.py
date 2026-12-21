"""Check the evidence directory. Optionally compare a fresh replay with pinned results."""
from collections import Counter
import csv
import json
from pathlib import Path
import sys

assert __debug__
here = Path(__file__).resolve().parent
reference = here / 'results'
r = Path(sys.argv[1]) if len(sys.argv)>1 else reference
read = lambda file: json.loads((r/file).read_bytes())
rows = lambda file: list(csv.DictReader((r/file).read_text().splitlines()))
states = read('states.json')
expected = json.loads((here.parent/'data/states.json').read_bytes())
common = lambda x: {k:v for k,v in x.items() if k not in ('bytes','sha256')}
assert len(states)==8 and list(map(common,states))==list(map(common,expected))
plain = read('plain-states.json')
assert [(x['id'],x['round'],x['device_nonce'],x['view_revision']) for x in plain] == [
    ('plain-activate','1','0','0'),('plain-1','2','1','2')]
calls = {x['id']:x for x in states+plain}
controls = read('controls.json')+read('plain-controls.json')
assert len(controls)==54 and all(x['result']=='rejected' for x in controls)
checks = rows('checks.csv')
assert Counter((x['operation'],x['result']) for x in checks)=={
    ('activate','accepted'):3, ('rotate','accepted'):5, ('rotate','rejected'):10,
    ('activate','instance'):2, ('rotate','instance'):2}
for x in checks:
    if x['result']=='accepted':
        pre=calls[x['case']]
        assert pre['sha256']==x['sha256'] and pre['bytes']==int(x['bytes'])
    if x['result']=='instance':
        assert int(x['bytes'])=={'activate':61536,'rotate':64768}[x['operation']]
assert (r/'append-check.log').read_text().splitlines()==['ok,121,92']*2
assert Counter((layer,ok) for layer,case,ok in read('standalone.json')) == {
    ('JS',False):4, ('WASM',True):5, ('WASM',False):6}
for file in ('manifest.csv','states.json','controls.json','plain-states.json','plain-controls.json','standalone.json'):
    assert (r/file).read_bytes()==(reference/file).read_bytes(), file
# Rust failures may include version-specific debug descriptions. Reproduce the
# exact preimage, extracted public instance and outcome independently of wording.
stable = lambda line: {k:v for k,v in line.items() if k!='detail'}
assert list(map(stable,checks))==list(map(stable,csv.DictReader((reference/'checks.csv').read_text().splitlines())))
assert len(rows('manifest.csv'))==8
public_bytes={'activation':61536,'rotation':64768,'append':65408}
manifest=rows('manifest.csv')
assert [int(x['bytes']) for x in manifest if x['file']=='a-3.pi']==[public_bytes['append']]
private=list(csv.DictReader((reference/'private-instance.csv').read_text().splitlines()))
assert len(private)==3
matrix=list(csv.DictReader((here.parent/'logs/matrix.csv').read_text().splitlines()))
cached={}
for record in private:
    label=record['operation']
    relation={'activation':'activate','rotation':'rotate','append':'append'}[label]
    match,=[x for x in matrix if x['relation']==relation and x['polarity']=='0' and
            x['ir_sha256']==record['ir_sha256'] and x['trial_k']==('20' if label=='activation' else '21')]
    assert match['instance_sha256']==record['instance_sha256']
    assert public_bytes[label]-int(record['instance_bytes'])==(54976 if label=='activation' else 55104)
    cached['account' if label=='rotation' else label]=int(match['assigned'])
print('model,k,assigned,lookups,unusable,free_rows')
for name in ['cert','standalone','activation','account','append']:
    fn=name+'.log'
    line=(r/fn).read_text().strip().split(',')
    assert line[:-1]==(reference/fn).read_text().strip().split(',')[:-1]
    assert len(line)==8 and line[0]=='size' and float(line[7])>0
    trial,k,a,l,u,ops=map(int,line[1:7])
    assert trial==k and 2**(k-1)<max(a,l)+u<=2**k
    if name in cached:
        assert cached[name]-a==(7410 if name=='activation' else 7542)
    print(name,k,a,l,u,2**k-max(a,l)-u,sep=',')
print('Eight account snapshots match the common state fields. Replay checks passed.')
