"""Cross-check recorded calls against adjacent state snapshots. No VM execution."""
import json
from pathlib import Path

root = Path(__file__).resolve().parents[1] / 'account65/data'
def rows(name):
    return json.loads((root/(name+'.json')).read_text())

assert __debug__
states = {s['id']:s for s in rows('states')}
requests = {r['id']:r for r in rows('intents')}
signatures = {r['id']:r for r in rows('signed')}
assert len(states)==8 and len(requests)==len(signatures)==6
for label in 'ab':
    prev = states[label+'-activate']
    first = requests[label+'-1']
    for i in range(1,4):
        name = f'{label}-{i}'
        current, req = states[name], requests[name]
        assert req['challenge']==signatures[name]['challenge']
        assert all(req[k]==first[k] for k in ('credential','device_id','device_epoch','network','address'))
        assert int(req['nonce'])==int(prev['device_nonce'])==i-1
        assert int(req['use_counter'])==i-1
        assert int(current['device_nonce'])==i
        assert current['device_entry']!=prev['device_entry']
        assert int(req['round'])==int(prev['round'])==i
        assert int(req['view_revision'])==int(prev['view_revision'])
        assert req['operation']==current['operation']
        assert int(current['round'])==i+1
        if i<3:
            assert current['enc_key']==req['payload']!=prev['enc_key']
            assert int(current['view_revision'])==int(current['round'])==i+1
        else:
            assert all(current[k]==prev[k] for k in ('enc_key','view_revision'))
            assert int(current['inbox_count'])==int(prev['inbox_count'])+1
        prev=current
assert all(r['result']=='rejected' for r in rows('controls')) and len(rows('controls'))>0
print('Recorded transitions matched two activations, four rotations and two appends.')
