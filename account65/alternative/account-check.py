"""Replay v3 operations in the native evaluator and extract the public statement."""
from pathlib import Path
import csv
import hashlib
import re
import subprocess as sp
import sys

assert __debug__
trial, valid, plain, negative, lab, paired = (Path(p).resolve() for p in sys.argv[1:])
activation = trial / 'activate_initial_device_with_mldsa65.bzkir'
rotation = trial / 'combined.bzkir'
tests = [
    (activation, [valid/'a-activate.bin', valid/'b-activate.bin', plain/'plain-activate.bin']),
    (rotation, sorted(valid.glob('[ab]-[12].bin')) + [plain/'plain-1.bin']),
]
writer = csv.writer(sys.stdout, lineterminator='\n')
writer.writerow(['operation', 'case', 'bytes', 'sha256', 'result', 'detail'])
for ir, calls in tests:
    op = 'activate' if ir == activation else 'rotate'
    assert len(calls) == (3 if ir == activation else 5)
    results = sp.check_output([lab, 'check', ir, *calls], text=True).splitlines()
    assert len(results) == len(calls) and all(line.startswith('ok,') for line in results)
    for path, result in zip(calls, results):
        data = path.read_bytes()
        writer.writerow([op, path.stem, len(data), hashlib.sha256(data).hexdigest(),
                         'accepted', result])
    # Deterministic byte counts for the PI, separate from the preimage length.
    for path in (calls[0], calls[-1]):
        instance = path.with_suffix('.pi')
        sp.run([paired, 'instance', ir, path, instance], check=True)
        data = instance.read_bytes()
        assert len(data) % 32 == 0
        writer.writerow([op, path.stem + '.pi', len(data), hashlib.sha256(data).hexdigest(),
                         'instance', str(len(data)//32) + ' fields'])
bad = sorted(negative.glob('*.bin'))
assert {'other-opening','bad-opening','bad-signature','bad-message'} <= {p.stem for p in bad}
for path in bad:
    run = sp.run([lab, 'check', rotation, path], capture_output=True, text=True)
    assert run.returncode != 0
    detail, = (line.split('value: ',1)[1] for line in run.stderr.splitlines() if 'value: ' in line)
    if path.stem == 'unknown-device':
        assert detail.startswith('Public transcript input mismatch')
    else:
        assert re.search(r'assert|constraint|bound failed|equality', detail, re.I), detail
    data = path.read_bytes()
    writer.writerow(['rotate', path.stem, len(data), hashlib.sha256(data).hexdigest(),
                     'rejected', detail])
