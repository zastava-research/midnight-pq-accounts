"""Repeat the shell-only ablation and isolate exactly the shared opening inputs."""
import hashlib
import json
from pathlib import Path
import subprocess as sp
import sys
import tempfile

if not __debug__:
    sys.exit('Run with assertions enabled')
HERE = Path(__file__).resolve().parent
LAB, WORK, POS, NEG = [Path(p).resolve() for p in sys.argv[1:]]
LOWER = HERE.parents[1] / 'bytepass/lower.py'
IR = WORK / 'managed/zkir'
ROTATE = IR / 'rotate_enc_key_with_mldsa65.zkir'
ACTIVATE = IR / 'activate_initial_device_with_mldsa65.zkir'
APPEND = IR / 'append_inbox_with_mldsa65.zkir'


def h(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check(ir, paths):
    records = sp.check_output([LAB, 'check', ir, *paths], text=True).splitlines()
    assert len(records) == len(paths) and all(v.startswith('ok,') for v in records)
    return records


def model(ir, k, paths):
    fields = sp.check_output([LAB, 'size', ir, str(k)], text=True).strip().split(',')
    assert fields[0] == 'size' and int(fields[1]) == k
    names = ['k', 'assigned', 'lookup', 'unusable', 'instructions']
    row = dict(zip(names, map(int, fields[2:7]), strict=True))
    row['ir'] = h(ir)
    row['checks'] = check(ir, paths)
    return row


with tempfile.TemporaryDirectory() as work:
    work = Path(work)
    dest = work / 'lower.zkir'
    events = json.loads(sp.check_output([sys.executable, '-IB', LOWER, ROTATE, dest]))
    rotations = [POS / name for name in ('a-1.bin', 'a-2.bin', 'b-1.bin', 'b-2.bin')]
    data = {
        'activation': model(ACTIVATE, 20, [POS/'a-activate.bin', POS/'b-activate.bin']),
        'rotate_shell': model(ROTATE, 17, rotations),
        'lowered_shell': model(dest, 17, rotations),
        'append_shell': model(APPEND, 17, [POS/'a-3.bin', POS/'b-3.bin']),
        'lowering': events,
    }
    # The unlinked shell accepts these examples. Their rejection after
    # composition tests the verifier contribution in isolation.
    cases = ['bad-signature', 'bad-opening', 'other-opening', 'other-request']
    data['verifier_only'] = dict(zip(cases, check(ROTATE, [NEG/(n+'.bin') for n in cases]), strict=True))
    # Export public instances using the VM preprocessor, without proving.
    instances = {}
    for preimage in (POS/'a-1.bin', NEG/'bad-opening.bin', NEG/'other-opening.bin'):
        file = work / (preimage.stem + '.pi')
        sp.run([LAB.parent/'paired-lab', 'instance', ROTATE, preimage, file],
               check=True, stdout=sp.PIPE)
        instances[preimage.stem] = h(file)
    assert len(set(instances.values())) == 1
    data['same_public_instance_sha256'] = instances
    print(json.dumps(data, indent=2))
