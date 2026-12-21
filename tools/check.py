"""Offline release checks. Add --lab to invoke the Rust verifier in separate processes."""
import argparse
import csv
import json
from pathlib import Path
import subprocess as sp
import sys
import hashlib
import re

root = Path(__file__).resolve().parents[1]
a = root/'account65'
b = root/'bytepass/full'
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--lab',type=Path)
opts=parser.parse_args()
assert __debug__
lab=opts.lab.resolve() if opts.lab else None
py = [sys.executable,'-IB']

def run(*args, expected=None, cwd=root):
    result = sp.check_output(args,cwd=cwd)
    if expected:
        assert result==(cwd/expected).read_bytes(), expected
    else:
        print(result.decode().rstrip(),flush=True)

run(*py,'tools/verify_manifest.py')
run(*py,'tools/states.py')
run(*py,'tools/slh.py')
run(*py,'tools/footprint.py',expected='experiments/slh/footprint.json')
run(*py,'test_bench.py',cwd=a)
run('node','verify.mjs',cwd=a,expected='logs/software.log')
run(*py,'headroom.py',cwd=a,expected='headroom.svg')
run(*py,'results.py',cwd=a,expected='RESULTS.md')
run(*py,'tools/table.py',expected='docs/layout.md')
run(*py,'audit.py',*(['--lab',lab] if lab else []),cwd=a)
run(*py,'audit.py',*([lab] if lab else []),cwd=a/'optimization',expected='summary.csv')
run(*py,'audit.py',cwd=a/'alternative')
run('node','check-plain.mjs',cwd=a/'alternative')
run(*py,'repetitions.py','pairs',cwd=b,expected='pairs.csv')
run(*py,'repetitions.py',cwd=b,expected='statistics.csv')
# Verify the eight trials in the paired comparison, separate from the pilot.
with (b/'metrics.csv').open() as f:
    rows=[r for r in csv.DictReader(f) if re.fullmatch(r'r[1-4]-(original|shared)',r['run'])]
assert len(rows)==8
for r in rows:
    folder=b/'receipts'/r['run']
    pi=(folder/'w8.pi').read_bytes()
    assert hashlib.sha256(pi).hexdigest()=='43ae1550fdde1cf467d13cf83ee5f34730b30998d9022785fc92ee8debda5da2'
    assert pi==(folder/'B.pi').read_bytes()==(folder/'D.pi').read_bytes()
    ms, = re.findall(r'^prove,w8,[\d.]+,([\d.]+),', (folder/'prove.log').read_text(),re.M)
    assert float(ms)==float(r['prove_ms'])
    if lab:
        output=sp.check_output([lab,'verify','w8'],cwd=folder,text=True).strip()
        assert re.fullmatch(r'verify,w8,[\d.]+,3',output)
print('WOTS+ paired proofs verified' if lab else 'WOTS+ paired records checked')
run(*py,'common/audit.py','common/receipts',*(['--lab',lab] if lab else []),cwd=a,expected='common/results.json')
print('Same-VK pair and crossed instances verified' if lab else 'Same-VK records matched')
print('Rust proof verification complete.' if lab else 'Offline records and signatures checked. Run make verify for ZK proofs.')
