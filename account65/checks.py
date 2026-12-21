"""Confirm account-check failures are actual ZKIR rejections on decodable preimages."""
import hashlib
from pathlib import Path
import subprocess as sp
import sys
import re
import csv

lab, work = map(lambda s: Path(s).resolve(),sys.argv[1:3])
assert __debug__
table=csv.writer(sys.stdout,lineterminator='\n')
table.writerow(['program','trace','preimage_sha256','result','reason'])
def check(program, path, valid):
    p=sp.run([lab,'check',program,path],text=True,capture_output=True)
    if valid:
        assert p.returncode==0 and re.fullmatch(r'ok,\d+,\d+\s*',p.stdout), (p.stdout,p.stderr)
        reason = p.stdout.strip()
    else:
        # A parse error, a crash or a failure to open the file cannot count.
        match = re.search(r'on an `Err` value: ([^\n]+)',p.stderr)
        assert p.returncode==101 and match, p.stderr[-300:]
        reason = match[1]
        assert re.search(r'constraint|assert|equal|range|compar|less than|boolean|public transcript input mismatch',reason,re.I), reason
    table.writerow([program.name,path.stem,hashlib.sha256(path.read_bytes()).hexdigest(),
                    'accepted' if valid else 'rejected',reason[:160]])
    sys.stdout.flush()

for label in 'ab':
    for case, program in [('activate','activation'), ('1','main'), ('2','main'), ('3','append')]:
        check(work/(program+'.bzkir'),work/'preimages'/f'{label}-{case}.bin', True)
for path in sorted((work/'account/negative').glob('*.bin')):
    check(work/'main.bzkir',path,False)
assert len(list((work/'account/negative').glob('*.bin')))>=10
