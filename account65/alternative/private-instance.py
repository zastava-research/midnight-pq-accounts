"""Extract and measure the original, private-opening account instances."""
import csv
from hashlib import sha256
from pathlib import Path
import subprocess as sp
import sys
import tempfile

assert __debug__
lab, path = map(Path,sys.argv[1:])
writer=csv.writer(sys.stdout,lineterminator='\n')
writer.writerow(['operation','preimage','ir_sha256','instance_bytes','instance_sha256'])
for op,file,case in [('activation','activation','a-activate'),('rotation','main','a-1'),('append','append','a-3')]:
    ir = path/(file+'.bzkir')
    trace = path/'preimages'/(case+'.bin')
    with tempfile.TemporaryDirectory() as work:
        result=Path(work)/'public.pi'
        sp.run([lab,'instance',ir,trace,result],check=True)
        data = result.read_bytes()
        writer.writerow([op,trace.name,sha256(ir.read_bytes()).hexdigest(),len(data),sha256(data).hexdigest()])
