"""Compare the readable patch to the generated paired prover source in a fresh directory."""
from pathlib import Path
from hashlib import sha256
import shutil
import subprocess as sp
import sys
import tempfile

root=Path(__file__).resolve().parent
b=Path(sys.argv[1]).resolve()
vm=Path('midnight-zkir-3.2.0/src/ir_vm.rs')
before=b/'low-src'/vm
after=b/'logic-src'/vm
with tempfile.TemporaryDirectory() as d:
    f=Path(d)/vm
    f.parent.mkdir(parents=True)
    shutil.copyfile(before,f)
    sp.run(['git','apply','--no-index',root/'synthesis.patch'],cwd=d,check=True)
    assert __debug__ and f.read_bytes()==after.read_bytes()
for path in [before,after,root/'polarity.py']:
    print(sha256(path.read_bytes()).hexdigest(),path.relative_to(b) if path.is_relative_to(b) else path.name)
