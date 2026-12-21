"""Record compact IR and extracted instance checksums without local paths."""
import csv
import hashlib
from pathlib import Path
import sys

z, append, solo = map(Path, sys.argv[1:])
writer = csv.writer(sys.stdout, lineterminator='\n')
writer.writerow(['operation','file','bytes','sha256'])

def emit(name,p):
    with p.open('rb') as f:
        writer.writerow([name,p.name,p.stat().st_size,hashlib.file_digest(f,'sha256').hexdigest()])

for name,base in [('activation',z/'activate_initial_device_with_mldsa65'),
                  ('rotation',z/'combined'),('append',append/'combined'),
                  ('certify',solo/'zkir/certify'),('verify',solo/'zkir/combined')]:
    emit(name,base.with_suffix('.bzkir'))
for name,p in [('append',append/'a-3.pi'),('certify',solo/'certify.pi'),('verify',solo/'valid.pi')]:
    emit(name,p)
