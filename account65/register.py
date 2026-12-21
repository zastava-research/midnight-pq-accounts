"""Build the same 842-field opening for two public software test keys as Passport."""
import json
from pathlib import Path
import sys
src, path = map(Path, sys.argv[1:3])
sys.path.insert(0,str(src.resolve()))
import benchmark as b
from enrollment_opt import prepare_cached_key

records=[]
for record in json.loads(path.read_bytes()):
    key=bytes.fromhex(record['publicKey'])
    assert len(key)==1952
    opening,credential=prepare_cached_key(b.PARAMETERS[65],key)
    assert len(opening)==842
    records.append(dict(record, credential=list(map(str,credential)),opening=list(map(str,opening))))
print(json.dumps(records))
