"""Count every operation before and after the pinned MinoCrab passes."""
import collections
import hashlib
import json
import mmap
from pathlib import Path
import re
import sys


def summary(file):
    with file.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as ir:
        ops = collections.Counter(m[1].decode() for m in re.finditer(rb'"op":\s*"([^"]+)"', ir))
        assert sum(ops.values()) == ir[:].count(b'"op"')
        return dict(sha256=hashlib.sha256(ir).hexdigest(),
                    instructions=sum(ops.values()), ops=dict(sorted(ops.items())))


def record(work):
    files = work / 'managed/zkir'
    return {f:summary(files/f) for f in ['verify.before-minocrab.zkir', 'verify.zkir', 'certify.zkir']}


if __name__ == '__main__':
    print(json.dumps(record(Path(sys.argv[1])), indent=2))
