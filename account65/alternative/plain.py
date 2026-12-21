"""Generate a test opening, or the corresponding advice, without the transient cache."""
import json
from pathlib import Path
import runpy
import sys

assert __debug__
src = Path(sys.argv[1]).resolve()
sys.path.insert(0,str(src))
import benchmark as b
from enrollment import prepare_key, unpack_opening, check_opening_shape


def make_key(params, pk):
    opening, (lo, hi) = prepare_key(params, pk)
    return opening, (lo, hi, 1)


def open_registered(circuit, params, wires, credential):
    check_opening_shape(circuit, params, wires)
    assert credential[2].value == 1
    return unpack_opening(circuit, params, wires)


if len(sys.argv) == 3:
    pk = sys.argv[2]
    packed, credential = make_key(b.PARAMETERS[65], bytes.fromhex(pk))
    print(json.dumps([dict(label='plain', publicKey=pk, opening=list(map(str,packed)),
                           credential=list(map(str,credential)))]))
else:
    # Signature generation never sees a witness for a different key. The shell
    # will source the leading 842 words from the public transcript at verification.
    b.prepare_cached_key = make_key
    b.open_cached_key = open_registered
    runpy.run_path(str(Path(__file__).resolve().parents[1] / 'advice.py'))
