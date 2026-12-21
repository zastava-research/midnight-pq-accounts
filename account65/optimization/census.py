"""Reconcile the pinned verifier's Boolean instruction cost with synthesized rows."""
from collections import Counter
import gzip
from hashlib import sha256
import json
from pathlib import Path
import sys


def census(path):
    data = (gzip.open(path, 'rb') if path.suffix == '.gz' else path.open('rb'))
    with data:
        raw = data.read()
    # These pinned MinoCrab bodies are minified JSON. Decode one instruction at
    # a time so 1.8 million dicts do not need to be resident simultaneously.
    program = raw.decode('ascii')
    digest = sha256(raw).hexdigest()
    del raw
    cursor = program.index('"instructions":[') + len('"instructions":[')
    decode = json.JSONDecoder().raw_decode
    stats = Counter()
    flips = {}
    neg = set()
    while program[cursor] != ']':
        ins, cursor = decode(program, cursor)
        if program[cursor] == ',':
            cursor += 1
        stats['instructions'] += 1
        op = ins['op']
        if op == 'private_input' and ins['type'] == 'Bool':
            flips[ins['output']] = False
        elif op == 'neg':
            if ins['a'] not in flips:
                stats['non_bool_neg'] += 1
                continue
            stats['bool_neg'] += 1
            neg.add(ins['output'])
            flips[ins['output']] = not flips[ins['a']]
        elif op in ('and', 'or', 'xor'):
            stats[op] += 1
            args = ins['inputs']
            bits = [flips[x] for x in args]
            stats[op + '_binary_gates'] += len(args) - 1
            if op == 'xor':
                out = bool(sum(bits) & 1)
            else:
                assert len(bits) == 2, 'ML-DSA conjunctions and disjunctions are binary'
                if sum(x in neg for x in args) == 1:
                    stats['one_immediate_complement'] += 1
                if bits[0] != bits[1]:
                    stats['logic_select'] += 1
                elif bits[0]:
                    stats['de_morgan'] += 1
                out = all(bits)
            flips[ins['output']] = out
        elif op == 'encode' and ins['input'] in flips:
            stats['bool_encode'] += 1
            stats['materialized'] += flips[ins['input']]
        else:
            # Valid for this IR subset only. Refuse to silently omit other exits.
            for field, operands in ins.items():
                if field in ('output', 'outputs'):
                    continue
                for item in (operands if isinstance(operands, list) else (operands,)):
                    assert not isinstance(item, dict)
                    assert item not in flips, (op, item)
    assert stats['instructions'] == program.count('"op":')
    stats['expected_delta'] = stats['bool_neg'] - stats['materialized']
    return {'sha256': digest, **stats}


if __name__ == '__main__':
    assert __debug__
    print(json.dumps([census(Path(p)) for p in sys.argv[1:]], indent=2, sort_keys=True))
