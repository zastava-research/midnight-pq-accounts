"""Recompute the signed-bit ablation and check the small, synthetic proof."""
import csv
from collections import Counter
import json
from pathlib import Path
import re
import subprocess as sp
import sys

HERE = Path(__file__).resolve().parent
DATA = HERE / 'data'
TRIAL = DATA / 'receipt'


def model(name):
    fields = (DATA / (name + '.log')).read_text().splitlines()[0].split(',')
    assert fields[0] == 'size' and fields[1] == fields[2]
    return tuple(map(int, fields[2:7]))


def check_truth():
    # Keep both the physical bit and its static polarity. Check the interpreted
    # value at every operation against independently evaluated Boolean logic.
    values, signs, raw = {}, {}, {}
    count = Counter()
    for ins in json.loads((TRIAL / 'bits.zkir').read_text())['instructions']:
        op = ins['op']
        if op == 'cond_select':
            break  # first original Compact shell operation after the inserted checks
        count[op] += 1
        if op == 'constrain_eq':
            assert values[ins['a']] == int(ins['b'], 16)
            continue
        if op == 'encode':
            x = ins['input']
            count['outputs_with_sign'] += signs[x]
            values[ins['outputs'][0]] = values[x]
            continue
        out = ins['output']
        if op == 'private_input':
            assert ins['type'] == 'Bool'
            values[out] = raw[out] = {'%b0': 0, '%b1': 1}[out]
            signs[out] = False
        elif op == 'neg':
            x = ins['a']
            values[out] = 1 - values[x]
            raw[out], signs[out] = raw[x], not signs[x]
        elif op == 'xor':
            xs = ins['inputs']
            values[out] = sum(values[x] for x in xs) % 2
            raw[out] = sum(raw[x] for x in xs) % 2
            signs[out] = sum(signs[x] for x in xs) % 2
        else:
            assert op in ('or', 'and')
            first, *rest = ins['inputs']
            is_or = op == 'or'
            values[out] = (max if is_or else min)(values[x] for x in ins['inputs'])
            a, fa = raw[first], signs[first]
            for name in rest:
                b, fb = raw[name], signs[name]
                if fa == fb:
                    a = (a | b) if is_or ^ fa else (a & b)
                else:
                    x, y = (a,b) if fa else (b,a)
                    a = (y if x else 1) if is_or else (0 if x else y)
                    fa = False
            raw[out], signs[out] = a, fa
        assert values[out] == (raw[out] ^ signs[out])
    gates = sum(count[k] for k in ('xor', 'and', 'or'))
    assert 'NotEnoughRowsAvailable { current_k: 10 }' in (DATA / 'k10.log').read_text()
    assert gates == 432 and count['constrain_eq'] == 438
    assert count['outputs_with_sign'] - count['neg'] == 62
    assert json.loads((DATA / 'wasm.log').read_text()) == dict(
        gates=gates, checks=438, wasm='ok', changed_result='rejected')
    for name in ('truth', 'repeat'):
        log = (DATA / (name + '.log')).read_text()
        assert 'Equality constraint failed' in log
        assert 'size,10,10,1015,5,7,1322,' in log
        assert 'size,10,11,1077,5,7,1322,' in log
        assert 'size,11,11,1077,5,7,1322,' in log
        assert re.search(r'verify,bits,[\d.]+,3\s*', log)
    sizes = {'bits.proof': 3824, 'bits.pi':416, 'params':96, 'vk':1325}
    assert all((TRIAL / name).stat().st_size == n for name,n in sizes.items())
    if len(sys.argv) > 1:
        lab = Path(sys.argv[1]).resolve()
        sp.run([lab,'check','bits.zkir','bits.bin'], cwd=TRIAL, check=True, stdout=sp.PIPE)
        out = sp.check_output([lab, 'verify', 'bits'], cwd=TRIAL, text=True)
        assert re.fullmatch(r'verify,bits,[\d.]+,3\s*', out)


if __name__ == '__main__':
    if not __debug__:
        sys.exit('Enable assertions to audit data')
    check_truth()
    cached, decoded = json.loads((HERE / 'counts.json').read_text())
    w = csv.writer(sys.stdout, lineterminator='\n')
    w.writerow(['profile', 'polarity', 'k', 'assigned', 'lookup', 'unusable', 'instructions'])
    for name, old, new, model_info in [
        ('cached', 'vanilla', 'cached65', cached),
        ('decoded', 'decoded', 'dec65', decoded),
        ('certify', 'vanilla-cert', 'cert', None),
    ]:
        baseline, optimized = model(old), model(new)
        assert baseline[0] == optimized[0] and baseline[2:] == optimized[2:]
        if model_info is not None:
            m = model_info
            assert baseline[4] == m['instructions']
            assert baseline[1] - optimized[1] == m['expected_delta'] == m['bool_neg'] - m['materialized']
            assert m['xor_binary_gates'] == 1152448 and m['xor'] == 924336
        else:
            assert baseline == optimized
        for arm, result in enumerate((baseline, optimized)):
            w.writerow([name, arm, *result])
