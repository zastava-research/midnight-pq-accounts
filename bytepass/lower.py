"""Forward byte provenance and unsigned bounds on well-typed, SSA Midnight ZKIR.

The pass deliberately has no knowledge of the surrounding signature protocol.
Only total, locally justified operations are candidates for the reverse sweep.
"""
import collections
import json
import sys
from typing import NamedTuple


class Window(NamedTuple):
    source: str
    start: int
    size: int
    mask: str | None = None


def refs(obj):
    if isinstance(obj, str):
        if obj.startswith('%'):
            yield obj
    elif isinstance(obj, list):
        for item in obj:
            yield from refs(item)
    elif isinstance(obj, dict):
        for item in obj.values():
            yield from refs(item)


def definitions(op):
    if 'output' in op and isinstance(op['output'], str):
        return [op['output']]
    return op.get('outputs', []) if op['op'] != 'output' else []


def optimize(ir):
    """Return a new IR and event counters. Fall back on unknown value origins."""
    ops = ir['instructions']
    stats = collections.Counter()
    if not any(o['op'] in ('div_mod_power_of_two', 'reconstitute_field') for o in ops):
        return ir, {}
    used = set(refs(ir))
    assigned = {arg['name'] for arg in ir['inputs']}
    widths, lengths, spans, unpacked, packed = {}, {}, {}, {}, {}
    sequence = []
    serial = 0

    def fresh():
        nonlocal serial
        while True:
            serial += 1
            name = '%bytepass' + str(serial)
            if name not in used:
                return name

    def width(x):
        if x.startswith('0x'):
            return int.from_bytes(bytes.fromhex(x[2:]), 'little').bit_length()
        return widths.get(x, 256)

    def limit(x, w):
        if x.startswith('%'):
            widths[x] = min(width(x), w)

    def emit(op, pure=True):
        sequence.append((op, pure))

    def vec(x):
        if x in spans:
            return spans[x]
        n = (width(x) + 7) // 8
        assert 0 < n <= 31
        buf = fresh()
        emit(dict(op='bytes_from_natives', inputs=[x], len=n, output=buf))
        lengths[buf] = n
        spans[x] = Window(buf, 0, n)
        packed[spans[x]] = x
        return spans[x]

    def project(span, out):
        spans[out] = span
        if span in packed:
            emit(dict(op='copy', val=packed[span], output=out))
            stats['reuse'] += 1
            return
        src, start, n, mask = span
        if mask is not None:
            raw = fresh()
            project(Window(src, start, n), raw)
            emit(dict(op='cond_select', a=raw, b='0x00', bit=mask, output=out))
        else:
            assert 0 <= start < start+n <= lengths[src] and n <= 31
            if start or n != lengths[src]:
                buf = fresh()
                emit(dict(op='slice', bytes=src, start=start, len=n, output=buf))
            else:
                buf = src
            emit(dict(op='bytes_into_natives', bytes=buf, outputs=[out]))
        packed[span] = out

    for o in ops:
        k = o['op']
        y = o.get('output')
        for z in definitions(o):
            if z in assigned:
                raise ValueError('input must be SSA')
            assigned.add(z)
        if o.get('guard') is not None:
            emit(o, False)
            continue
        if k in ('persistent_hash', 'keccak256', 'sha512'):
            lengths[y] = 64 if k == 'sha512' else 32
        if k in ('slice', 'bytes_from_natives'):
            lengths[y] = o['len']
        if k == 'bytes_into_natives' and o['bytes'] in lengths:
            source = o['bytes']
            size = lengths[source]
            assert len(o['outputs']) == (size + 30)//31
            for j, v in enumerate(o['outputs']):
                n = min(31, size-31*j)
                limit(v, 8*n)
                spans[v] = Window(source, 31*j, n)
                packed[spans[v]] = v
            emit(o)
            continue
        if k == 'constrain_bits':
            limit(o['val'], o['bits'])
        if k == 'constrain_to_boolean':
            limit(o['val'], 1)
        if k == 'test_eq':
            limit(y, 1)
        if k == 'copy':
            x = o['val']
            limit(y, width(x))
            if x in spans:
                spans[y] = spans[x]
                emit(o)
                continue
        if k in ('add', 'mul'):
            a, b = width(o['a']), width(o['b'])
            bits = a+b if k == 'mul' else max(a,b)+1
            if bits <= 248:
                limit(y, bits)
        # A dead select may be pruned only if retained constraints already
        # imply a Boolean selector independently of this instruction.
        if k == 'cond_select' and width(o['bit']) <= 1:
            a, b = o['a'], o['b']
            limit(y, max(width(a), width(b)))
            if a in spans and spans[a].mask is None and width(b) == 0:
                spans[y] = spans[a]._replace(mask=o['bit'])
                emit(o)
                continue
        if k == 'div_mod_power_of_two':
            v, b = o['val'], o['bits']
            h, l = o['outputs']
            w = width(v)
            limit(l, b)
            limit(h, max(0, w-b))
            if w <= 248 and 0 <= b <= 248 and b % 8 == 0:
                stats['split'] += 1
                if b == 0 or b >= w:
                    for dst, src in ((h, v if b == 0 else '0x00'), (l, '0x00' if b == 0 else v)):
                        emit(dict(op='copy', val=src, output=dst))
                        if src in spans:
                            spans[dst] = spans[src]
                            # A wider split returns the original window intact. Keep the
                            # byte capacity bound on this alias for subsequent splits.
                            limit(dst, 8 * spans[src].size)
                else:
                    s = vec(v)
                    j = b//8
                    project(Window(s.source, s.start+j, s.size-j, s.mask), h)
                    project(Window(s.source, s.start, j, s.mask), l)
                continue
        if k == 'reconstitute_field':
            h, l, b = o['divisor'], o['modulus'], o['bits']
            if 0 < b <= 248 and width(h) + b <= 248:
                stats['join'] += 1
                limit(y, width(h) + b)
                if width(l) > b:
                    emit(dict(op='constrain_bits', val=l, bits=b), False)
                    limit(l, b)
                    stats['bounded_low'] += 1
                u, v = spans.get(l), spans.get(h)
                if (u and v and u.source == v.source and u.mask == v.mask and
                        u.start + u.size == v.start and u.size*8 == b and u.size+v.size <= 31):
                    project(Window(u.source, u.start, u.size+v.size, u.mask), y)
                    stats['coalesced'] += 1
                else:
                    t = fresh()
                    emit(dict(op='mul', a=h, b='0x'+(1<<b).to_bytes(b//8+1, 'little').hex(), output=t))
                    emit(dict(op='add', a=t, b=l, output=y))
                continue
        emit(o, False)
    live = set(refs({k:v for k,v in ir.items() if k != 'instructions'}))
    out = []
    for op, pure in reversed(sequence):
        if pure and live.isdisjoint(definitions(op)):
            stats['pruned'] += 1
            continue
        live.update(refs(op))
        out.append(op)
    return dict(ir, instructions=out[::-1]), dict(stats)


if __name__ == '__main__':
    with open(sys.argv[1]) as f:
        opt, stats = optimize(json.load(f))
    with open(sys.argv[2], 'w') as f:
        json.dump(opt, f, separators=(',', ':'))
    print(json.dumps(stats, sort_keys=True))
