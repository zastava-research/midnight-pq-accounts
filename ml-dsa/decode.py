"""Exact little-endian decoding for range-constrained byte strings on ZKIR v3."""
from circuit import Unsatisfied, value


def unpack(c, words, length):
    """Preserve each limb's upper bound, including the final short limb."""
    assert 0 < length and len(words) == (length + 30) // 31
    result = []
    for i, word in enumerate(words):
        n = min(31, length - 31 * i)
        x = value(word)
        if not 0 <= x < (1 << (8 * n)):
            raise Unsatisfied('non-canonical byte limb')
        byte_vector = c.output('bytes_from_natives', x, inputs=[word.name], len=n)
        for j in range(n):
            byte = c.output('nth', (x >> (8 * j)) & 255, index=j, bytes=byte_vector.name)
            native = c.native_encoding(byte)
            c.known_widths[native.name] = 8
            result.append(native)
    return result
