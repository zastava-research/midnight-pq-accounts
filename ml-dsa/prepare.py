"""Specialize the pinned upstream ZKIR generator in a private scratch tree."""
import argparse
from pathlib import Path
import shutil

HERE = Path(__file__).resolve().parent


def change(path, old, new, n=1):
    text = path.read_text()
    if text.count(old) != n:
        raise ValueError(f"{path} expected {n} matches for {old!r}")
    path.write_text(text.replace(old, new))


def install(upstream, work, arm):
    """Use a separate source copy for each run. Keep upstream and its lock file intact."""
    if work.exists():
        raise FileExistsError(work)
    shutil.copytree(upstream, work, ignore=shutil.ignore_patterns('target', '__pycache__'))
    # Relative imports in Passport require a wide-signatures sibling.
    assert (work.parent / "wide-signatures" / "measure.py").is_file()
    enroll = work / "enrollment.py"
    main = work / "benchmark.py"
    if arm == 'bytes':
        shutil.copyfile(HERE / 'decode.py', work / 'decode.py')
        change(main, 'def unpack(c, words, length):', '''from decode import unpack

def unused_reference_unpack(c, words, length):''')
        change(enroll, 'tr.extend(unpack_chunk(c, word, size, 8))',
               'from decode import unpack\n        tr.extend(unpack(c, [word], size))')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('source', type=Path)
    p.add_argument('work', type=Path)
    p.add_argument('arm', choices=('base', 'bytes'))
    a = p.parse_args()
    install(a.source, a.work, a.arm)
