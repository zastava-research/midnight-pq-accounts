"""Offline digest, inventory and local-link verification. Standard library only."""
import hashlib
from pathlib import Path, PurePosixPath
import posixpath
import re
from urllib.parse import unquote

MANIFEST = 'SHA256SUMS'
LOCAL_ONLY = {'.git', '__pycache__', 'node_modules', 'target', '.venv', '.DS_Store'}
BINARY = {'.bin', '.pi', '.proof', '.bzkir'}
LINK = re.compile(r'\[[^\]\n]+\]\(([^ )\n]+)\)')
JAPANESE = re.compile('[\u3000-\u30ff\u3400-\u9fff\uff66-\uff9f]')
EMAIL = re.compile(rb'[A-Za-z0-9._%+-]{1,128}@[A-Za-z0-9.-]{1,256}\.[A-Za-z]{2,}\b')
HOME = re.compile(rb'/(?:Users|home|private|var/folders|tmp)/|[A-Za-z]:[\\/]Users[\\/]')
SHARING = re.compile(rb'-----BEGIN (?:OPENSSH |RSA |EC |ENCRYPTED )?PRIVATE KEY-----|https?://[^/\s]+@')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def check_name(name):
    parts = name.split('/')
    require(all(re.fullmatch(r'[A-Za-z0-9.+_-]+', s) and s not in LOCAL_ONLY
                and s not in ('.', '..') and not s.endswith('.') for s in parts),
            f'Unsupported file path {name!r}')
    require(name == '.github/workflows/checks.yml' or not any(s.startswith('.') and s not in ('.gitignore', '.gitattributes')
                    for s in parts), f'Unexpected hidden path {name}')


def check_content(files):
    """Reject unexpected paths, email addresses, local references and dangling links."""
    require(len({x.casefold() for x in files}) == len(files), 'Case-insensitive collision')
    known = set(files) | {MANIFEST}
    for path in files:
        known.update(str(p) for p in PurePosixPath(path).parents)
    for name, raw in files.items():
        check_name(name)
        for pattern, reason in ((EMAIL, 'email address'), (HOME, 'absolute local path'),
                                (SHARING, 'private material marker')):
            if pattern is EMAIL and b'@' not in raw:
                continue
            require(not pattern.search(raw), f'{reason} in {name}')
        path = PurePosixPath(name)
        if path.suffix in BINARY or path.name in ('params','vk'):
            continue
        text = raw.decode('utf-8')
        require('\0' not in text, f'NUL in text file {name}')
        require(not JAPANESE.search(text), f'Unexpected Japanese text in {name}')
        if path.suffix == '.md':
            for ref in LINK.findall(text):
                local = unquote(ref.split('#', 1)[0])
                if not local or local.startswith(('https://', 'http://')):
                    continue
                target = posixpath.normpath(posixpath.join(str(path.parent), local))
                require(target in known, f'Missing link in {name} to {target}')


def inventory(root):
    def descend(directory):
        for p in directory.iterdir():
            if p.name in LOCAL_ONLY:
                continue
            require(not p.is_symlink(), f'Symlink at {p.relative_to(root)}')
            if p.is_dir():
                yield from descend(p)
            else:
                require(p.is_file(), f'Unexpected file type at {p.relative_to(root)}')
                yield p.relative_to(root).as_posix(), p.read_bytes()
    return dict(descend(root))


def manifest(files):
    return ''.join(f'{hashlib.sha256(files[name]).hexdigest()}  {name}\n'
                   for name in sorted(files)).encode('ascii')


def verify(root):
    data = inventory(root)
    raw = data.pop(MANIFEST)
    check_content(data)
    expected = manifest(data)
    if raw != expected:
        delta = set(raw.splitlines()) ^ set(expected.splitlines())
        names = {line.partition(b'  ')[2].decode('ascii','replace') for line in delta}
        raise ValueError(f'Changed, missing or additional files: {sorted(names)[:10]}')
    print(f'{len(data)} files verified, manifest SHA-256 {hashlib.sha256(raw).hexdigest()}')


if __name__ == '__main__':
    verify(Path(__file__).resolve().parents[1])
