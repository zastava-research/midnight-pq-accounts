"""Allow one explicit k20 test run in a private copy. Emit phase starts before allocations."""
from pathlib import Path
import runpy,sys
b=Path(__file__).resolve().parents[1]
dst=Path(sys.argv[1]).resolve()
runpy.run_path(str(b/'block.py'))['install'](dst,Path.home()/'.cargo')
f=dst/'src/main.rs'
s=f.read_text()
assert s.count('assert!(k <= 18);')==1
s=s.replace('assert!(k <= 18);','''assert!(k == 20 && env::var("FULL_W8").as_deref() == Ok("yes"));
    eprintln!("phase,parameters");''')
for tag,prefix in [('vk','let vk = z::setup_vk'),('pk','let pk = z::setup_pk'),('serialization','let mut count = Count'),('prove','let (proof, pi, skips) = run')]:
    assert s.count(prefix)==1
    s=s.replace(prefix,'eprintln!("phase,'+tag+'");\n    '+prefix)
f.write_text(s)
