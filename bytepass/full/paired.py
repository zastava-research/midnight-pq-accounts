"""One low-memory build for both sides of the v3 full-IR timing control."""
from pathlib import Path
import runpy
assert __debug__
scope=runpy.run_path(str(Path(__file__).with_name('compact_key.py')))
out=scope['out']
edit=runpy.run_path(str(Path(__file__).resolve().parents[1]/'block.py'))['edit']
# A fixed process setting, independent of the witness. The baseline uses the
# original std.sha2_256 implementation from the unmodified else branch.
vm=out/'midnight-zkir-3.2.0/src/ir_vm.rs'
tag='if width == 64 && n <= ops.len() && bytes.len() >= 64 {'
edit(vm,tag,'''if std::env::var("W8_BACKEND").as_deref() == Ok("shared")
                                && width == 64 && n <= ops.len() && bytes.len() >= 64 {''')
f=out/'src/main.rs'
edit(f,'(k == 20 || k <= 18)', '''(match env::var("W8_BACKEND").as_deref() {
        Ok("original") => k == 21 || k <= 18,
        Ok("shared") => k == 20 || k <= 18,
        _ => false,
    })''')
