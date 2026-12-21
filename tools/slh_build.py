"""Instrument the paired prover at the parameter and VK allocation boundaries."""
from pathlib import Path
import shutil
import sys

assert __debug__
out=Path(sys.argv[2])
shutil.copytree(Path(sys.argv[1]),out,ignore=shutil.ignore_patterns('target','.git'))

def edit(name, a,b):
    f=out/name
    text=f.read_text()
    assert text.count(a)==1,a
    f.write_text(text.replace(a,b))

main='src/main.rs'
edit(main,'Ok("shared") => k == 20 || k <= 18,','Ok("shared") => k == 24,')
edit(main,'Ok("original") => k == 21 || k == 20 || k <= 18,','Ok("original") => k == 25,')
edit(main,'env::var("FULL_W8")','env::var("FULL_SLH")')
edit(main,'    eprintln!("phase,vk");','''    eprintln!("phase,vk,parameter_ms={setup:.3}");
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines().filter(|s| s.starts_with("VmRSS:") || s.starts_with("VmHWM:")) {
            eprintln!("{line}");
        }
    }''')
edit('midnight-proofs-0.8.3/src/poly/kzg/params.rs',
     '        let mut g = vec![E::G1::identity(); n as usize];',
     '''        eprintln!("setup,n={n},point_bytes={},bases_bytes={}", std::mem::size_of::<E::G1>(),
            n as usize * 2 * std::mem::size_of::<E::G1>());
        let mut g = vec![E::G1::identity(); n as usize];''')
edit('midnight-proofs-0.8.3/src/plonk/keygen.rs',
     '    let mut assembly: Assembly<F> = Assembly {\n        k: domain.k(),',
     '''    // Minimal simultaneous allocations at entry to VK synthesis on this build.
    // Includes no allocator overhead, temporary vectors, selector bits or later work.
    let rows = domain.n as usize;
    let per_column = std::mem::size_of::<Rational<F>>();
    let fixed = rows * cs.num_fixed_columns * per_column;
    let copies = rows * cs.permutation.columns.len() * 5 * std::mem::size_of::<usize>();
    eprintln!("vk_layout,n={rows},fixed={},selectors={},advice={},lookup={},perm={},cell_bytes={per_column},fixed_bytes={fixed},copy_bytes={copies}",
        cs.num_fixed_columns,cs.num_selectors,cs.num_advice_columns,cs.lookups.len(),cs.permutation.columns.len());
    if let Ok(limit) = std::env::var("SLH_VK_ASSEMBLY_MIB") {
        if fixed + copies > limit.parse::<usize>().unwrap() * 1048576 {
            eprintln!("stop,preallocation_limit,minimum_new_bytes={}",fixed + copies);
            std::process::exit(75);
        }
    }
    let mut assembly: Assembly<F> = Assembly {
        k: domain.k(),''')
