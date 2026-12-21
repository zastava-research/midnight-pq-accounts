"""Derive the two-request driver in a fresh copy of the account low build."""
from pathlib import Path
import shutil
import sys

dst = Path(sys.argv[2])
shutil.copytree(Path(sys.argv[1]), dst, ignore=shutil.ignore_patterns('target', '.git'))
main = dst/'src/main.rs'
src = main.read_text()
a = src.index('    eprintln!("phase,pk,vk_ms')
b = src.index('        let name = std::path::Path::new(f)', a)
tail = src[b:]
assert 'prove_once::<_,TranscriptHash>(&params, pk, &rel, &pi, preproc, OsRng)' in tail
assert src.count('ParamsKZG::<Bls12>::unsafe_setup(k, OsRng)') == 1
body = '''    assert_eq!(args.len(), 5);
    assert_ne!(args[3], args[4]);
    let mut v = vec![];
    vk.write(&mut v, fmt).unwrap();
    fs::write("vk", &v).unwrap();
    let mut pv = vec![];
    params.verifier_params().write(&mut pv, fmt).unwrap();
    fs::write("params", &pv).unwrap();
    println!("common,{k},{setup:.3},{vk_time:.3},{},{}", pv.len(), v.len());

    // Keep params and VK alive. prove_once consumes its PK, including the
    // packed fixed columns. Rebuild only that PK for each new request.
    for f in &args[3..] {
        let start = Instant::now();
        let pk = z::setup_pk(&rel, &vk);
        let pk_time = ms(start);
        let mut count = Count::default();
        pk.write(&mut count, fmt).unwrap();
        println!("key,{pk_time:.3},{}", count.0);
'''
main.write_text(src[:a]+body+tail)
