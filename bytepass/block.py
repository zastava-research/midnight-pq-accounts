"""Prepare a private cargo tree for the block-sharing treatment. Never edit Cargo's cache."""
from pathlib import Path
import hashlib, shutil, sys, tomllib, tarfile
HERE=Path(__file__).resolve().parent

def edit(file,old,new):
    s=file.read_text()
    if s.count(old)!=1:
        raise ValueError(f'{file.name}: {old[:40]} count={s.count(old)}')
    file.write_text(s.replace(old,new))

def install(out,cargo):
    shutil.copytree(HERE/'host',out,ignore=shutil.ignore_patterns('target'))
    lock=tomllib.loads((out/'Cargo.lock').read_text())
    manifest='\n[patch.crates-io]\n'
    for name in ('midnight-zkir','midnight-circuits','midnight-zk-stdlib'):
        dep,=[p for p in lock['package'] if p['name']==name]
        label=f"{name}-{dep['version']}"
        archive=next((cargo/'registry/cache').glob('*/'+label+'.crate'))
        assert hashlib.sha256(archive.read_bytes()).hexdigest()==dep['checksum']
        with tarfile.open(archive) as t:
            t.extractall(out,filter='data')
        manifest+=f'{name} = {{ path = "{label}" }}\n'
    with (out/'Cargo.toml').open('a') as f:
        f.write(manifest)
    root=out/'midnight-circuits-7.3.0/src/hash/sha256'
    chip=root/'sha256_chip.rs'
    edit(chip,'/// Chip for SHA256.', '''/// First unpadded message block, local to one synthesis.
#[derive(Debug)]
pub struct BlockMemo<F: CircuitField> {
    bytes: Vec<AssignedByte<F>>,
    state: CompressionState<F>,
}

/// Chip for SHA256.''')
    edit(chip,'''        let mut state = CompressionState::<F>::fixed(layouter, &self.native_gadget, IV)?;

        for block_bytes in self.pad(layouter, input_bytes)?.chunks(64) {''','''        self.block_digest(layouter, input_bytes, &mut None)
    }

    pub(super) fn block_digest(
        &self,
        layouter: &mut impl Layouter<F>,
        input_bytes: &[AssignedByte<F>],
        memo: &mut Option<BlockMemo<F>>,
    ) -> Result<[AssignedPlain<F, 32>; 8], Error> {
        use crate::instructions::AssertionInstructions;
        let mut state = CompressionState::<F>::fixed(layouter, &self.native_gadget, IV)?;
        // Pad the original message at its original length, even on a hit.
        for (i, block_bytes) in self.pad(layouter, input_bytes)?.chunks(64).enumerate() {
            if i == 0 && input_bytes.len() >= 64 {
                if let Some(stored) = memo.as_ref() {
                    // Defend the boundary explicitly, including all constant bytes.
                    for (left, right) in block_bytes.iter().zip(&stored.bytes) {
                        self.native_gadget.assert_equal(layouter, left, right)?;
                    }
                    state = stored.state.clone();
                    continue;
                }
            }''')
    old='            state = state.add(self, layouter, &compression_state)?;'
    edit(chip,old,old+'''
            if i == 0 && input_bytes.len() >= 64 {
                *memo = Some(BlockMemo { bytes: block_bytes.to_vec(), state: state.clone() });
            }''')
    mod=root/'mod.rs'
    with mod.open('a') as f:
        f.write('''
pub use sha256_chip::BlockMemo;
impl<F: CircuitField> Sha256Chip<F> {
    /// Caller resets the cache when the static operands change.
    pub fn hash_shared(
        &self,
        layouter: &mut impl Layouter<F>,
        inputs: &[AssignedByte<F>],
        memo: &mut Option<BlockMemo<F>>,
    ) -> Result<[AssignedByte<F>; 32], Error> {
        let mut out = Vec::with_capacity(32);
        for word in self.block_digest(layouter, inputs, memo)? {
            out.extend(self.native_gadget.assigned_to_be_bytes(layouter, &word.0, Some(4))?);
        }
        Ok(out.try_into().unwrap())
    }
}
''')
    lib=out/'midnight-zk-stdlib-2.4.0/src/lib.rs'
    target='    pub fn sha2_256(\n'
    edit(lib,target,'''    pub fn sha2_256_shared(
        &self,
        layouter: &mut impl Layouter<F>,
        input: &[AssignedByte<F>],
        memo: &mut Option<midnight_circuits::hash::sha256::BlockMemo<F>>,
    ) -> Result<[AssignedByte<F>; 32], Error> {
        *self.used_sha2_256.borrow_mut() = true;
        self.sha2_256_chip.as_ref().unwrap().hash_shared(layouter, input, memo)
    }

    /// SHA2-256 hash.
'''+target)
    vm=out/'midnight-zkir-3.2.0/src/ir_vm.rs'
    line='        let mut memory: HashMap<Identifier, CircuitValue> = HashMap::new();'
    edit(vm,line,line+'''
        // Single entry per synthesis. Never branch on witness values.
        let mut first_key: Option<(Vec<usize>,Vec<Operand>)> = None;
        let mut first_state = None;''')
    old='I::PersistentHash { .. } => std.sha2_256(layouter, &bytes)?.to_vec(),'
    edit(vm,old,'''I::PersistentHash { inputs: ops, .. } => {
                            let mut lens = Vec::new();
                            let (mut width, mut n) = (0usize, 0usize);
                            for atom in alignment.0.iter() {
                                if let AlignmentSegment::Atom(AlignmentAtom::Bytes { length }) = atom {
                                    let len = *length as usize;
                                    if len == 0 || len > 64 - width { break; }
                                    width += len;
                                    n += len.div_ceil(FR_BYTES_STORED);
                                    lens.push(len);
                                    if width == 64 { break; }
                                } else { break; }
                            }
                            if width == 64 && n <= ops.len() && bytes.len() >= 64 {
                                let key = (lens, ops[..n].to_vec());
                                if first_key.as_ref() != Some(&key) {
                                    first_state = None;
                                    first_key = Some(key);
                                }
                                std.sha2_256_shared(layouter, &bytes, &mut first_state)?.to_vec()
                            } else {
                                std.sha2_256(layouter, &bytes)?.to_vec()
                            }
                        },''')

if __name__=='__main__':
    assert __debug__
    install(Path(sys.argv[1]), Path(sys.argv[2]) if len(sys.argv)>2 else Path.home()/'.cargo')
