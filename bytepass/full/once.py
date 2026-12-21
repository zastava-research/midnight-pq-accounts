"""One-use in-memory proving key for the pinned full-program experiment only."""
import runpy, subprocess, sys
from pathlib import Path
assert __debug__
out=Path(sys.argv[1]).resolve()
assert not out.exists(), "Use a fresh private build directory"
scope=runpy.run_path(str(Path(__file__).with_name('stream.py')))
edit,region,p,plonk=(scope[n] for n in ('edit','region','p','plonk'))
# Serialization writes Lagrange values. They are the only representation needed up
# through compute_trace. Move each column into the FFT only after its last use.
region(plonk/'keygen.rs','    let fixed_polys: Vec<_> =','    let fixed_cosets', '    let fixed_polys = Vec::new();\n')
region(plonk/'permutation/keygen.rs','    let polys = permutations.iter()', '    let cosets = Vec::new();', '    let polys = Vec::new();\n')
# Delay two lookup IFFTs until after the grand product, preserving the commitments.
f=plonk/'lookup/prover.rs'
for role in ('input','table'):
    edit(f, f'    permuted_{role}_poly: Polynomial<F, Coeff>,\n','')
    edit(f, f'            permuted_{role}_poly,\n        '+('    compressed_table_expression,' if role=='input' else '})'),
         ('            compressed_table_expression,' if role=='input' else '        })'))
    edit(f, f'permuted_{role}_poly: self.permuted_{role}_poly,',
         f'permuted_{role}_poly: pk.vk.domain.lagrange_to_coeff(self.permuted_{role}_expression),')
region(f, '        // Closure to construct commitment', '        // Hash permuted input commitment',
'''        let permuted_input_commitment = CS::commit_lagrange(params, &permuted_input_expression);
        let permuted_table_commitment = CS::commit_lagrange(params, &permuted_table_expression);
''')

# Keep the transcript and polynomial order. Borrow query polynomials and copy
# only the current multiplicand, as opposed to a full additional copy of every query.
f=p/'src/poly/kzg/mod.rs'
edit(f,'push(com_data.commitment.poly.clone());','push(com_data.commitment.poly);')
edit(f,'                inner_product(polys, x1)','''                polys.iter().zip(x1).map(|(p,s)| (**p).clone()*s)
                    .reduce(|a,b| a+b).unwrap()''')
edit(f,'                .zip(q_polys.clone())','                .zip(q_polys.iter())')
edit(f,'            let q_polys: Vec<_> = order.iter().map(|&i| q_polys[i].clone()).collect();',
'''            let mut slots: Vec<_> = q_polys.into_iter().map(Some).collect();
            let q_polys: Vec<_> = order.iter().map(|&i| slots[i].take().unwrap()).collect();''')

def sibling(f,start,end,edits,indent=''):
    source=f.read_text()
    i=source.index(start)
    j=source.index(end,i)+len(end)
    fn=source[i:j]
    for old,new,count in edits:
        assert fn.count(old)==count,(str(f),old,fn.count(old))
        fn=fn.replace(old,new)
    f.write_text(source[:j]+'\n\n'+indent+'/// Research runner consuming a fresh in-memory key.\n'+fn+source[j:])

f=plonk/'prover.rs'
sibling(f,'pub fn create_proof<','\n}',[
    ('pub fn create_proof<','pub fn create_proof_once<',1),
    ('pk: &ProvingKey<F, CS>,','mut pk: ProvingKey<F, CS>,',1),
    ('\n        pk,','\n        &pk,',2),
    ('    finalise_proof(','''    eprintln!("phase,pk.to_coeff");
    assert!(pk.fixed_polys.is_empty() && pk.permutation.polys.is_empty());
    let domain = pk.vk.get_domain();
    pk.fixed_polys = std::mem::take(&mut pk.fixed_values).into_iter()
        .map(|column| domain.lagrange_to_coeff(column)).collect();
    pk.permutation.polys = std::mem::take(&mut pk.permutation.permutations).into_iter()
        .map(|column| domain.lagrange_to_coeff(column)).collect();
    finalise_proof(''',1),
])
# Keep the original API closed for the reduced key. Use the single fresh-key entry point only.
edit(f,'pub fn create_proof<','pub fn create_proof<')
edit(f,'    eprintln!("phase,trace");\n    let trace = compute_trace(\n        params,\n        pk,',
     '    assert!(!pk.fixed_polys.is_empty(), "use one-shot key API");\n    let trace = compute_trace(\n        params,\n        pk,')
stdlib=out/'midnight-zk-stdlib-2.4.0/src'
sibling(stdlib/'utils/plonk_api.rs','            pub fn prove<H>(', '\n            }',[
    ('pub fn prove<H>(', 'pub fn prove_once<H>(',1),
    ('pk: &ProvingKey<','pk: ProvingKey<',1),
    ('create_proof::<','midnight_proofs::plonk::create_proof_once::<',1),
], '            ')
sibling(stdlib/'lib.rs','pub fn prove<R: Relation, H: TranscriptHash>(', '\n}',[
    ('pub fn prove<','pub fn prove_once<',1),
    ('pk: &MidnightPK<R>,','pk: MidnightPK<R>,',1),
    ('::prove::<H>(', '::prove_once::<H>(',1),
    ('&pk.pk,','pk.pk,',1),
])
f=out/'src/main.rs'
region(f,'    let pinned = Local','        let name = std::path', '''    assert_eq!(args.len(), 4);
    {
        let f = &args[3];
''')
region(f,'    let (proof, pi, skips) = run(', '        let elapsed = ms(t);','''        let preproc = rel.preprocess(&pre).unwrap();
        let pi = preproc.pis.clone();
        let skips = preproc.pi_skips.clone();
        let proof = z::prove_once::<_,TranscriptHash>(&params, pk, &rel, &pi, preproc, OsRng).unwrap();
''')
edit(f,'|x| x.0.to_bytes_le()', '|x| x.to_bytes_le()')
edit(f,'&proof.0).unwrap();','&proof).unwrap();')
edit(f,'proof.0.len(),','proof.len(),')
