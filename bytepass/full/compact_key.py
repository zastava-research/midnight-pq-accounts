"""One-shot key, with lossless run encoding of fixed columns between prover phases."""
from pathlib import Path
import runpy, sys
assert __debug__
scope=runpy.run_path(str(Path(__file__).with_name('once.py')))
out=scope['out']
f=out/'midnight-proofs-0.8.3/src/plonk/prover.rs'
edit,region,sibling=[scope[k] for k in ('edit','region','sibling')]
# Keep only the fixed columns as runs while evaluating each numerator stripe.
# No private witness data is compressed or used in the run boundaries.
region(f,'    pk.fixed_polys = std::mem::take', '    pk.permutation.polys =','')
edit(f, '    let domain = pk.vk.get_domain();\n    pk.permutation.polys', '''    let domain = pk.vk.get_domain();
    let runs = std::mem::take(&mut pk.fixed_values).into_iter().map(|column| {
        let mut v = Vec::<(u32,F)>::new();
        for x in column.values {
            if let Some((count,last))=v.last_mut() {
                if *last==x { *count=count.checked_add(1).unwrap(); continue; }
            }
            v.push((1,x));
        }
        v.shrink_to_fit();
        v
    }).collect::<Vec<_>>();
    eprintln!("phase,fixed_runs,{}",runs.iter().map(|x| x.len()).sum::<usize>());
    pk.permutation.polys''')
edit(f,'    finalise_proof(\n        params,\n        &pk,','    finalise_compressed(\n        params,\n        pk, runs,')
edit(f,'    let nu_poly = compute_nu_poly(pk, &trace);','    let nu_poly = compute_nu_poly(pk, &trace, None);')
sibling(f,"pub(crate) fn finalise_proof<'a", '\n}',[
    ('pub(crate) fn finalise_proof','pub(crate) fn finalise_compressed',1),
    ("pk: &'a ProvingKey<F, CS>,","mut key: ProvingKey<F, CS>, runs: Vec<Vec<(u32,F)>>,",1),
    ('''    let domain = pk.get_vk().get_domain();

    let nu_poly = compute_nu_poly(pk, &trace, None);''','''    let nu_poly = compute_nu_poly(&key, &trace, Some(&runs));
    let domain = key.vk.get_domain();
    key.fixed_polys=runs.into_iter().map(|v| decode_fixed(domain,&v)).collect();
    let pk=&key;''',1)
])
edit(f, 'pub(super) fn compute_nu_poly<', '''fn decode_fixed<F: WithSmallOrderMulGroup<3>>(
    domain:&crate::poly::EvaluationDomain<F>, runs:&[(u32,F)]
) -> Polynomial<F,Coeff> {
    let mut col=domain.empty_lagrange();
    let mut n=0;
    for &(count,x) in runs {
        let end=n+count as usize;
        col.values[n..end].fill(x);
        n=end;
    }
    assert_eq!(n,domain.n as usize);
    domain.lagrange_to_coeff(col)
}

pub(super) fn compute_nu_poly<''')
edit(f, '    trace: &ProverTrace<F>,\n) -> Polynomial<F, ExtendedLagrangeCoeff>', '''    trace: &ProverTrace<F>,
    runs: Option<&[Vec<(u32,F)>]>,
) -> Polynomial<F, ExtendedLagrangeCoeff>''')
edit(f,'        let fixed: Vec<_> = pk.fixed_polys.iter().map(lift).collect();','''        let fixed: Vec<_> = match runs {
            Some(columns)=>columns.iter()
                .map(|column|tile.coeff_to_extended(decode_fixed(domain,column))).collect(),
            None=>pk.fixed_polys.iter().map(lift).collect()
        };''')
