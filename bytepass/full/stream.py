"""Specialize the pinned prover for low-memory offline runs. No change to circuit or verifier."""
from pathlib import Path
import hashlib, sys, tarfile, subprocess, tomllib
assert __debug__
here=Path(__file__).resolve().parent
out=Path(sys.argv[1]).resolve()
if not out.exists():
    subprocess.run([sys.executable,'-IB',here/'enable.py',out],check=True)
label="midnight-proofs-0.8.3"
p=out/label
dep,=[d for d in tomllib.loads((here.parent/'host/Cargo.lock').read_text())["package"] if d["name"]=="midnight-proofs"]
archive=next((Path.home()/'.cargo/registry/cache').glob('*/'+label+'.crate'))
assert hashlib.sha256(archive.read_bytes()).hexdigest()==dep["checksum"]
with tarfile.open(archive) as t:
    t.extractall(out,filter="data")
f=out/'Cargo.toml'
if label not in f.read_text():
    with f.open('a') as h:
        h.write('midnight-proofs = { path = "'+label+'" }\n')
def edit(file,old,new):
    s=file.read_text()
    assert s.count(old)==1,(str(file),old,s.count(old))
    file.write_text(s.replace(old,new))
def region(file,start,end,new):
    s=file.read_text()
    i=s.index(start)
    j=s.index(end,i+len(start))
    file.write_text(s[:i]+new+s[j:])

# Traces use original blinding factors, full domain and ordering. The temporary domain
# object is used only for the forward evaluation of one residue class of extended rows.
poly=p/'src/poly'
plonk=p/'src/plonk'
f=poly/'domain.rs'

edit(f,'        self.distribute_powers_zeta(&mut a.values, true);','''        if self.g_coset == F::ZETA {
            self.distribute_powers_zeta(&mut a.values, true);
        } else {
            assert_eq!(self.extended_k, self.k);
            parallelize(&mut a.values, |part, start| {
                let mut factor = self.g_coset.pow_vartime([start as u64]);
                for value in part {
                    *value *= factor;
                    factor *= self.g_coset;
                }
            });
        }''')
# Do not allocate a denominator table over all columns at once.
region(poly/'mod.rs','    let mut assigned_denominators:', '\n}\n\nimpl<F: Field> Polynomial<Rational', '''    assigned.into_iter().map(|poly| {
        let mut denoms: Vec<_> = poly.iter().map(|v| v.denominator()).collect();
        denoms.iter_mut().filter_map(|d| d.as_mut()).batch_invert();
        poly.invert(denoms.into_iter().map(|d| d.unwrap_or(F::ONE)))
    }).collect()''')

# Only fixed evaluations and permutations are written by the original serializer.
# The expanded arrays are caches. Do not construct them in either in-memory path.
for source in ['keygen.rs','mod.rs']:
    f=plonk/source
    indent='    ' if source=='keygen.rs' else '        '
    region(f,indent+'let fixed_cosets = fixed_polys',indent+'let permutation',
           indent+'let fixed_cosets = Vec::new();\n')
    s=f.read_text()
    original=next(line for line in s.splitlines() if ' = compute_lagrange_polys(&vk,' in line)
    edit(f,original,indent+'let [l0, l_last, l_active_row] = std::array::from_fn(|_| Polynomial::init(0));')
f=plonk/'keygen.rs'
edit(f,'    let n = vk.domain.n as usize;\n    let mut assembly', '''    let n = vk.domain.n as usize;
    eprintln!("layout,n={},fixed={},selectors={},advice={},lookup={},ext={}",n,cs.num_fixed_columns,cs.num_selectors,cs.num_advice_columns,cs.lookups.len(),vk.domain.extended_len());
    let mut assembly''')
edit(f,'    let permutation_pk = assembly.permutation.build_pk::<F>(&vk.domain, &cs.permutation);','''    eprintln!("phase,pk.permutation");
    let permutation_pk = assembly.permutation.build_pk::<F>(&vk.domain, &cs.permutation);
''')
f=plonk/'permutation/keygen.rs'
edit(f,'        build_pk::<_>(domain, p, |i, j| self.mapping[i][j])','''        let mapping = self.mapping;
        drop(self.aux);
        drop(self.sizes);
        build_pk::<_>(domain, p, move |i,j| mapping[i][j])''')
edit(f,'    let (polys, cosets) = compute_polys_and_cosets::<F>(domain, p, &permutations);','''    drop(deltaomega);
    drop(mapping);
    let (polys, cosets) = compute_polys_and_cosets::<F>(domain, p, &permutations);''')
region(f,'    let mut polys = vec![domain.empty_coeff(); p.columns.len()];','    (polys, cosets)', '''    assert_eq!(permutations.len(), p.columns.len());
    let polys = permutations.iter().map(|poly| domain.lagrange_to_coeff(poly.clone())).collect();
    let cosets = Vec::new();
''')

# Original numerator evaluator, including rotations, permutation, all lookups and trash.
f=plonk/'prover.rs'
original=f.read_text()
i=original.index('    // Calculate the advice and instance cosets')
j=original.index('\n}',i)
evaluate=original[i:j].replace('pk.vk.get_domain().coeff_to_extended','tile.coeff_to_extended')
evaluate=evaluate.replace('    pk.ev.evaluate_numerator', '    let numerator = pk.ev.evaluate_numerator')
for x,y in [('&pk.vk.domain,','&tile,'),('&pk.fixed_cosets,','&fixed,'),('&pk.permutation.cosets,','&sigma,'),('&pk.l0,','&l0,'),('&pk.l_last,','&last,'),('&pk.l_active_row,','&active,')]:
    assert x in evaluate
    evaluate=evaluate.replace(x,y)
edit(f,original[i:j],'''    let domain = &pk.vk.domain;
    let n = domain.n as usize;
    let mut result = domain.empty_extended();
    let step = domain.extended_len()/n;
    let mut tile = crate::poly::EvaluationDomain::<F>::new(2,domain.k());
    assert_eq!(tile.extended_len(), n);
    assert_eq!(tile.get_extended_omega(), domain.get_omega());
    for r in 0..step {
        eprintln!("phase,numerator,{r},{step}");
        tile.g_coset = domain.g_coset * domain.get_extended_omega().pow_vartime([r as u64]);
        let lift = |p: &Polynomial<F,Coeff>| tile.coeff_to_extended(p.clone());
        let fixed: Vec<_> = pk.fixed_polys.iter().map(lift).collect();
        let sigma: Vec<_> = pk.permutation.polys.iter().map(lift).collect();
        let indicator = |from: usize, to: usize| {
            let mut l = tile.empty_lagrange();
            l.values[from..to].fill(F::ONE);
            tile.coeff_to_extended(tile.lagrange_to_coeff(l))
        };
        let end = n - 1 - pk.vk.cs.blinding_factors();
        let l0 = indicator(0,1);
        let last = indicator(end,end+1);
        let active = indicator(0,end);
''' + evaluate + ''';
        for i in 0..n { result[i*step+r] = numerator[i]; }
    }
    eprintln!("phase,numerator.done");
    result''')
for tag,prefix in [('trace','let trace = compute_trace('),('permuted','let lookups: Vec<Vec<lookup::prover::Permuted<F>>>'),('products','let permutations: Vec<permutation::prover::Committed<F>>'),('trace.fft','let advice_polys = advice\n'),('open','let queries = compute_queries(')]:
    edit(f,prefix,'eprintln!("phase,'+tag+'");\n    '+prefix)
edit(f,'advice_polys: vec![domain.empty_lagrange(); meta.num_advice_columns]', 'advice_polys: vec![Polynomial::init(0); meta.num_advice_columns]')
# Record VK/PK phases individually with a monotonic timer. Restrict proof mode to
# the prior small controls and an explicit k20 opt-in. Delegate replay to stock.
f=out/'src/main.rs'
if 'let vk_time' not in f.read_text():
    edit(f,'k == 20 && env::var', '(k == 20 || k <= 18) && env::var')
    edit(f,'    eprintln!("phase,pk");','''    let vk_time = ms(t);
    eprintln!("phase,pk,vk_ms={vk_time:.3}");''')
    edit(f,'    let keygen = ms(t);','''    let keygen = ms(t);
    eprintln!("phase,pk.done,pk_ms={:.3}",keygen - vk_time);''')
    edit(f,'    let pinned = Local','    drop(vk);\n    let pinned = Local')
print('Prepared',out)
# Expose the VM's existing preprocessor in this test build for independent instance export.
vm=out/'midnight-zkir-3.2.0/src/ir_vm.rs'
if 'pub(crate) fn preprocess(' in vm.read_text():
    edit(vm,'pub(crate) fn preprocess(', 'pub fn preprocess(')
if 'args[0] == "instance"' not in f.read_text():
    edit(f,'    if args[0] == "encode" {','''    if args[0] == "instance" {
        let p: ProofPreimage = tagged_deserialize(&fs::read(&args[2]).unwrap()[..]).unwrap();
        let data = rel.preprocess(&p).unwrap();
        let bytes: Vec<u8> = data.pis.iter().flat_map(|x| x.to_bytes_le()).collect();
        fs::write(&args[3], bytes).unwrap();
        return;
    }
    if args[0] == "encode" {''')
