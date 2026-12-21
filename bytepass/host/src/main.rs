//! Offline Midnight v3 laboratory. Test parameters, synthetic calls only.
use midnight_curves::{Bls12, Fq};
use midnight_proofs::poly::commitment::Params;
use midnight_proofs::{
    poly::kzg::params::{ParamsKZG, ParamsVerifierKZG},
    utils::SerdeFormat,
};
use midnight_serialize::{tagged_deserialize, tagged_serialize};
use midnight_transient_crypto::proofs::{
    ParamsProver, ParamsProverProvider, ProofPreimage, ProverKey, TranscriptHash, Zkir,
};
use midnight_zk_stdlib as z;
use midnight_zkir::IrSource;
use rand::rngs::OsRng;
use std::{
    env, fs,
    future::Future,
    io::{self, Write},
    sync::Arc,
    task::{Context, Poll, Waker},
    time::Instant,
};
struct Local(ParamsProver);
impl ParamsProverProvider for Local {
    async fn get_params(&self, k: u8) -> io::Result<ParamsProver> {
        assert_eq!(self.0.as_ref().max_k(), k as u32);
        Ok(self.0.clone())
    }
}
// No async IO. The in-memory parameter provider must resolve on first poll.
fn run<T>(f: impl Future<Output = T>) -> T {
    match std::pin::pin!(f).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(x) => x,
        Poll::Pending => panic!("unexpected IO"),
    }
}
#[derive(Default)]
struct Count(usize);
impl Write for Count {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0 += data.len();
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.
}
fn main() {
    let args: Vec<_> = env::args().skip(1).collect();
    let fmt = SerdeFormat::Processed;
    if args[0] == "verify" {
        let vk = z::MidnightVK::read(&mut &fs::read("vk").unwrap()[..], fmt).unwrap();
        let params =
            ParamsVerifierKZG::<Bls12>::read(&mut &fs::read("params").unwrap()[..], fmt).unwrap();
        for name in &args[1..] {
            let pi = fs::read(format!("{name}.pi")).unwrap();
            assert_eq!(pi.len() % 32, 0);
            let pi: Vec<Fq> = pi
                .chunks_exact(32)
                .map(|a| Fq::from_bytes_le(a.try_into().unwrap()).unwrap())
                .collect();
            let proof = fs::read(format!("{name}.proof")).unwrap();
            let verify =
                |x: &Vec<Fq>| z::verify::<IrSource, TranscriptHash>(&params, &vk, x, None, &proof);
            let t = Instant::now();
            verify(&pi).unwrap();
            let elapsed = ms(t);
            for j in [0, 1, pi.len() - 1] {
                let mut other = pi.clone();
                other[j] += Fq::from(1u64);
                assert!(verify(&other).is_err());
            }
            println!("verify,{name},{elapsed:.4},3");
        }
        return;
    }
    let rel = if args[1].ends_with(".bzkir") {
        tagged_deserialize::<IrSource>(&fs::read(&args[1]).unwrap()[..]).unwrap()
    } else {
        IrSource::load(fs::File::open(&args[1]).unwrap()).unwrap()
    };
    if args[0] == "encode" {
        tagged_serialize(&rel, fs::File::create(&args[2]).unwrap()).unwrap();
        return;
    }
    if args[0] == "check" {
        for f in &args[2..] {
            let p: ProofPreimage = tagged_deserialize(&fs::read(f).unwrap()[..]).unwrap();
            let skips = p.check(&rel).unwrap();
            println!("ok,{},{}", p.inputs.len(), skips.len());
        }
        return;
    }
    let k = args[2].parse::<u32>().unwrap();
    if args[0] == "size" {
        let t = Instant::now();
        let m = z::cost_model(&rel, Some(k));
        println!(
            "size,{k},{},{},{},{},{},{:.3}",
            m.k,
            m.rows,
            m.table_rows,
            m.nb_unusable_rows,
            rel.instructions.len(),
            ms(t)
        );
        return;
    }
    assert_eq!(args[0], "prove");
    assert!(k <= 18);
    let t = Instant::now();
    let params = ParamsKZG::<Bls12>::unsafe_setup(k, OsRng);
    let setup = ms(t);
    let t = Instant::now();
    let vk = z::setup_vk(&params, &rel);
    let pk = z::setup_pk(&rel, &vk);
    let keygen = ms(t);
    let mut v = vec![];
    vk.write(&mut v, fmt).unwrap();
    fs::write("vk", &v).unwrap();
    let mut pv = vec![];
    params.verifier_params().write(&mut pv, fmt).unwrap();
    fs::write("params", &pv).unwrap();
    let mut count = Count::default();
    let t = Instant::now();
    pk.write(&mut count, fmt).unwrap();
    println!(
        "setup,{k},{setup:.3},{keygen:.3},{},{},{},{:.3}",
        pv.len(),
        v.len(),
        count.0,
        ms(t)
    );
    let pinned = Local(ParamsProver(Arc::new(params)));
    let key = ProverKey::<IrSource>::from_raw(pk);
    for f in &args[3..] {
        let name = std::path::Path::new(f)
            .file_stem()
            .unwrap()
            .to_str()
            .unwrap();
        let pre: ProofPreimage = tagged_deserialize(&fs::read(f).unwrap()[..]).unwrap();
        let t = Instant::now();
        let checks = pre.check(&rel).unwrap();
        let check = ms(t);
        let t = Instant::now();
        let (proof, pi, skips) = run(rel.prove(OsRng, &pinned, key.clone(), &pre)).unwrap();
        let elapsed = ms(t);
        assert_eq!(checks, skips);
        let pi: Vec<u8> = pi.iter().flat_map(|x| x.0.to_bytes_le()).collect();
        fs::write(format!("{name}.pi"), &pi).unwrap();
        fs::write(format!("{name}.proof"), &proof.0).unwrap();
        println!(
            "prove,{name},{check:.3},{elapsed:.3},{},{}",
            proof.0.len(),
            pi.len()
        );
    }
}
