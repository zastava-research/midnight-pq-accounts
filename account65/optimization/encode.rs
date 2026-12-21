use std::{env,fs::File,io::{BufReader, BufWriter, Write}};
use midnight_serialize::tagged_serialize;
use midnight_zkir::IrSource;
fn main() {
    let a: Vec<_> = env::args().skip(1).collect();
    assert_eq!(a[0], "encode");
    let ir = IrSource::load(BufReader::new(File::open(&a[1]).unwrap())).unwrap();
    let mut dst = BufWriter::new(File::create(&a[2]).unwrap());
    tagged_serialize(&ir, &mut dst).unwrap();
    dst.flush().unwrap();
}
