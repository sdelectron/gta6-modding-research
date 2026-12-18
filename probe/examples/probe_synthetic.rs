//! Probe the synthetic reference, or any library exporting the same two
//! signatures. Usage: probe_synthetic <library> [--buggy]
//! `--buggy` swaps in a candidate with a classic overflow bug so you can
//! see what a counterexample looks like.
use differential_probe::*;
use std::path::Path;
fn candidate_align(value:u32, alignment:u32, buggy:bool)->u32{
    if alignment<=1 {return value}
    let mask=alignment-1;
    if buggy { value.wrapping_add(mask) & !mask } else { value.saturating_add(mask) & !mask }
}
fn candidate_hash(value:u32)->u32{ let mut h=0x811c9dc5u32;
    for b in value.to_le_bytes(){h^=b as u32; h=h.wrapping_mul(0x01000193);} h }
fn main()->Result<(),String>{
    let args:Vec<String>=std::env::args().collect();
    let path=args.get(1).ok_or("usage: probe_synthetic <library> [--buggy]")?;
    let buggy=args.iter().any(|a|a=="--buggy");
    let lib=Library::open(Path::new(path))?;
    let align: extern "C" fn(u32,u32)->u32 = unsafe{lib.symbol("align_up_saturating")?};
    let hash: extern "C" fn(u32)->u32 = unsafe{lib.symbol("hash_u32")?};
    let mut s=Suite::new("align_up_saturating");
    for &v in &u32_cases(0xC0FFEE,2000){ for a in [0,1,2,16,64,4096,65536]{
        s.check_eq("grid",&format!("value={v} alignment={a}"),align(v,a),candidate_align(v,a,buggy)); } }
    let mut h=Suite::new("hash_u32");
    for &v in &u32_cases(42,5000){ h.check_eq("seeded",&format!("value={v}"),hash(v),candidate_hash(v)); }
    let mut clean=true;
    for r in [s.finish(),h.finish()]{ clean&=r.is_clean();
        println!("{}: {}/{} agreed, {} discrepancies",r.function,r.passed,r.total,r.discrepancies.len());
        for d in r.discrepancies.iter().take(5){println!("  counterexample {} -> reference {} vs candidate {}",d.input,d.reference,d.candidate);} }
    if clean {println!("clean on these cases (that is all it means)"); Ok(())}
    else {Err("discrepancies found; see counterexamples above".into())}
}
