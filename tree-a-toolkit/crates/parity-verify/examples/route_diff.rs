//! Reconcile two independent, tab-delimited inventories by library and exact symbol.
//! Counts describe routing only. No binding or execution is attempted.
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
};
type Inventory = BTreeMap<(String, String), String>;
fn parse(text: &str) -> Result<Inventory, String> {
    let mut lines = text.lines();
    if lines.next() != Some("library\tsymbol\troute") {
        return Err("header".into());
    }
    let mut out = Inventory::new();
    for line in lines {
        let v: Vec<_> = line.split('\t').collect();
        if v.len() != 3 || v.iter().any(|x| x.trim() != *x || x.is_empty()) {
            return Err("invalid row".into());
        }
        if out
            .insert(
                (v[0].to_ascii_lowercase(), v[1].to_owned()),
                v[2].to_owned(),
            )
            .is_some()
        {
            return Err("duplicate".into());
        }
    }
    if out.is_empty() {
        return Err("empty inventory".into());
    }
    Ok(out)
}
fn compare(a: &Inventory, b: &Inventory) -> Result<BTreeMap<(String, String), usize>, String> {
    if !a.keys().eq(b.keys()) {
        return Err("different symbol populations".into());
    }
    let mut changes = BTreeMap::new();
    for (key, old) in a {
        *changes.entry((old.clone(), b[key].clone())).or_default() += 1
    }
    Ok(changes)
}
fn main() -> Result<(), String> {
    let args: Vec<_> = env::args().collect();
    if args.len() != 3 {
        return Err("expected two TSV inventories".into());
    }
    let read = |i: usize| parse(&fs::read_to_string(&args[i]).map_err(|e| e.to_string())?);
    let a = read(1)?;
    let b = read(2)?;
    let counts = compare(&a, &b)?;
    println!("unique_symbols={}", a.len());
    for ((x, y), n) in counts {
        println!("{x} -> {y} {n}")
    }
    let routes: BTreeSet<_> = a.values().chain(b.values()).collect();
    for r in routes {
        let mut enter = 0;
        let mut leave = 0;
        for (k, x) in &a {
            let y = &b[k];
            if x != y {
                enter += usize::from(y == r);
                leave += usize::from(x == r)
            }
        }
        println!("{r} entered={enter} left={leave}")
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    const SAMPLE: &str = "library\tsymbol\troute\nlib\tFn\thost\nlib\t#1\tother";
    #[test]
    fn duplicates() {
        assert!(parse(&format!("{SAMPLE}\nLIB\tFn\tx")).is_err())
    }
    #[test]
    fn case_sensitive() {
        assert!(
            compare(
                &parse(SAMPLE).unwrap(),
                &parse(&SAMPLE.replace("Fn", "fn")).unwrap()
            )
            .is_err()
        )
    }
    #[test]
    fn swaps() {
        let a = parse(SAMPLE).unwrap();
        let b = parse("library\tsymbol\troute\nLIB\t#1\thost\nLIB\tFn\tother").unwrap();
        assert_eq!(
            compare(&a, &b)
                .unwrap()
                .keys()
                .filter(|(x, y)| x != y)
                .count(),
            2
        )
    }
    #[test]
    fn ordinal_distinct() {
        assert_eq!(
            parse("library\tsymbol\troute\nx\t#1\ta\nx\t1\tb")
                .unwrap()
                .len(),
            2
        )
    }
}
