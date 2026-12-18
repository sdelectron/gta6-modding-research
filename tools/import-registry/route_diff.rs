//! Reconcile two independent, tab-delimited inventories by library and exact symbol.
//! Counts describe routing only. No binding or execution is attempted.
//!
//! `route_diff [--fail-on-change] <before.tsv> <after.tsv>`
//!
//! The two files must cover exactly the same symbols, or the comparison
//! is refused: a route table that quietly lost rows would otherwise read
//! as a clean bill of health. Library names compare case-insensitively
//! and symbols do not, because that is how the loader treats them, and
//! an ordinal (`#1`) is not the symbol `1`.
//!
//! Without the flag this prints the transition counts and exits zero,
//! which is what you want while investigating. With `--fail-on-change`
//! any symbol that moved route exits nonzero, which is what you want in
//! CI. A handler that stops registering shows up here as a move to
//! `unregistered`, and one that changes hands shows up as a move between
//! modules -- both are worth a human saying "yes, that was on purpose".
//!
//! Standalone on purpose: `rustc --edition 2021 route_diff.rs`, or drop
//! it in as an example. Tests: `rustc --edition 2021 --test route_diff.rs`.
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
    let fail_on_change = args.get(1).is_some_and(|a| a == "--fail-on-change");
    let first = if fail_on_change { 2 } else { 1 };
    if args.len() != first + 2 {
        return Err("usage: route_diff [--fail-on-change] <before.tsv> <after.tsv>".into());
    }
    let read = |i: usize| parse(&fs::read_to_string(&args[i]).map_err(|e| e.to_string())?);
    let a = read(first)?;
    let b = read(first + 1)?;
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
    let moved: Vec<_> = a
        .iter()
        .filter(|(k, x)| *x != &b[*k])
        .map(|((library, symbol), x)| format!("{library} {symbol}: {x} -> {}", b[&(library.clone(), symbol.clone())]))
        .collect();
    if moved.is_empty() {
        println!("no symbol changed route");
        return Ok(());
    }
    println!("{} symbol(s) changed route:", moved.len());
    for line in &moved {
        println!("  {line}");
    }
    if fail_on_change {
        return Err(format!("{} symbol(s) changed route", moved.len()));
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
