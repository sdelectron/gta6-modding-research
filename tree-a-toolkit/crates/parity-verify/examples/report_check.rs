use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
};
type Res<T> = Result<T, String>;
fn rows<'a>(s: &'a str, fields: &[&str]) -> Res<Vec<Vec<&'a str>>> {
    let mut lines = s.lines();
    let head: Vec<_> = lines
        .next()
        .ok_or("empty report")?
        .trim_start_matches('\u{feff}')
        .split('\t')
        .collect();
    let mut indices = Vec::new();
    for f in fields {
        let matches: Vec<_> = head.iter().enumerate().filter(|(_, x)| *x == f).collect();
        if matches.len() != 1 {
            return Err(format!("missing or ambiguous column {f}"));
        }
        indices.push(matches[0].0);
    }
    let mut seen = BTreeSet::new();
    let mut output = vec![];
    for line in lines {
        let cells: Vec<_> = line.split('\t').collect();
        if cells.len() != head.len() {
            return Err("malformed row".into());
        }
        let row: Vec<_> = indices.iter().map(|i| cells[*i]).collect();
        let key = u64::from_str_radix(row[0], 16).map_err(|_| "invalid address")?;
        if !seen.insert(key) {
            return Err("duplicate address".into());
        }
        output.push(row);
    }
    if output.is_empty() {
        return Err("no rows".into());
    }
    Ok(output)
}
fn count(r: &[&str]) -> Res<u64> {
    let n = r[2].parse::<u64>().map_err(|_| "invalid total")?;
    if n == 0 || r[1] != r[2] || r[3] != "0" {
        return Err("failed or empty cases".into());
    }
    Ok(n)
}
fn check(m: &str, d: &str, o: &str, expected: usize) -> Res<String> {
    let entries = rows(m, &["address", "parity_state"])?;
    if entries.len() != expected {
        return Err("denominator mismatch".into());
    }
    let mut compiled = BTreeSet::new();
    let mut promoted = BTreeSet::new();
    for r in entries {
        match r[1] {
            "compiled" => {
                compiled.insert(r[0]);
            }
            "parity_verified" => {
                compiled.insert(r[0]);
                promoted.insert(r[0]);
            }
            "pseudocode_only" | "translated_unverified" => {}
            _ => return Err("unexpected state".into()),
        }
    }
    let mut probes = BTreeMap::new();
    let mut total = 0u64;
    for r in rows(
        d,
        &["address", "passed", "total", "discrepancies", "verdict"],
    )? {
        if r[4] != "PARITY_VERIFIED" || !promoted.contains(r[0]) {
            return Err("unmatched differential row".into());
        }
        let n = count(&r)?;
        total = total.checked_add(n).ok_or("sum overflow")?;
        probes.insert(r[0], n);
    }
    if probes.len() != promoted.len() {
        return Err("promotion lacks differential row".into());
    }
    let mut missing = Vec::new();
    let mut exact = 0;
    let mut mapped = 0;
    for r in rows(
        o,
        &[
            "address",
            "cases_passed",
            "cases_total",
            "discrepancies",
            "status",
            "prologue_check",
        ],
    )? {
        if !compiled.contains(r[0]) {
            return Err("unmatched offline row".into());
        }
        if matches!(r[4], "NOT_RUN" | "FAILED") && r[1..4] == ["0", "0", "0"] {
            missing.push(r[0]);
        } else if r[4] == "OFFLINE_OK" {
            count(&r)?;
        } else {
            return Err("offline failure".into());
        }
        match r[5] {
            "PROLOGUE_EXACT_MATCH" => exact += 1,
            "VA_MAPPED" => mapped += 1,
            _ => return Err("unrecognized comparison".into()),
        }
    }
    if exact + mapped != compiled.len() {
        return Err("offline coverage mismatch".into());
    }
    if !missing.is_empty() {
        return Err(format!(
            "INCOMPLETE offline_rows={} offline_passed={} untested={} exact_prologues={exact} mapped_only={mapped} differential_rows={} reported_cases={total} below_ten={} missing_ids={}",
            compiled.len(),
            compiled.len() - missing.len(),
            missing.len(),
            probes.len(),
            probes.values().filter(|&&n| n < 10).count(),
            missing.join(",")
        ));
    }
    Ok(format!(
        "manifest={expected} offline={} exact_prologues={exact} mapped_only={mapped} differential_rows={} reported_cases={total} single_case_rows={} below_ten={} evidence=report_consistency_only",
        compiled.len(),
        probes.len(),
        probes.values().filter(|&&v| v == 1).count(),
        probes.values().filter(|&&v| v < 10).count()
    ))
}
fn main() -> Res<()> {
    let args: Vec<_> = env::args().collect();
    if args.len() != 5 {
        return Err("expected manifest differential offline denominator".into());
    }
    let read = |i: usize| fs::read_to_string(&args[i]).map_err(|e| e.to_string());
    println!(
        "{}",
        check(
            &read(1)?,
            &read(2)?,
            &read(3)?,
            args[4].parse().map_err(|_| "invalid denominator")?
        )?
    );
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    const M: &str = "address\tparity_state\n1\tparity_verified\n2\tcompiled";
    const D: &str = "address\tpassed\ttotal\tdiscrepancies\tverdict\n1\t1\t1\t0\tPARITY_VERIFIED";
    const O: &str = "address\tcases_passed\tcases_total\tdiscrepancies\tstatus\tprologue_check\n1\t1\t1\t0\tOFFLINE_OK\tVA_MAPPED\n2\t2\t2\t0\tOFFLINE_OK\tPROLOGUE_EXACT_MATCH";
    #[test]
    fn valid() {
        assert!(check(M, D, O, 2).unwrap().contains("mapped_only=1"))
    }
    #[test]
    fn missing() {
        assert!(check(&M.replace("compiled", "parity_verified"), D, O, 2).is_err())
    }
    #[test]
    fn zero() {
        assert!(check(M, &D.replace("\t1\t1", "\t0\t0"), O, 2).is_err())
    }
    #[test]
    fn duplicate() {
        assert!(check(&M.replace("2\t", "01\t"), D, O, 2).is_err())
    }
    #[test]
    fn failed() {
        assert!(check(M, &D.replace("\t0\t", "\t1\t"), O, 2).is_err())
    }
    #[test]
    fn truncated() {
        assert!(check(M, D, O, 3).is_err())
    }
    #[test]
    fn explicit_not_run() {
        assert!(
            check(
                M,
                D,
                &O.replace("1\t1\t0\tOFFLINE_OK", "0\t0\t0\tNOT_RUN"),
                2
            )
            .unwrap_err()
            .contains("untested=1")
        );
    }
    #[test]
    fn no_offline_cases() {
        assert!(
            check(
                M,
                D,
                &O.replace("1\t1\t0\tOFFLINE_OK", "0\t0\t0\tFAILED"),
                2
            )
            .unwrap_err()
            .contains("untested=1")
        )
    }
}
