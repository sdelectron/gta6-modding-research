use std::{env, fs, path::Path};
type R<T> = Result<T, String>;
fn one<'a>(mut it: impl Iterator<Item = &'a str>) -> R<&'a str> {
    let line = it.next().ok_or("missing record")?;
    if it.next().is_some() {
        return Err("ambiguous record".into());
    }
    Ok(line)
}
fn field(line: &str, key: &str) -> R<i64> {
    let prefix = format!("{key}=");
    number(one(line
        .split_whitespace()
        .filter_map(|s| s.strip_prefix(&prefix)))?)
}
fn number(s: &str) -> R<i64> {
    s.parse::<u32>()
        .map(i64::from)
        .map_err(|_| "invalid count".to_owned())
}
fn compare(name: &str, size: i64, b: &str, p: &str) -> R<String> {
    let tag = format!("{name}:");
    let row = one(b
        .lines()
        .filter(|s| s.split_whitespace().take(2).eq(["bound", tag.as_str()])))?;
    let words: Vec<_> = row.split_whitespace().collect();
    if words.len() != 10
        || [words[3], words[5], words[7], words[9]] != ["hle,", "host,", "title,", "missing"]
    {
        return Err("binding format".into());
    }
    let (hle, host, title, missing) = (
        number(words[2])?,
        number(words[4])?,
        number(words[6])?,
        number(words[8])?,
    );
    let load = one(p.lines().filter(|s| s.starts_with("[PE_LOAD] ")))?;
    if !load.contains(&format!("\\{name} ")) || field(load, "size")? != size {
        return Err("input identity mismatch".into());
    }
    let total = field(load, "imports")?;
    let log = one(p.lines().filter(|s| s.starts_with("[HLE_IMPORTS] ")))?;
    let implemented = field(log, "hle_implemented")?;
    let pending = field(log, "hle_unimplemented")?;
    let win = field(log, "host_win32")?;
    let companion = field(log, "title_dll")?;
    let unknown = field(log, "unknown_unimpl")?;
    if total == 0
        || hle + host + title + missing != total
        || implemented + pending + win + companion + unknown != total
    {
        return Err("inconsistent import totals".into());
    }
    Ok(format!(
        "reported imports={total}\nreference hle={hle} host={host} companion={title} missing={missing}\nlocal implemented={implemented} pending={pending} host={win} companion={companion} unknown={unknown}\nhost_count_delta={:+}\nAggregate reports only. Symbol identity, behavior and log-to-build identity unconfirmed.",
        win - host
    ))
}
fn main() -> R<()> {
    let a: Vec<_> = env::args().collect();
    if a.len() != 5 {
        return Err("usage: binding_review image expected_sha256 reference_log local_log".into());
    }
    let path = Path::new(&a[1]);
    let data = fs::read(path).map_err(|e| e.to_string())?;
    if !data.starts_with(b"MZ") || !parity_verify::sha256_hex(&data).eq_ignore_ascii_case(&a[2]) {
        return Err("unexpected image".into());
    }
    let read = |i: usize| fs::read_to_string(&a[i]).map_err(|e| e.to_string());
    println!(
        "input_sha256={}\n{}",
        a[2],
        compare(
            path.file_name().and_then(|n| n.to_str()).ok_or("name")?,
            data.len() as i64,
            &read(3)?,
            &read(4)?
        )?
    );
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    const B: &str = "bound demo.exe: 2 hle, 1 host, 0 title, 0 missing";
    const P: &str = "[PE_LOAD] path=D:\\demo.exe size=42 imports=3\n[HLE_IMPORTS] hle_implemented=0 hle_unimplemented=1 title_dll=0 host_win32=2 unknown_unimpl=0";
    #[test]
    fn difference() {
        assert!(compare("demo.exe", 42, B, P).unwrap().contains("delta=+1"))
    }
    #[test]
    fn mixed() {
        assert!(compare("demo.exe", 42, B, &format!("{P}\n{P}")).is_err())
    }
    #[test]
    fn mismatch() {
        assert!(compare("demo.exe", 42, B, &P.replace("imports=3", "imports=4")).is_err())
    }
    #[test]
    fn wrong_file() {
        assert!(compare("demo.exe", 41, B, P).is_err())
    }
}
