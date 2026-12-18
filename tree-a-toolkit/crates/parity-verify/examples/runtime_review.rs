use std::{collections::BTreeMap, env, fs, path::Path};
type R<T> = Result<T, String>;
fn bindings(text: &str) -> R<BTreeMap<String, [u32; 4]>> {
    let mut out = BTreeMap::new();
    for line in text.lines().filter(|s| s.starts_with("bound ")) {
        let t: Vec<_> = line.split_whitespace().collect();
        if t.len() != 10 || [t[3], t[5], t[7], t[9]] != ["hle,", "host,", "title,", "missing"] {
            return Err("unknown binding record".into());
        }
        let mut row = [0; 4];
        for (i, x) in row.iter_mut().enumerate() {
            *x = t[2 + i * 2].parse().map_err(|_| "bad number")?;
        }
        let name = t[1]
            .strip_suffix(':')
            .ok_or("bad image")?
            .to_ascii_lowercase();
        if out.insert(name, row).is_some() {
            return Err("mixed runs".into());
        }
    }
    if out.is_empty() {
        return Err("no bindings".into());
    }
    Ok(out)
}
fn strip(s: &str) -> String {
    let mut clean = String::new();
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\x1b' {
            for x in it.by_ref() {
                if x == 'm' {
                    break;
                }
            }
        } else {
            clean.push(c)
        }
    }
    clean
}
fn main() -> R<()> {
    let a: Vec<_> = env::args().collect();
    if a.len() != 6 {
        return Err("image sha256 stdout stderr inventory".into());
    }
    let image = Path::new(&a[1]);
    let read = |i: usize| fs::read(&a[i]).map_err(|e| e.to_string());
    let digest = parity_verify::sha256_hex(&read(1)?);
    if !digest.eq_ignore_ascii_case(&a[2]) {
        return Err("image changed".into());
    }
    let stdout = read(3)?;
    let stderr = read(4)?;
    let table = bindings(std::str::from_utf8(&stdout).map_err(|_| "invalid log")?)?;
    let name = image
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or("name")?
        .to_ascii_lowercase();
    let total = |r: &[u32; 4]| r.iter().map(|&x| u64::from(x)).sum::<u64>();
    let main_count = total(table.get(&name).ok_or("no main image")?);
    let all = table.values().map(total).sum::<u64>();
    println!(
        "image_sha256={digest}\nstdout_sha256={}\nstderr_sha256={}",
        parity_verify::sha256_hex(&stdout),
        parity_verify::sha256_hex(&stderr)
    );
    println!(
        "images={} main={main_count} companions={} combined={all} missing={}",
        table.len(),
        all - main_count,
        table.values().map(|x| u64::from(x[3])).sum::<u64>()
    );
    let clean = strip(&String::from_utf8_lossy(&stderr));
    let mut windows = 0;
    for line in clean.lines() {
        if line.contains("times between presents over ") {
            windows += 1;
        }
        if matches!(line.split_whitespace().nth(1), Some("ERROR" | "WARN")) {
            println!("diagnostic {line}")
        }
    }
    println!("present_windows={windows}");
    for line in String::from_utf8_lossy(&read(5)?).lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        if f.len() != 5 {
            return Err("inventory row".into());
        }
        let mentions = clean
            .lines()
            .filter(|l| {
                l.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .any(|w| w == f[1])
            })
            .count();
        println!(
            "{} {} literal_log_lines={mentions} contract=unverified",
            f[0], f[1]
        );
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    const L: &str = "bound demo.exe: 1 hle, 2 host, 3 title, 0 missing";
    #[test]
    fn valid() {
        assert_eq!(bindings(L).unwrap()["demo.exe"], [1, 2, 3, 0])
    }
    #[test]
    fn reject_repeat() {
        assert!(bindings(&format!("{L}\n{L}")).is_err())
    }
    #[test]
    fn malformed() {
        assert!(bindings("bound demo.exe: 0 missing").is_err())
    }
    #[test]
    fn colors() {
        assert_eq!(strip("\x1b[31mWARN\x1b[0m"), "WARN")
    }
}
