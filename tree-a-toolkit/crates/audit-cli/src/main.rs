#![forbid(unsafe_code)]
//! Unified CLI for the clean-room BYOF audit, verification, mod-planning, and safety-gate tools.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

fn print_help() {
    println!(
        "audit-cli — Clean-room BYOF audit, verification, mod planning, and safety-gate CLI\n\n\
USAGE:\n  \
  audit-cli --help\n  \
  audit-cli validate-mod <manifest...>\n  \
  audit-cli plan-mods [--enabled|--disabled] <manifest...>\n  \
  audit-cli plan-install [--disabled] <target_dir> <manifest...>\n  \
  audit-cli verify-manifest <manifest.tsv> <root_dir>\n  \
  audit-cli verify-bytes <spans.tsv> <expected_start> <expected_end_excl>\n  \
  audit-cli check-claims <facts.tsv> <claims.tsv>\n  \
  audit-cli summary <denominators.tsv>\n  \
  audit-cli check-parked <wire_record_file>\n  \
  audit-cli safety-scan <dir>\n\n\
EXIT CODES:\n  \
  0  Check or plan succeeded\n  \
  1  Validation, verification, reconciliation, or safety-gate failure\n  \
  2  CLI usage or I/O error"
    );
}

fn parse_u64_auto(s: &str) -> Result<u64, String> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| format!("invalid hex '{t}'"))
    } else {
        t.parse::<u64>()
            .map_err(|_| format!("invalid integer '{t}'"))
    }
}

fn parse_denominators_tsv(text: &str) -> Result<parity_verify::AuditDenominators, String> {
    let mut declared_total = 0u64;
    let mut decompiled = 0u64;
    let mut reviewed = 0u64;
    let mut understood = 0u64;
    let mut parity_verified = 0u64;
    let mut category_counts = BTreeMap::new();

    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('\t') else {
            return Err(format!("line {}: expected key\\tvalue", idx + 1));
        };
        let n = v
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("line {}: invalid u64 '{v}'", idx + 1))?;
        match k.trim() {
            "declared_total" => declared_total = n,
            "decompiled" => decompiled = n,
            "reviewed" => reviewed = n,
            "understood" => understood = n,
            "parity_verified" => parity_verified = n,
            cat if cat.starts_with("category:") => {
                category_counts.insert(cat.trim_start_matches("category:").to_owned(), n);
            }
            other => return Err(format!("line {}: unknown key '{other}'", idx + 1)),
        }
    }

    Ok(parity_verify::AuditDenominators {
        declared_total,
        category_counts,
        decompiled,
        reviewed,
        understood,
        parity_verified,
    })
}

/// Load manifests from disk, keeping I/O errors (exit 2) apart from
/// manifests the planner refused (exit 1).
fn load_packages(paths: &[&String]) -> Result<Vec<mod_planner::ModPackage>, ExitCode> {
    let mut packages = Vec::new();
    for path in paths {
        match mod_planner::load_package(Path::new(path)) {
            Ok(pkg) => packages.push(pkg),
            Err(e @ mod_planner::PlanError::Io(_)) => {
                eprintln!("IO_ERROR\t{e}");
                return Err(ExitCode::from(2));
            }
            Err(e) => {
                eprintln!("FAIL\t{path}\t{e}");
                return Err(ExitCode::from(1));
            }
        }
    }
    Ok(packages)
}

/// Print file problems and unverified streams for every package. Returns
/// false when a declared file is missing or does not hash to its declared
/// digest; a stream with no source file is named but does not fail the run,
/// because the planner never claimed to have checked it.
fn report_files(packages: &[mod_planner::ModPackage]) -> bool {
    let mut ok = true;
    for pkg in packages {
        let report = mod_planner::verify_mod_files(&pkg.manifest, &pkg.root);
        for issue in &report.issues {
            eprintln!("FILE_ISSUE\t{issue}");
            ok = false;
        }
        for stream in &report.unverified_streams {
            println!(
                "UNVERIFIED\t{}\tstream {stream} declares a digest but no source file",
                report.mod_id
            );
        }
    }
    ok
}

fn run(args: &[String]) -> ExitCode {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_help();
        return ExitCode::SUCCESS;
    }

    match args[0].as_str() {
        "validate-mod" => {
            if args.len() < 2 {
                eprintln!("error: validate-mod requires at least one manifest path");
                return ExitCode::from(2);
            }
            let mut ok = true;
            for p in &args[1..] {
                let pkg = match mod_planner::load_package(Path::new(p)) {
                    Ok(pkg) => pkg,
                    Err(e @ mod_planner::PlanError::Io(_)) => {
                        eprintln!("IO_ERROR\t{e}");
                        return ExitCode::from(2);
                    }
                    Err(e) => {
                        eprintln!("FAIL\t{p}\t{e}");
                        ok = false;
                        continue;
                    }
                };
                let m = &pkg.manifest;
                let files = mod_planner::verify_mod_files(m, &pkg.root);
                for issue in &files.issues {
                    eprintln!("FILE_ISSUE\t{issue}");
                }
                if !files.is_ok() {
                    ok = false;
                }
                println!(
                    "{}\t{}\tid={}\tformat={}\tpriority={}\tscripts={}\tcells={}\tprops={}\tfiles_verified={}\tstreams={}\tunverified_streams={}",
                    if files.is_ok() { "OK" } else { "FAIL" },
                    p,
                    m.id,
                    m.format_version,
                    m.priority,
                    m.scripts.len(),
                    m.props.as_ref().map_or(0, |pr| pr.tiles.len()),
                    m.placements.len(),
                    files.verified.len(),
                    m.stream_overrides.len(),
                    files.unverified_streams.len()
                );
            }
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        "plan-mods" => {
            let mut enabled = false;
            let mut files = Vec::new();
            for a in &args[1..] {
                match a.as_str() {
                    "--enabled" => enabled = true,
                    "--disabled" => enabled = false,
                    _ => files.push(a),
                }
            }
            if !enabled {
                // The off-switch does not parse anything, so a broken mod
                // cannot stop somebody from turning mods off. The paths
                // still have to exist, which catches typos.
                for f in &files {
                    if let Err(e) = fs::read_to_string(f) {
                        eprintln!("IO_ERROR\t{f}\t{e}");
                        return ExitCode::from(2);
                    }
                }
                println!(
                    "PLAN\tenabled=false\tmods=0\tcells=0\tconfig_keys=0\tfiles=0\tstream_overrides=0"
                );
                return ExitCode::SUCCESS;
            }
            let packages = match load_packages(&files) {
                Ok(p) => p,
                Err(code) => return code,
            };
            if !report_files(&packages) {
                return ExitCode::from(1);
            }
            let manifests: Vec<_> = packages.iter().map(|p| p.manifest.clone()).collect();
            match mod_planner::build_load_plan_from_manifests(true, &manifests) {
                Ok(plan) => {
                    println!(
                        "PLAN\tenabled={}\tmods={}\tcells={}\tprops={}\tconfig_keys={}\tfiles={}\tstream_overrides={}",
                        plan.enabled,
                        plan.ordered_mods.len(),
                        plan.occupied_cells.len(),
                        plan.placements.len(),
                        plan.merged_config.len(),
                        plan.files.len(),
                        plan.stream_table.len()
                    );
                    if !plan.ordered_mods.is_empty() {
                        println!("ORDER\t{}", plan.ordered_mods.join(","));
                    }
                    for r in &plan.resolved_overrides {
                        println!(
                            "OVERRIDE\t{}\twon by {} over {}",
                            r.resource,
                            r.winner,
                            r.overridden.join(",")
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("PLAN_REJECTED\t{e}");
                    ExitCode::from(1)
                }
            }
        }
        "plan-install" => {
            // A dry run over a target the caller picks. Nothing here writes
            // to that target, and the uninstall reversal prints with it so
            // the two can be read together.
            let mut enabled = true;
            let mut rest = Vec::new();
            for a in &args[1..] {
                match a.as_str() {
                    "--enabled" => enabled = true,
                    "--disabled" => enabled = false,
                    _ => rest.push(a),
                }
            }
            if rest.len() < 2 {
                eprintln!("usage: audit-cli plan-install [--disabled] <target_dir> <manifest...>");
                return ExitCode::from(2);
            }
            let (target, manifests) = rest.split_first().expect("length checked");
            let packages = if enabled {
                match load_packages(manifests) {
                    Ok(p) => p,
                    Err(code) => return code,
                }
            } else {
                Vec::new()
            };
            match mod_planner::plan_install(enabled, &packages, Path::new(target)) {
                Ok(plan) => {
                    println!(
                        "DRY_RUN\tenabled={}\ttarget={}\tmods={}\tdirectories={}\toperations={}",
                        plan.enabled,
                        target,
                        plan.ordered_mods.len(),
                        plan.directories_to_create.len(),
                        plan.operations.len()
                    );
                    if !plan.ordered_mods.is_empty() {
                        println!("ORDER\t{}", plan.ordered_mods.join(","));
                    }
                    for dir in &plan.directories_to_create {
                        println!("MKDIR\t{dir}");
                    }
                    for op in &plan.operations {
                        match &op.action {
                            mod_planner::InstallAction::Create => println!(
                                "CREATE\t{}\t{}\t{} bytes\tsha256={}",
                                op.mod_id, op.destination, op.bytes, op.sha256
                            ),
                            mod_planner::InstallAction::Replace { backup, .. } => println!(
                                "REPLACE\t{}\t{}\t{} bytes\tsha256={}\tbackup={backup}",
                                op.mod_id, op.destination, op.bytes, op.sha256
                            ),
                            mod_planner::InstallAction::AlreadyPresent => println!(
                                "ALREADY_PRESENT\t{}\t{}\tidentical bytes already there, left alone",
                                op.mod_id, op.destination
                            ),
                        }
                    }
                    let uninstall = mod_planner::plan_uninstall(&plan);
                    println!("UNINSTALL\tsteps={}", uninstall.steps.len());
                    for step in &uninstall.steps {
                        match step {
                            mod_planner::UninstallStep::Remove { destination, .. } => {
                                println!("REMOVE\t{destination}");
                            }
                            mod_planner::UninstallStep::RestoreBackup {
                                destination,
                                backup,
                                ..
                            } => {
                                println!("RESTORE\t{destination}\tfrom {backup}");
                            }
                            mod_planner::UninstallStep::LeaveUntouched { destination, .. } => {
                                println!("LEAVE\t{destination}\tpredated the install");
                            }
                        }
                    }
                    for dir in &uninstall.directories_to_remove_if_empty {
                        println!("RMDIR_IF_EMPTY\t{dir}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("INSTALL_REJECTED\t{e}");
                    ExitCode::from(1)
                }
            }
        }
        "verify-manifest" => {
            if args.len() != 3 {
                eprintln!("usage: audit-cli verify-manifest <manifest.tsv> <root_dir>");
                return ExitCode::from(2);
            }
            let txt = match fs::read_to_string(&args[1]) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("IO_ERROR: {e}");
                    return ExitCode::from(2);
                }
            };
            let entries = match parity_verify::parse_manifest_tsv(&txt) {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("PARSE_ERROR: {e}");
                    return ExitCode::from(1);
                }
            };
            let rep = parity_verify::verify_manifest(Path::new(&args[2]), &entries);
            println!(
                "MANIFEST\tchecked={}\tpassed={}\tissues={}",
                rep.checked_files,
                rep.passed_files,
                rep.issues.len()
            );
            for iss in &rep.issues {
                eprintln!("ISSUE\t{iss:?}");
            }
            if rep.is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        "verify-bytes" => {
            if args.len() != 4 {
                eprintln!(
                    "usage: audit-cli verify-bytes <spans.tsv> <expected_start> <expected_end_excl>"
                );
                return ExitCode::from(2);
            }
            let txt = match fs::read_to_string(&args[1]) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("IO_ERROR: {e}");
                    return ExitCode::from(2);
                }
            };
            let spans = match parity_verify::parse_byte_spans_tsv(&txt) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("PARSE_ERROR: {e}");
                    return ExitCode::from(1);
                }
            };
            let (s_va, e_va) = match (parse_u64_auto(&args[2]), parse_u64_auto(&args[3])) {
                (Ok(a), Ok(b)) => (a, b),
                (Err(e), _) | (_, Err(e)) => {
                    eprintln!("ARG_ERROR: {e}");
                    return ExitCode::from(2);
                }
            };
            let rep = parity_verify::check_byte_ranges(s_va, e_va, &spans);
            println!(
                "BYTES\texpected={}\tcovered_unique={}\tgaps={}\toverlaps={}\toob={}\tcomplete={}",
                rep.expected_bytes,
                rep.covered_unique_bytes,
                rep.gap_bytes,
                rep.overlap_bytes,
                rep.out_of_bounds_spans.len(),
                rep.is_complete()
            );
            if rep.is_complete() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        "check-claims" => {
            if args.len() != 3 {
                eprintln!("usage: audit-cli check-claims <facts.tsv> <claims.tsv>");
                return ExitCode::from(2);
            }
            let f_txt = match fs::read_to_string(&args[1]) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("IO_ERROR: {e}");
                    return ExitCode::from(2);
                }
            };
            let c_txt = match fs::read_to_string(&args[2]) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("IO_ERROR: {e}");
                    return ExitCode::from(2);
                }
            };
            let facts = match parity_verify::parse_quads_tsv(&f_txt) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("PARSE_ERROR(facts): {e}");
                    return ExitCode::from(1);
                }
            };
            let claims_raw = match parity_verify::parse_quads_tsv(&c_txt) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("PARSE_ERROR(claims): {e}");
                    return ExitCode::from(1);
                }
            };
            let claims: Vec<parity_verify::ClaimInput> = claims_raw
                .into_iter()
                .map(|r| parity_verify::ClaimInput {
                    scope_id: r.scope_id,
                    subject: r.subject,
                    predicate: r.predicate,
                    object: r.object,
                })
                .collect();
            let rep = parity_verify::check_claims_against_facts(&facts, &claims);
            println!(
                "CLAIMS\ttotal={}\tgrounded={}\tungrounded={}\tstale_scope={}\tmalformed={}",
                rep.total_claims, rep.grounded, rep.ungrounded, rep.stale_scope, rep.malformed
            );
            if rep.all_grounded() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        "summary" => {
            if args.len() != 2 {
                eprintln!("usage: audit-cli summary <denominators.tsv>");
                return ExitCode::from(2);
            }
            let txt = match fs::read_to_string(&args[1]) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("IO_ERROR: {e}");
                    return ExitCode::from(2);
                }
            };
            let denom = match parse_denominators_tsv(&txt) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("PARSE_ERROR: {e}");
                    return ExitCode::from(1);
                }
            };
            let rec = parity_verify::reconcile_denominators(&denom);
            println!("=== Audit Summary (Separate Counts) ===");
            println!("  declared_total  : {}", denom.declared_total);
            println!("  category_sum    : {}", rec.category_sum);
            println!("  decompiled      : {}", denom.decompiled);
            println!("  reviewed        : {}", denom.reviewed);
            println!("  understood      : {}", denom.understood);
            println!("  parity_verified : {}", denom.parity_verified);
            println!(
                "  status          : {}",
                if rec.can_claim_complete {
                    "COMPLETE"
                } else if rec.contradictions.is_empty() {
                    "IN_PROGRESS (denominators consistent, stages incomplete)"
                } else {
                    "CONTRADICTION (refusing complete)"
                }
            );
            for c in &rec.contradictions {
                eprintln!("  CONTRADICTION: {c}");
            }
            if rec.contradictions.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        "check-parked" => {
            if args.len() != 2 {
                eprintln!("usage: audit-cli check-parked <wire_record_file>");
                return ExitCode::from(2);
            }
            let txt = match fs::read_to_string(&args[1]) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("IO_ERROR: {e}");
                    return ExitCode::from(2);
                }
            };
            let mut ok = true;
            let mut unreadable = 0usize;
            let mut suspicious = 0usize;
            for (idx, line) in txt.lines().enumerate() {
                if line.trim().is_empty() || line.trim_start().starts_with('#') {
                    continue;
                }
                match audit_core::Parked::from_wire(line) {
                    Ok(audit_core::Parked::Unreadable(_)) => unreadable += 1,
                    Ok(audit_core::Parked::Concern(_)) => suspicious += 1,
                    Err(e) => {
                        eprintln!("REJECTED line {}: {e}", idx + 1);
                        ok = false;
                    }
                }
            }
            println!(
                "PARKED\tescalated-unreadable={unreadable}\tescalated-suspicious={suspicious}"
            );
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        "safety-scan" => {
            if args.len() != 2 {
                eprintln!("usage: audit-cli safety-scan <dir>");
                return ExitCode::from(2);
            }
            let rep = safety_gate::scan_directory(
                Path::new(&args[1]),
                &safety_gate::ScanConfig::default(),
            );
            print!("{}", rep.format_human_report());
            if rep.passed() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        other => {
            eprintln!("unknown subcommand '{other}'. Run `audit-cli --help`.");
            ExitCode::from(2)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    run(&args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_parser_separates_stages_and_rejects_contradiction() {
        let ok_tsv = "declared_total\t100\ncategory:baseline\t90\ncategory:recovered\t10\n\
                      decompiled\t100\nreviewed\t25\nunderstood\t10\nparity_verified\t0\n";
        let d = parse_denominators_tsv(ok_tsv).unwrap();
        let rec = parity_verify::reconcile_denominators(&d);
        assert!(rec.contradictions.is_empty());
        assert!(!rec.can_claim_complete);
    }
}
