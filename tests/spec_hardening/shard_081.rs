use std::fs;

use crate::common::{TestResult, repo_root};

fn read_hud_wgsl() -> Result<String, std::io::Error> {
    fs::read_to_string(repo_root().join("crates/malo-ui/src/engine/shaders/hud.wgsl"))
}

fn strip_line_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    for line in src.split_inclusive('\n') {
        let has_nl = line.ends_with('\n');
        let body = line.strip_suffix('\n').unwrap_or(line);
        let code = body.split("//").next().unwrap_or(body);
        out.push_str(code);
        if has_nl {
            out.push('\n');
        }
    }
    out
}

fn find_calls(src: &str, name: &str) -> Vec<(usize, Vec<String>)> {
    let needle = format!("{name}(");
    let mut results = Vec::new();
    let mut cursor = 0;

    while let Some(rel) = src[cursor..].find(&needle) {
        let idx = cursor + rel;
        let prev_is_ident = src[..idx]
            .chars()
            .next_back()
            .is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_');
        cursor = idx + needle.len();
        if prev_is_ident {
            continue;
        }

        let mut depth = 1_usize;
        let mut arg_start = cursor;
        let mut args = Vec::new();
        for (off, ch) in src[cursor..].char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        let arg = src[arg_start..cursor + off].trim().to_string();
                        if !arg.is_empty() {
                            args.push(arg);
                        }
                        let line_no = src[..idx].bytes().filter(|&b| b == b'\n').count() + 1;
                        results.push((line_no, args));
                        break;
                    }
                }
                ',' if depth == 1 => {
                    args.push(src[arg_start..cursor + off].trim().to_string());
                    arg_start = cursor + off + 1;
                }
                _ => {}
            }
        }
    }

    results
}

/// HARDENING-ID: shard_081-H01 | RISK: NaN | TARGET: crates/malo-ui/src/engine/shaders/hud.wgsl:200 fs_main
#[test]
fn shard_081_h01_hud_wgsl_no_pow_on_signed_negative_base() -> TestResult {
    let wgsl = strip_line_comments(&read_hud_wgsl()?);
    let mut violations = Vec::new();

    for (line_no, args) in find_calls(&wgsl, "pow") {
        let Some(base) = args.first() else {
            continue;
        };
        let guarded_non_negative = base.starts_with("max(")
            || base.starts_with("clamp(")
            || base.starts_with("abs(")
            || base.starts_with("textureSampleLevel(");
        let signed_expr = base.contains('-') || base.contains('+');
        if !guarded_non_negative && signed_expr {
            violations.push(format!("line {line_no}: pow({}, ...)", base));
        }
    }

    assert!(
        violations.is_empty(),
        "hud.wgsl calls pow() on potentially negative bases (WGSL indeterminate/NaN; use `t * t` for squares): {violations:?}"
    );
    Ok(())
}

/// HARDENING-ID: shard_081-H02 | RISK: NaN | TARGET: crates/malo-ui/src/engine/shaders/hud.wgsl:196 fs_main
#[test]
fn shard_081_h02_hud_wgsl_no_reversed_smoothstep_edges() -> TestResult {
    let wgsl = strip_line_comments(&read_hud_wgsl()?);
    let mut violations = Vec::new();

    for (line_no, args) in find_calls(&wgsl, "smoothstep") {
        if args.len() != 3 {
            continue;
        }
        if let (Ok(edge0), Ok(edge1)) = (args[0].parse::<f32>(), args[1].parse::<f32>())
            && edge0 >= edge1
        {
            violations.push(format!(
                "line {line_no}: smoothstep({}, {}, {})",
                args[0], args[1], args[2]
            ));
        }
    }

    assert!(
        violations.is_empty(),
        "hud.wgsl calls smoothstep(edge0, edge1, x) with edge0 >= edge1 (WGSL/SPIR-V/MSL indeterminate; use `1.0 - smoothstep(lo, hi, x)`): {violations:?}"
    );
    Ok(())
}

/// HARDENING-ID: shard_081-H03 | RISK: Crash | TARGET: crates/malo-ui/src/engine/shaders/hud.wgsl:268 fs_main
#[test]
fn shard_081_h03_hud_wgsl_fwidth_called_in_uniform_control_flow() -> TestResult {
    let wgsl = strip_line_comments(&read_hud_wgsl()?);
    let mut in_fs_main = false;
    let mut first_exit: Option<usize> = None;
    let mut violations = Vec::new();

    for (idx, line) in wgsl.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if !in_fs_main {
            if trimmed.starts_with("fn fs_main(") {
                in_fs_main = true;
            }
            continue;
        }
        if trimmed.starts_with("fn ") {
            break;
        }
        if first_exit.is_none() && (trimmed == "discard;" || trimmed.starts_with("return ")) {
            first_exit = Some(line_no);
        }
        if trimmed.contains("fwidth(")
            && let Some(exit_line) = first_exit
        {
            violations.push(format!(
                "line {line_no}: fwidth() called after non-uniform exit at line {exit_line}"
            ));
        }
    }

    assert!(
        violations.is_empty(),
        "hud.wgsl calls fwidth() after non-uniform return/discard inside fs_main (WGSL uniformity violation): {violations:?}"
    );
    Ok(())
}
