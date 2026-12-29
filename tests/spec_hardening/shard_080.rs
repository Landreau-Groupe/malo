use std::fs;

use crate::common::{TestResult, repo_root};

fn read_repo_file(rel: &str) -> Result<String, Box<dyn std::error::Error>> {
    Ok(fs::read_to_string(repo_root().join(rel))?)
}

fn strip_comments_preserve_lines(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut chars = src.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '/' && chars.peek() == Some(&'/') {
            chars.next();
            out.push(' ');
            out.push(' ');
            for c in chars.by_ref() {
                if c == '\n' {
                    out.push('\n');
                    break;
                }
                out.push(' ');
            }
        } else if ch == '/' && chars.peek() == Some(&'*') {
            chars.next();
            out.push(' ');
            out.push(' ');
            let mut prev = '\0';
            for c in chars.by_ref() {
                if c == '\n' {
                    out.push('\n');
                } else {
                    out.push(' ');
                }
                if prev == '*' && c == '/' {
                    break;
                }
                prev = c;
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

fn extract_calls(stripped: &str, name: &str) -> Vec<(usize, usize, Vec<String>)> {
    let bytes = stripped.as_bytes();
    let needle = name.as_bytes();
    let mut calls = Vec::new();
    let mut pos = 0usize;

    while let Some(rel) = stripped[pos..].find(name) {
        let start = pos + rel;
        let after = start + needle.len();
        pos = after;

        if start > 0 && is_ident_byte(bytes[start - 1]) {
            continue;
        }
        let mut cursor = after;
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if cursor >= bytes.len() || bytes[cursor] != b'(' {
            continue;
        }

        let line = bytes[..start].iter().filter(|&&b| b == b'\n').count() + 1;
        let mut depth = 0usize;
        let mut arg_start = cursor + 1;
        let mut args = Vec::new();
        for (i, &b) in bytes[cursor..].iter().enumerate() {
            let idx = cursor + i;
            match b {
                b'(' => depth += 1,
                b',' if depth == 1 => {
                    args.push(stripped[arg_start..idx].trim().to_owned());
                    arg_start = idx + 1;
                }
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        let tail = stripped[arg_start..idx].trim();
                        if !tail.is_empty() || !args.is_empty() {
                            args.push(tail.to_owned());
                        }
                        calls.push((line, start, args));
                        break;
                    }
                }
                _ => {}
            }
        }
    }
    calls
}

fn is_strictly_positive_expr(expr: &str) -> bool {
    let trimmed = expr.trim();
    if let Ok(v) = trimmed.parse::<f64>() {
        return v > 0.0;
    }
    let parts: Vec<&str> = trimmed.split('*').map(str::trim).collect();
    !parts.is_empty()
        && parts.iter().all(|p| {
            *p == "px_w"
                || *p == "contour_aa"
                || p.parse::<f64>().is_ok_and(|v| v > 0.0)
        })
}

fn is_provably_inverted_smoothstep(low: &str, high: &str) -> bool {
    if let (Ok(lo), Ok(hi)) = (low.trim().parse::<f64>(), high.trim().parse::<f64>()) {
        return lo >= hi;
    }
    if let Ok(hi) = high.trim().parse::<f64>()
        && hi <= 0.0
        && is_strictly_positive_expr(low)
    {
        return true;
    }
    false
}

fn extract_fn_body<'a>(stripped: &'a str, fn_name: &str) -> Option<&'a str> {
    let needle = format!("fn {fn_name}");
    let start = stripped.find(&needle)?;
    let open = start + stripped[start..].find('{')?;
    let mut depth = 0usize;
    for (offset, b) in stripped.as_bytes()[open..].iter().enumerate() {
        match *b {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&stripped[open + 1..open + offset]);
                }
            }
            _ => {}
        }
    }
    None
}

fn has_enclosing_origin_guard(stripped: &str, call_offset: usize) -> bool {
    let prefix = &stripped[..call_offset];
    let mut stack: Vec<String> = Vec::new();
    let mut header = String::new();
    for ch in prefix.chars() {
        match ch {
            '{' => {
                stack.push(header.trim().to_owned());
                header.clear();
            }
            '}' => {
                stack.pop();
                header.clear();
            }
            ';' => {
                header.clear();
            }
            _ => {
                header.push(ch);
            }
        }
    }
    stack.iter().any(|h| {
        h.starts_with("if ")
            && (h.contains("r >")
                || h.contains("r >=")
                || h.contains("length(")
                || h.contains("dot(centered")
                || h.contains("centered.x !=")
                || h.contains("centered.y !="))
    })
}

fn is_arg_origin_guarded(stripped: &str, call_offset: usize, arg_y: &str, arg_x: &str) -> bool {
    if arg_y.contains("select(") || arg_x.contains("select(") {
        return true;
    }
    if !(arg_y == "centered.y" && arg_x == "centered.x") {
        let prefix = &stripped[..call_offset];
        let base_y = arg_y.split('.').next().unwrap_or("");
        if !base_y.is_empty()
            && prefix.contains(&format!("let {base_y} = select("))
        {
            return true;
        }
        if !base_y.is_empty() && prefix.contains(&format!("var {base_y} = select(")) {
            return true;
        }
    }
    has_enclosing_origin_guard(stripped, call_offset)
}

fn has_finite_nan_guard_before_div(body: &str) -> bool {
    let Some(div_idx) = body.find('/') else {
        return false;
    };
    let before = &body[..div_idx];
    let has_nan_check = before.contains("==") || before.contains("!=");
    let has_upper_bound = before.contains("clamp(") || before.contains("min(");
    has_nan_check && has_upper_bound
}

/// HARDENING-ID: shard_080-H01 | RISK: NaN | TARGET: crates/malo-ui/src/engine/shaders/bg.wgsl:117 fs_main
#[test]
fn bg_wgsl_has_no_inverted_smoothstep_edges() -> TestResult {
    let src = read_repo_file("crates/malo-ui/src/engine/shaders/bg.wgsl")?;
    let stripped = strip_comments_preserve_lines(&src);
    let mut inverted = Vec::new();
    for (line, _, args) in extract_calls(&stripped, "smoothstep") {
        if args.len() == 3 && is_provably_inverted_smoothstep(&args[0], &args[1]) {
            inverted.push(format!("line {line}: smoothstep({}, {}, ...)", args[0], args[1]));
        }
    }
    assert!(
        inverted.is_empty(),
        "bg.wgsl calls smoothstep(low, high, x) with low >= high (WGSL §17.6.1 / SPIR-V / MSL / GLSL indeterminate): {}",
        inverted.join("; ")
    );
    Ok(())
}

/// HARDENING-ID: shard_080-H02 | RISK: NaN | TARGET: crates/malo-ui/src/engine/shaders/bg.wgsl:136 fs_main
#[test]
fn bg_wgsl_guards_atan2_against_origin_zero() -> TestResult {
    let src = read_repo_file("crates/malo-ui/src/engine/shaders/bg.wgsl")?;
    let stripped = strip_comments_preserve_lines(&src);
    let mut unguarded = Vec::new();
    for (line, offset, args) in extract_calls(&stripped, "atan2") {
        if args.len() == 2 && !is_arg_origin_guarded(&stripped, offset, &args[0], &args[1]) {
            unguarded.push(format!("line {line}: atan2({}, {})", args[0], args[1]));
        }
    }
    assert!(
        unguarded.is_empty(),
        "bg.wgsl calls atan2 without guarding against (0.0, 0.0) (reachable at exact center pixel of odd×odd viewports; WGSL indeterminate -> NaN * 0.0 propagation): {}",
        unguarded.join("; ")
    );
    Ok(())
}

/// HARDENING-ID: shard_080-H03 | RISK: NaN | TARGET: crates/malo-ui/src/engine/shaders/bloom.wgsl:113 aces_filmic
#[test]
fn bloom_wgsl_aces_filmic_sanitizes_nan_and_inf_before_division() -> TestResult {
    let src = read_repo_file("crates/malo-ui/src/engine/shaders/bloom.wgsl")?;
    let stripped = strip_comments_preserve_lines(&src);
    let body = extract_fn_body(&stripped, "aces_filmic")
        .ok_or("missing fn aces_filmic in bloom.wgsl")?;

    let helper_guarded = body.contains("safe_hdr(")
        && extract_fn_body(&stripped, "safe_hdr").is_some_and(|h| {
            (h.contains("==") || h.contains("!=")) && (h.contains("clamp(") || h.contains("min("))
        });

    let callers_guarded = ["fs_composite", "fs_backdrop_seed"].iter().all(|caller| {
        extract_fn_body(&stripped, caller).is_some_and(|cb| {
            let calls_aces = cb.find("aces_filmic(").or_else(|| cb.find("floating_body("));
            calls_aces.is_some_and(|idx| {
                let pre = &cb[..idx];
                (pre.contains("==") || pre.contains("!=") || pre.contains("safe_hdr("))
                    && (pre.contains("clamp(") || pre.contains("min(") || pre.contains("safe_hdr("))
            })
        })
    });

    assert!(
        has_finite_nan_guard_before_div(body) || helper_guarded || callers_guarded,
        "bloom.wgsl aces_filmic divides (x*(a*x+b))/(x*(c*x+d)+e) without sanitizing NaN or ±Inf (Inf/Inf = NaN), propagating NaN from HDR target through fs_composite and fs_backdrop_seed"
    );
    Ok(())
}
