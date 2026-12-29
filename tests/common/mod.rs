#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

pub type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

pub fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn malo_bin() -> PathBuf {
    if let Ok(explicit) = std::env::var("MALO_BIN") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return p;
        }
    }
    let root = repo_root();
    let bin_name = if cfg!(windows) { "malo.exe" } else { "malo" };
    let debug_bin = root.join("target").join("debug").join(bin_name);
    if debug_bin.is_file() {
        return debug_bin;
    }
    let release_bin = root.join("target").join("release").join(bin_name);
    if release_bin.is_file() {
        return release_bin;
    }
    debug_bin
}

pub fn run_malo(cfg_path: &Path, args: &[&str]) -> std::io::Result<Output> {
    Command::new(malo_bin())
        .arg("--config")
        .arg(cfg_path)
        .args(args)
        .output()
}

pub fn run_malo_env(
    cfg_path: &Path,
    args: &[&str],
    envs: &[(&str, &str)],
) -> std::io::Result<Output> {
    let mut cmd = Command::new(malo_bin());
    cmd.arg("--config").arg(cfg_path).args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output()
}

pub fn path_str(p: &Path) -> std::result::Result<&str, std::io::Error> {
    p.to_str()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "non-UTF-8 path"))
}

pub fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

pub fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}
