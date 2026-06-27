use assert_cmd::prelude::*;
use std::path::{Path, PathBuf};
use std::process::Command;

#[test]
fn bof_type_rewrites_bin_output_extension() {
    let temp = tempfile::tempdir().expect("create temp output dir");
    let requested = temp.path().join("artifact.bin");

    Command::cargo_bin("entc")
        .expect("resolve entc test binary")
        .arg("compile")
        .arg(fixture_path("coff/minimal_bof.etpy"))
        .arg("--type=bof")
        .arg("--gc=off")
        .arg("-o")
        .arg(&requested)
        .assert()
        .success();

    assert!(!requested.exists(), "BOF output should not keep .bin suffix");
    assert!(temp.path().join("artifact.x64.o").exists());
}

#[test]
fn debug_flag_emits_dbg_sidecar() {
    let temp = tempfile::tempdir().expect("create temp output dir");
    let out = temp.path().join("debug.bin");

    Command::cargo_bin("entc")
        .expect("resolve entc test binary")
        .arg("compile")
        .arg(fixture_path("debug_map.etpy"))
        .arg("--type=standard")
        .arg("--gc=off")
        .arg("--debug")
        .arg("-o")
        .arg(&out)
        .assert()
        .success();

    let dbg = temp.path().join("debug.dbg");
    assert!(dbg.exists(), "expected --debug to emit {}", dbg.display());
}

#[test]
fn unknown_argument_fails_with_stable_message() {
    let stderr = Command::cargo_bin("entc")
        .expect("resolve entc test binary")
        .arg("compile")
        .arg(fixture_path("shellcode/return_literal.etpy"))
        .arg("--definitely-not-real")
        .assert()
        .failure()
        .get_output()
        .stderr
        .clone();

    assert!(String::from_utf8_lossy(&stderr).contains("unknown arg: --definitely-not-real"));
}

#[test]
fn non_etpy_input_fails_with_extension_message() {
    let temp = tempfile::tempdir().expect("create temp output dir");
    let input = temp.path().join("not_source.txt");
    std::fs::write(&input, "fn main() -> int { ret 0; }\n").expect("write temp input");

    let stderr = Command::cargo_bin("entc")
        .expect("resolve entc test binary")
        .arg("compile")
        .arg(&input)
        .assert()
        .failure()
        .get_output()
        .stderr
        .clone();

    assert!(String::from_utf8_lossy(&stderr).contains("does not end in `.etpy`"));
}

fn fixture_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(relative)
}
