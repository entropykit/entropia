use assert_cmd::prelude::*;
use std::path::{Path, PathBuf};
use std::process::Command;

#[test]
fn debug_map_matches_golden_text() {
    let temp = tempfile::tempdir().expect("create temp output dir");
    let out = temp.path().join("debug_map.bin");
    let src = fixture_path("debug_map.etpy");

    let output = Command::cargo_bin("entc")
        .expect("resolve entc test binary")
        .arg("compile")
        .arg(&src)
        .arg("--type=standard")
        .arg("--gc=off")
        .arg("--debug")
        .arg("-o")
        .arg(&out)
        .assert()
        .success()
        .get_output()
        .clone();

    let dbg_path = temp.path().join("debug_map.dbg");
    let actual = std::fs::read_to_string(&dbg_path).unwrap_or_else(|err| {
        panic!(
            "read debug map `{}` after entc success\nstderr:\n{}error: {err}",
            dbg_path.display(),
            String::from_utf8_lossy(&output.stderr),
        )
    });
    let expected = std::fs::read_to_string(fixture_path("debug_map.dbg"))
        .expect("read debug_map.dbg golden");

    assert_eq!(normalize_paths(&actual), normalize_paths(&expected));
}

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn normalize_paths(s: &str) -> String {
    s.replace('\\', "/")
        .replace(&format!("{}/", env!("CARGO_MANIFEST_DIR").replace('\\', "/")), "")
}
