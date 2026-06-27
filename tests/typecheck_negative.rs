use assert_cmd::prelude::*;
use std::path::{Path, PathBuf};
use std::process::Command;

struct NegativeCase {
    name: &'static str,
    args: &'static [&'static str],
    stderr_contains: &'static str,
}

const CASES: &[NegativeCase] = &[
    NegativeCase {
        name: "bad_struct_field",
        args: &[],
        stderr_contains: "struct `Pair` has no field `missing`",
    },
    NegativeCase {
        name: "index_str",
        args: &[],
        stderr_contains: "cannot index a value of type `str`",
    },
    NegativeCase {
        name: "extern_in_shellcode",
        args: &[],
        stderr_contains: "can only be called when compiled",
    },
    NegativeCase {
        name: "mem_alloc_gc_off",
        args: &["--gc=off"],
        stderr_contains: "build was configured with `--gc=off`",
    },
];

#[test]
fn invalid_programs_fail_with_stable_diagnostics() {
    for case in CASES {
        let stderr = compile_negative(case);
        let stderr = String::from_utf8_lossy(&stderr);
        assert!(
            stderr.contains(case.stderr_contains),
            "{}: expected stderr to contain `{}`\nactual stderr:\n{}",
            case.name,
            case.stderr_contains,
            stderr,
        );
    }
}

fn compile_negative(case: &NegativeCase) -> Vec<u8> {
    let temp = tempfile::tempdir().expect("create temp output dir");
    let out = temp.path().join(format!("{}.bin", case.name));

    Command::cargo_bin("entc")
        .expect("resolve entc test binary")
        .arg("compile")
        .arg(fixture_dir().join(format!("{}.etpy", case.name)))
        .arg("--type=standard")
        .arg("-o")
        .arg(&out)
        .args(case.args)
        .assert()
        .failure()
        .get_output()
        .stderr
        .clone()
}

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("negative")
}
