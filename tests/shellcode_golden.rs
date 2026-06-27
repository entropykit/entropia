use assert_cmd::prelude::*;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

macro_rules! golden_test {
    ($test_name:ident, $fixture:literal $(, $arg:literal)* $(,)?) => {
        #[test]
        fn $test_name() {
            assert_fixture_matches_golden($fixture, &[$($arg),*]);
        }
    };
}

golden_test!(return_literal_matches_golden, "return_literal");
golden_test!(arithmetic_matches_golden, "arithmetic");
golden_test!(branching_matches_golden, "branching");
golden_test!(loop_sum_matches_golden, "loop_sum");
golden_test!(function_call_matches_golden, "function_call");
golden_test!(inline_asm_matches_golden, "inline_asm");
golden_test!(static_data_matches_golden, "static_data");
golden_test!(string_layout_matches_golden, "string_layout");
golden_test!(winapi_call_matches_golden, "winapi_call");
golden_test!(win32_struct_matches_golden, "win32_struct");
golden_test!(message_box_matches_golden, "message_box");
golden_test!(str_format_matches_golden, "str_format");
golden_test!(startupinfo_struct_matches_golden, "startupinfo_struct");
golden_test!(try_raise_matches_golden, "try_raise");
golden_test!(
    stack_strings_seeded_matches_golden,
    "stack_strings_seeded",
    "--opsec=stack_strings",
    "--seed=0x1234",
);
golden_test!(
    strings_xor_seeded_matches_golden,
    "strings_xor_seeded",
    "--opsec=strings_xor",
    "--seed=0x1234",
);
golden_test!(
    direct_syscall_seeded_matches_golden,
    "direct_syscall_seeded",
    "--opsec=direct_syscalls",
    "--seed=0x1234",
);
golden_test!(
    indirect_syscall_seeded_matches_golden,
    "indirect_syscall_seeded",
    "--opsec=indirect_syscalls",
    "--seed=0x1234",
);
golden_test!(
    poly_seeded_matches_golden,
    "poly_seeded",
    "--opsec=poly,nop_sled",
    "--seed=0x1234",
);

#[test]
fn seeded_opsec_is_deterministic() {
    let first = compile_fixture("poly_seeded", &["--opsec=poly,nop_sled", "--seed=0x1234"]);
    let second = compile_fixture("poly_seeded", &["--opsec=poly,nop_sled", "--seed=0x1234"]);
    assert_bin_eq("poly_seeded deterministic rebuild", &first, &second);
}

#[test]
fn different_opsec_seeds_change_output() {
    let first = compile_fixture("poly_seeded", &["--opsec=poly,nop_sled", "--seed=0x1234"]);
    let second = compile_fixture("poly_seeded", &["--opsec=poly,nop_sled", "--seed=0x5678"]);
    assert_ne!(
        first, second,
        "expected poly_seeded shellcode to differ when compiled with different seeds",
    );
}

fn assert_fixture_matches_golden(name: &str, extra_args: &[&str]) {
    let actual = compile_fixture(name, extra_args);
    let expected = std::fs::read(golden_path(name))
        .unwrap_or_else(|err| panic!("read golden `{name}`: {err}"));
    assert_bin_eq(name, &actual, &expected);
}

fn compile_fixture(name: &str, extra_args: &[&str]) -> Vec<u8> {
    let temp = tempfile::tempdir().expect("create temp output dir");
    let out = temp.path().join(format!("{name}.bin"));
    let src = source_path(name);

    let mut cmd = Command::cargo_bin("entc").expect("resolve entc test binary");
    cmd.arg("compile")
        .arg(&src)
        .arg("--type=standard")
        .arg("--gc=off")
        .arg("-o")
        .arg(&out)
        .args(extra_args);

    let output = cmd.assert().success().get_output().clone();
    std::fs::read(&out).unwrap_or_else(|err| {
        panic!(
            "read compiled output `{}` after entc success\nstderr:\n{}error: {err}",
            out.display(),
            String::from_utf8_lossy(&output.stderr),
        )
    })
}

fn source_path(name: &str) -> PathBuf {
    fixture_dir().join(format!("{name}.etpy"))
}

fn golden_path(name: &str) -> PathBuf {
    fixture_dir().join(format!("{name}.bin"))
}

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("shellcode")
}

fn assert_bin_eq(label: &str, actual: &[u8], expected: &[u8]) {
    if actual == expected {
        return;
    }

    let first_diff = actual
        .iter()
        .zip(expected.iter())
        .position(|(a, e)| a != e)
        .unwrap_or_else(|| actual.len().min(expected.len()));
    let start = first_diff.saturating_sub(8);
    let end = (first_diff + 16).min(actual.len().max(expected.len()));

    panic!(
        "{label}: shellcode bytes differ at offset 0x{first_diff:x}\n\
         actual len:   {}\n\
         expected len: {}\n\
         actual:   {}\n\
         expected: {}",
        actual.len(),
        expected.len(),
        hex_window(actual, start, end),
        hex_window(expected, start, end),
    );
}

fn hex_window(bytes: &[u8], start: usize, end: usize) -> String {
    let mut out = String::new();
    for i in start..end {
        if i == start {
            let _ = write!(out, "{i:08x}:");
        }
        match bytes.get(i) {
            Some(byte) => {
                let _ = write!(out, " {byte:02x}");
            }
            None => out.push_str(" --"),
        }
    }
    out
}
