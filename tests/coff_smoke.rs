use assert_cmd::prelude::*;
use bof_loader::coff::ParsedCoff;
use std::path::{Path, PathBuf};
use std::process::Command;

#[test]
fn entc_emits_parseable_minimal_bof_coff() {
    let obj = compile_bof_fixture("minimal_bof", &[]).obj;
    let parsed = ParsedCoff::parse(&obj).expect("parse emitted COFF");

    assert!(parsed.n_sections >= 1, "expected at least .text section");
    let text = parsed.section(0);
    assert_eq!(text.name, ".text");
    assert!(!text.raw.is_empty(), "expected non-empty .text");

    let mut saw_go = false;
    for idx in 0..parsed.n_symbols {
        if parsed.symbol_name(idx) == "go" {
            saw_go = true;
            assert_eq!(parsed.symbol_section(idx), 1, "go should live in .text");
            assert_eq!(parsed.symbol_value(idx), 0, "go should be the entry symbol");
        }
    }
    assert!(saw_go, "expected emitted COFF to contain `go` symbol");
}

#[test]
fn hashed_imports_removes_winapi_externals_but_keeps_beacon_externals() {
    let obj = compile_bof_fixture("hashed_imports_bof", &["--opsec=hashed_imports"]).obj;
    let parsed = ParsedCoff::parse(&obj).expect("parse emitted COFF");
    let symbols = symbol_names(&parsed);

    assert!(
        symbols.iter().any(|name| name == "__imp_BeaconPrintf"),
        "Beacon API imports should stay external: {symbols:?}",
    );
    assert!(
        !symbols.iter().any(|name| name == "__imp_KERNEL32$GetCurrentProcessId"),
        "hashed_imports should remove WinAPI externals: {symbols:?}",
    );
    assert!(
        text_reloc_symbol_names(&parsed).iter().any(|name| name == "__imp_BeaconPrintf"),
        "expected a text relocation against BeaconPrintf",
    );
}

#[test]
fn bof_command_emits_cna_sidecar() {
    let compiled = compile_bof_fixture("cna_bof", &[]);
    let cna = compiled.cna.expect("expected [BofCommand] to emit .cna sidecar");

    assert!(cna.contains("alias golden_cmd"));
    assert!(cna.contains("bof_pack($bid, \"iz\", $pid, $name)"));
    assert!(cna.contains("script_resource(\"cna_bof.x64.o\")"));
    assert!(cna.contains("Usage: golden_cmd <pid> <name>"));
}

#[test]
fn entc_emits_parseable_generic_coff() {
    let obj = compile_object_fixture("generic_coff", "--type=coff", &[]).object;
    let parsed = ParsedCoff::parse(&obj).expect("parse emitted generic COFF");
    let symbols = symbol_names(&parsed);

    assert!(symbols.iter().any(|name| name == "go"));
    assert_eq!(parsed.section(0).name, ".text");
    assert!(!parsed.section(0).raw.is_empty());
}

#[test]
fn opsec_bof_stays_parseable_coff() {
    let obj = compile_object_fixture(
        "poly_bof",
        "--type=bof",
        &["--opsec=poly,nop_sled", "--seed=0x1234"],
    )
    .object;
    let parsed = ParsedCoff::parse(&obj).expect("parse emitted OPSEC BOF COFF");
    assert!(symbol_names(&parsed).iter().any(|name| name == "go"));
    assert!(!parsed.section(0).raw.is_empty());
}

#[test]
fn debug_sidecar_is_emitted_for_object_target() {
    let compiled = compile_object_fixture("generic_coff", "--type=coff", &["--debug"]);
    let dbg = compiled.dbg.expect("expected --debug to emit .dbg sidecar for COFF");

    assert!(dbg.contains("# entropy debug map"));
    assert!(dbg.contains("ret"));
    assert!(dbg.contains("tests/fixtures/coff/generic_coff.etpy")
        || dbg.contains("generic_coff.etpy"));
}

struct CompiledBof {
    obj: Vec<u8>,
    cna: Option<String>,
}

struct CompiledObject {
    object: Vec<u8>,
    dbg: Option<String>,
}

fn compile_bof_fixture(name: &str, extra_args: &[&str]) -> CompiledBof {
    let temp = tempfile::tempdir().expect("create temp output dir");
    let out = temp.path().join(format!("{name}.x64.o"));
    let src = fixture_dir().join(format!("{name}.etpy"));

    let mut cmd = Command::cargo_bin("entc").expect("resolve entc test binary");
    let output = cmd
        .arg("compile")
        .arg(&src)
        .arg("--type=bof")
        .arg("--gc=off")
        .arg("-o")
        .arg(&out)
        .args(extra_args)
        .assert()
        .success()
        .get_output()
        .clone();

    let obj = std::fs::read(&out).unwrap_or_else(|err| {
        panic!(
            "read compiled BOF `{}` after entc success\nstderr:\n{}error: {err}",
            out.display(),
            String::from_utf8_lossy(&output.stderr),
        )
    });
    let cna_path = temp.path().join(format!("{name}.cna"));
    let cna = std::fs::read_to_string(&cna_path).ok();
    CompiledBof { obj, cna }
}

fn compile_object_fixture(name: &str, type_arg: &str, extra_args: &[&str]) -> CompiledObject {
    let temp = tempfile::tempdir().expect("create temp output dir");
    let suffix = if type_arg == "--type=bof" { "x64.o" } else { "obj" };
    let out = temp.path().join(format!("{name}.{suffix}"));
    let src = fixture_dir().join(format!("{name}.etpy"));

    let output = Command::cargo_bin("entc")
        .expect("resolve entc test binary")
        .arg("compile")
        .arg(&src)
        .arg(type_arg)
        .arg("--gc=off")
        .arg("-o")
        .arg(&out)
        .args(extra_args)
        .assert()
        .success()
        .get_output()
        .clone();

    let object = std::fs::read(&out).unwrap_or_else(|err| {
        panic!(
            "read compiled object `{}` after entc success\nstderr:\n{}error: {err}",
            out.display(),
            String::from_utf8_lossy(&output.stderr),
        )
    });
    let dbg = std::fs::read_to_string(temp.path().join(format!("{name}.dbg"))).ok();
    CompiledObject { object, dbg }
}

fn symbol_names(parsed: &ParsedCoff<'_>) -> Vec<String> {
    (0..parsed.n_symbols)
        .map(|idx| parsed.symbol_name(idx))
        .collect()
}

fn text_reloc_symbol_names(parsed: &ParsedCoff<'_>) -> Vec<String> {
    let text = parsed.section(0);
    text.relocs
        .chunks_exact(10)
        .map(|reloc| {
            let idx = u32::from_le_bytes(reloc[4..8].try_into().unwrap());
            parsed.symbol_name(idx)
        })
        .collect()
}

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("coff")
}
