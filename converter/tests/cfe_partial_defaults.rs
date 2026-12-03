//! Explicit partial-mode CLI controls, using a neutral metadata-only fixture.
//! No platform, database, body payloads or client configuration are involved.

use std::{collections::BTreeMap, fs, io::Cursor, path::PathBuf, process::Command,
    sync::atomic::{AtomicUsize, Ordering}};

use ibcmd_cf::archive::decode_packed_archive;
use ibcmd_core::{artifact::StorageProfileId, limits::ResourceLimits};
use ibcmd_v8::writer::{Format15Document, Format15Element, write_format15_to_vec};
use serde_json::Value;

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("cfe-partial-{}-{stamp}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir(&path).unwrap(); Self(path)
    }
}
impl Drop for Scratch { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }

fn fixture() -> Vec<u8> {
    let bytes: Vec<_> = include_str!("fixtures/cfe_metadata_only.hex").bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    bytes.chunks_exact(2).map(|p| (((p[0] as char).to_digit(16).unwrap() << 4) | (p[1] as char).to_digit(16).unwrap()) as u8).collect()
}

fn files(path: &std::path::Path) -> BTreeMap<String, Vec<u8>> {
    fn visit(root: &std::path::Path, path: &std::path::Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for entry in fs::read_dir(path).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() { visit(root, &path, out); }
            else { out.insert(path.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/"), fs::read(path).unwrap()); }
        }
    }
    let mut result = BTreeMap::new(); visit(path, path, &mut result); result
}

#[test]
fn unresolved_default_permission_requires_metadata_only_and_never_writes_output() {
    let work = Scratch::new(); let input = work.0.join("neutral.cfe"); fs::write(&input, fixture()).unwrap();
    let output = work.0.join("refused");
    let run = Command::new(env!("CARGO_BIN_EXE_ibcmd-rs")).args(["cf", "export"]).arg(&input).arg(&output)
        .arg("--allow-unresolved-defaults").env("PATH", "").output().unwrap();
    assert!(!run.status.success()); assert!(!output.exists()); assert_eq!(fs::read(input).unwrap(), fixture());
}

#[test]
fn permission_without_unresolved_values_keeps_the_normal_metadata_result_in_both_profiles() {
    let work = Scratch::new(); let input = work.0.join("neutral.cfe"); fs::write(&input, fixture()).unwrap();
    for profile in ["8.3.27", "8.5.1"] {
        let baseline = work.0.join(format!("strict-{profile}"));
        let normal = Command::new(env!("CARGO_BIN_EXE_ibcmd-rs")).args(["cf", "export"]).arg(&input).arg(&baseline)
            .args(["--metadata-only", "--platform", profile]).env("PATH", "").output().unwrap();
        assert!(normal.status.success(), "{}", String::from_utf8_lossy(&normal.stderr));
        let target = work.0.join(format!("allowed-{profile}"));
        let run = Command::new(env!("CARGO_BIN_EXE_ibcmd-rs")).args(["cf", "export"]).arg(&input).arg(&target)
            .args(["--metadata-only", "--allow-unresolved-defaults", "--platform", profile]).env("PATH", "").output().unwrap();
        assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
        let report: Value = serde_json::from_slice(&run.stdout).unwrap();
        assert_eq!(report["ok"], true);
        assert!(report.get("metadata_result_status").is_none());
        assert!(report.get("strict_success").is_none());
        assert_eq!(report["metadata_scope"]["unresolved_default_properties"], serde_json::json!([]));
        assert_eq!(files(&baseline), files(&target));
    }
}

#[test]
fn permission_does_not_turn_an_unsupported_definition_into_a_partial_result() {
    let work = Scratch::new();
    let archive = decode_packed_archive(Cursor::new(fixture()), ResourceLimits::default(), StorageProfileId::parse("storage:cf-cli").unwrap()).unwrap();
    let mut rows: Vec<_> = archive.into_parts().2.into_iter().map(|entry| entry.into_parts()).collect();
    rows.push(("ffffffff-1111-4111-8111-ffffffffffff".to_owned(), vec![0xff, 0x13, 0xff]));
    let wire = write_format15_to_vec(&Format15Document::new(7,
        rows.into_iter().map(|(name,bytes)| Format15Element::named(&name, Some(bytes))).collect())).unwrap();
    let input = work.0.join("unknown.cfe"); fs::write(&input, wire).unwrap();
    let run = Command::new(env!("CARGO_BIN_EXE_ibcmd-rs")).args(["cf", "export"]).arg(&input).arg(work.0.join("target"))
        .args(["--metadata-only", "--allow-unresolved-defaults"]).env("PATH", "").output().unwrap();
    assert!(!run.status.success());
    let report: Value = serde_json::from_slice(&run.stderr).unwrap();
    assert_eq!(report["ok"], false);
    assert!(report["export"]["storage"]["opaque"].as_u64().unwrap()+report["export"]["storage"]["failed"].as_u64().unwrap()>0);
    assert!(report.get("metadata_result_status").is_none());
    assert!(!report["errors"].as_array().unwrap().iter().any(|e| e["code"] == "unresolved_default_properties"));
}
