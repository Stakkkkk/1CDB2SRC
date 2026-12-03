//! Definition-only CFE projection, without a platform or private source tree.
//!
//! The 4,667-byte fixture contains neutral metadata only; it was retained from
//! an earlier platform-created fixture. These tests never launch a platform.
//! Poisoned body entries are constructed locally, not taken from client BSL.

use std::{
    collections::BTreeMap,
    fs,
    io::Cursor,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};

use ibcmd_cf::{archive::decode_packed_archive, payload::{PayloadEncoding, decode_payload, encode_payload}};
use ibcmd_core::{artifact::StorageProfileId, limits::ResourceLimits};
use ibcmd_v8::writer::{Format15Document, Format15Element, write_format15_to_vec};
use serde_json::Value;
use sha2::{Digest, Sha256};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("ibcmd-cfe-metadata-{}-{stamp}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture() -> Vec<u8> {
    let digits: Vec<_> = include_str!("fixtures/cfe_metadata_only.hex")
        .bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let nibble = |byte: u8| (byte as char).to_digit(16).unwrap() as u8;
    let bytes: Vec<_> = digits.chunks_exact(2).map(|pair| (nibble(pair[0]) << 4) | nibble(pair[1])).collect();
    assert_eq!(bytes.len(), 4667);
    assert_eq!(format!("{:x}", Sha256::digest(&bytes)), "ae79b18cec578c0ac3975fe8abafc692aa00859fabb2b76cccccae9876ee58cb");
    bytes
}

fn entries(bytes: Vec<u8>) -> BTreeMap<String, Vec<u8>> {
    let archive = decode_packed_archive(
        Cursor::new(bytes), ResourceLimits::default(), StorageProfileId::parse("storage:cf-cli").unwrap(),
    ).unwrap();
    archive.into_parts().2.into_iter().map(|entry| entry.into_parts()).collect()
}

fn pack(entries: BTreeMap<String, Vec<u8>>) -> Vec<u8> {
    write_format15_to_vec(&Format15Document::new(
        7,
        entries.into_iter().map(|(name, bytes)| Format15Element::named(&name, Some(bytes))).collect(),
    )).unwrap()
}

fn run(input: &Path, output: &Path, flags: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ibcmd-rs"))
        .args(["cf", "export"]).arg(input).arg(output).args(flags)
        .env("PATH", "").output().unwrap()
}

fn report(output: &Output) -> Value {
    let text = if output.status.success() { &output.stdout } else { &output.stderr };
    serde_json::from_slice(text).unwrap_or_else(|_| panic!("stdout={} stderr={}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr)))
}

fn files(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn visit(root: &Path, path: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for entry in fs::read_dir(path).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() { visit(root, &path, out); }
            else { out.insert(path.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/"), fs::read(&path).unwrap()); }
        }
    }
    let mut out = BTreeMap::new();
    visit(root, root, &mut out);
    out
}

fn assert_metadata_only(output: &Output, directory: &Path) -> Value {
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let value = report(output);
    assert_eq!(value["ok"], true);
    assert_eq!(value["metadata_only"], true);
    assert_eq!(value["metadata_scope"]["mode"], "definitions_only");
    assert_eq!(value["metadata_scope"]["partial_tree"], true);
    assert_eq!(value["metadata_scope"]["config_dump_info"], "omitted");
    assert_eq!(value["metadata_scope"]["module_bodies"], "not_decoded_or_emitted");
    assert_eq!(value["metadata_scope"]["resource_bodies"], "not_decoded_or_emitted");
    assert_eq!(value["metadata_scope"]["packed_payloads_read"], true);
    assert_eq!(value["export"]["storage"]["failed"], 0);
    assert_eq!(value["export"]["storage"]["opaque"], 0);
    let actual = files(directory);
    assert!(actual.contains_key("Configuration.xml"));
    assert!(!actual.contains_key("ConfigDumpInfo.xml"));
    for (name, bytes) in &actual {
        assert!(name.ends_with(".xml") && !name.contains("/Ext/") && !name.starts_with("Ext/"), "unexpected body/resource output: {name}");
        assert!(String::from_utf8_lossy(bytes).contains("http://v8.1c.ru/8.3/MDClasses"), "not a metadata definition: {name}");
    }
    value
}

#[test]
fn definitions_match_the_existing_cfe_projection_in_both_xml_editions() {
    let work = Scratch::new();
    let input = work.0.join("neutral.cfe");
    fs::write(&input, fixture()).unwrap();
    for platform in ["8.3.27", "8.5.1"] {
        let full = work.0.join(format!("full-{platform}"));
        let full_run = run(&input, &full, &["--platform", platform]);
        assert!(full_run.status.success(), "{}", String::from_utf8_lossy(&full_run.stderr));
        let full_report = report(&full_run);
        assert!(full_report.get("metadata_only").is_none());
        assert!(full_report.get("metadata_scope").is_none());
        assert!(full.join("ConfigDumpInfo.xml").is_file());
        let target = work.0.join(format!("metadata-{platform}"));
        let actual = run(&input, &target, &["--metadata-only", "--platform", platform]);
        assert_metadata_only(&actual, &target);
        let definitions: BTreeMap<_, _> = files(&full).into_iter().filter(|(name, _)| {
            name.ends_with(".xml") && name != "ConfigDumpInfo.xml" && !name.contains("/Ext/") && !name.starts_with("Ext/")
        }).collect();
        assert_eq!(files(&target), definitions);
    }
}

#[test]
fn invalid_body_payloads_are_skipped_before_any_body_decoder() {
    let work = Scratch::new();
    let input = work.0.join("neutral.cfe");
    fs::write(&input, fixture()).unwrap();
    let baseline = work.0.join("baseline");
    let base_run = run(&input, &baseline, &["--metadata-only"]);
    assert_metadata_only(&base_run, &baseline);
    let mut rows = entries(fixture());
    let owners: Vec<_> = rows.keys().filter(|name| name.len() == 36).cloned().collect();
    let mut poisons = Vec::new();
    for owner in owners {
        for suffix in [".0", ".1", ".1c", ".4"] {
            let key = format!("{owner}{suffix}");
            rows.insert(key.clone(), vec![0xff, 0xff, 0x00, 0x13, 0xff]);
            poisons.push(key);
        }
    }
    let poisoned = work.0.join("poisoned.cfe");
    fs::write(&poisoned, pack(rows)).unwrap();
    let target = work.0.join("poisoned-metadata");
    let actual = run(&poisoned, &target, &["--metadata-only", "--fail-on-opaque"]);
    let value = assert_metadata_only(&actual, &target);
    assert_eq!(files(&target), files(&baseline));
    let skipped = value["metadata_scope"]["skipped_entries"].as_array().unwrap();
    for key in poisons {
        assert!(skipped.iter().any(|row| row["logical_name"] == key && row["reason"] == "not_metadata_definition"));
        assert!(!value["export"]["storage"]["entries"].as_array().unwrap().iter().any(|row| row["logical_name"] == key));
    }
}

#[test]
fn unsupported_descriptor_is_not_disguised_as_an_intentional_body_omission() {
    let work = Scratch::new();
    let mut rows = entries(fixture());
    let bad = "ffffffff-1111-4111-8111-ffffffffffff";
    rows.insert(bad.to_owned(), vec![0xff, 0x13, 0xff]);
    let input = work.0.join("bad-descriptor.cfe");
    fs::write(&input, pack(rows)).unwrap();
    let actual = run(&input, &work.0.join("target"), &["--metadata-only", "--fail-on-opaque"]);
    assert!(!actual.status.success());
    let value = report(&actual);
    assert_eq!(value["metadata_only"], true);
    assert!(value["export"]["storage"]["opaque"].as_u64().unwrap() + value["export"]["storage"]["failed"].as_u64().unwrap() > 0);
    assert!(!value["metadata_scope"]["skipped_entries"].as_array().unwrap().iter().any(|row| row["logical_name"] == bad));
}

// These mutations affect only neutral Enum/EnumValue definition headers.
// The old full export is the permissive control; the new mode must refuse
// the same typed Unknown from either the object or its nested child.
fn unknown_adoption_fixture(child: bool) -> (Vec<u8>, &'static str, &'static str) {
    const ENUM: &str = "2f2affb1-5f2d-47d8-90a8-86de38e10e90";
    const VALUE: &str = "a4035b4a-f392-42b1-b50c-116ea6150ef4";
    const NIL: &str = "00000000-0000-0000-0000-000000000000";
    const EXTENDED: &str = "9595ddd6-e72c-47ad-a156-672db811628c";
    const UNKNOWN: &str = "ffffffff-0000-4000-8000-000000000001";
    const BASE: &str = "b0000000-0000-4000-8000-000000000001";
    let mut rows = entries(fixture());
    let decoded = decode_payload(PayloadEncoding::RawDeflate, &rows[ENUM], ResourceLimits::default()).unwrap();
    let mut text = String::from_utf8(decoded.into_bytes()).unwrap();
    for (uuid, name, unknown) in [(ENUM, "NMD_Status", !child), (VALUE, "Ready", child)] {
        if uuid == VALUE && !child { continue; }
        let original = format!("{{3,\r\n{{1,0,{uuid}}},\"{name}\",\r\n{{0}},\"\",0,0,{NIL},0}}");
        assert_eq!(text.matches(&original).count(), 1, "neutral header is not unique: {uuid}");
        let properties = if unknown { format!("2,{EXTENDED},2,{UNKNOWN},2") } else { format!("1,{EXTENDED},2") };
        let adopted = format!("{{3,\r\n{{1,0,{uuid}}},\"{name}\",\r\n{{0}},\"\",1,{properties},{BASE},0}}");
        text = text.replacen(&original, &adopted, 1);
    }
    rows.insert(ENUM.to_owned(), encode_payload(PayloadEncoding::RawDeflate, text.as_bytes(), ResourceLimits::default()).unwrap());
    (pack(rows), ENUM, UNKNOWN)
}

fn assert_unknown_adoption_is_strict_only_in_metadata_mode(child: bool) {
    let work = Scratch::new();
    let (bytes, owner, unknown) = unknown_adoption_fixture(child);
    let input = work.0.join("unknown-controlled.cfe");
    fs::write(&input, bytes).unwrap();
    let full = run(&input, &work.0.join("permissive"), &[]);
    assert!(full.status.success(), "{}", String::from_utf8_lossy(&full.stderr));
    let full_report = report(&full);
    assert!(full_report.get("metadata_only").is_none());
    let lookup = |value: &Value| value["export"]["storage"]["entries"].as_array().unwrap()
        .iter().find(|entry| entry["logical_key"] == owner).unwrap().clone();
    let permissive = lookup(&full_report);
    assert_eq!(permissive["disposition"], "supported");
    assert!(permissive["message"].as_str().unwrap().contains(unknown));
    assert!(permissive["message"].as_str().unwrap().contains("every property kept"));

    // No --fail-on-opaque is needed: an unknown controlled property is failed
    // metadata, not an intentionally skipped body or a warning-only success.
    let strict = run(&input, &work.0.join("strict"), &["--metadata-only"]);
    assert!(!strict.status.success());
    let strict_report = report(&strict);
    assert_eq!(strict_report["metadata_only"], true);
    assert_eq!(strict_report["ok"], false);
    assert_eq!(strict_report["export"]["storage"]["failed"], 1);
    let refused = lookup(&strict_report);
    assert_eq!(refused["disposition"], "failed");
    assert!(refused["message"].as_str().unwrap().contains(unknown));
    assert!(refused["message"].as_str().unwrap().contains("metadata-only export refused"));
    assert!(!strict_report["metadata_scope"]["skipped_entries"].as_array().unwrap()
        .iter().any(|entry| entry["logical_name"] == owner));
}

#[test]
fn unknown_controlled_object_property_fails_metadata_only_without_changing_full_export() {
    assert_unknown_adoption_is_strict_only_in_metadata_mode(false);
}

#[test]
fn unknown_controlled_child_property_fails_its_owner_in_metadata_only() {
    assert_unknown_adoption_is_strict_only_in_metadata_mode(true);
}

#[test]
fn metadata_only_refuses_index_update_and_nonempty_output() {
    let work = Scratch::new();
    let input = work.0.join("neutral.cfe");
    fs::write(&input, fixture()).unwrap();
    for flag in ["--index", "--update"] {
        let output = work.0.join(flag.trim_start_matches('-'));
        let actual = run(&input, &output, &["--metadata-only", flag]);
        assert!(!actual.status.success());
        assert!(!output.exists());
    }
    let output = work.0.join("prior-full-tree");
    fs::create_dir(&output).unwrap();
    fs::write(output.join("keep.bsl"), b"// unrelated retained file").unwrap();
    let actual = run(&input, &output, &["--metadata-only", "--overwrite"]);
    assert!(!actual.status.success());
    assert_eq!(files(&output), BTreeMap::from([("keep.bsl".to_owned(), b"// unrelated retained file".to_vec())]));
}

#[test]
fn ordinary_cf_export_keeps_its_original_report_and_xml_path() {
    let work = Scratch::new();
    let id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    let zero = "00000000-0000-0000-0000-000000000000";
    let metadata = format!("{{2,{{{id}}},{{3,{{1,0,{id}}},\"OfflineDemo\",{{1,\"en\",\"Offline demo\"}},\"\",0,0,{zero},0}}}}");
    let packed = encode_payload(PayloadEncoding::RawDeflate, metadata.as_bytes(), ResourceLimits::default()).unwrap();
    let input = work.0.join("ordinary.cf");
    fs::write(&input, pack(BTreeMap::from([(id.to_owned(), packed)]))).unwrap();
    let output = work.0.join("ordinary-source");
    let actual = run(&input, &output, &["--source-version", "2.21"]);
    assert!(actual.status.success(), "{}", String::from_utf8_lossy(&actual.stderr));
    let value = report(&actual);
    assert!(value.get("metadata_only").is_none());
    assert!(value.get("metadata_scope").is_none());
    assert_eq!(value["export"]["files_written"], 1);
    assert!(fs::read_to_string(output.join("Configuration.xml")).unwrap().contains("<Name>OfflineDemo</Name>"));
    let rejected = work.0.join("ordinary-rejected");
    let bad = run(&input, &rejected, &["--metadata-only"]);
    assert!(!bad.status.success());
    assert!(!rejected.exists());
}
