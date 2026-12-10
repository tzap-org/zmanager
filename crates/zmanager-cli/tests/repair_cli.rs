mod common;

use common::{TestDir, assert_failure, assert_success, zm_path};
use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn basic_tzap_fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/archives/basic.tzap")
}

#[test]
fn repair_cli_reports_clean_archive_as_json_and_supports_alias() {
    let archive = basic_tzap_fixture();
    let output = Command::new(zm_path()).args(["repair", archive.to_str().unwrap(), "--json"]).output().unwrap();
    assert_success("zm repair --json", &output);
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["ok"], true);
    assert_eq!(response["already_clean"], true);
    assert_eq!(response["fixed_volumes"].as_array().unwrap().len(), 0);

    let alias = Command::new(zm_path()).args(["r", archive.to_str().unwrap(), "--json"]).output().unwrap();
    assert_success("zm r --json", &alias);
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&alias.stdout).unwrap()["already_clean"], true);
}

#[test]
fn repair_cli_rejects_extra_paths_and_non_tzap_inputs() {
    let archive = basic_tzap_fixture();
    let extra = Command::new(zm_path()).args(["repair", archive.to_str().unwrap(), "another.tzap"]).output().unwrap();
    assert_failure("zm repair extra positional", &extra);

    let zip = Command::new(zm_path()).args(["repair", "backup.zip"]).output().unwrap();
    assert_failure("zm repair non-TZAP", &zip);

    let missing = Command::new(zm_path()).args(["repair", "missing.tzap", "--json"]).output().unwrap();
    assert_failure("zm repair missing archive", &missing);
    let response: serde_json::Value = serde_json::from_slice(&missing.stdout).unwrap();
    assert_eq!(response["ok"], false);
    assert_eq!(response["error"], "repair_failed");
}

#[test]
fn repair_unidentified_selected_volume_explains_how_to_retry() {
    let temp = TestDir::new("tzap-repair-reselect");
    let selected = temp.path("set.vol000.tzap");
    std::fs::write(&selected, b"truncated volume").unwrap();
    std::fs::copy(basic_tzap_fixture(), temp.path("set.vol001.tzap")).unwrap();

    let output = Command::new(zm_path()).arg("repair").arg(&selected).arg("--json").output().unwrap();
    assert_failure("zm repair unidentified volume", &output);
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["can_salvage"], false);
    assert!(response["action"].as_str().unwrap().contains("surviving volume"));

    let output = Command::new(zm_path()).arg("repair").arg(selected).output().unwrap();
    assert_failure("zm repair unidentified volume, human format", &output);
    assert!(String::from_utf8_lossy(&output.stderr).contains("Select a known surviving volume"));
}

#[test]
fn extract_salvage_restores_safe_files_and_reports_failures() {
    let temp = TestDir::new("tzap-salvage-cli");
    let source = temp.path("payload.txt");
    std::fs::write(&source, b"salvage payload").unwrap();
    let archive = temp.path("encrypted.tzap");
    let mut create = Command::new(zm_path())
        .args(["create", archive.to_str().unwrap(), source.to_str().unwrap(), "--password-stdin", "--level", "1", "--no-progress"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    create.stdin.take().unwrap().write_all(b"secret\n").unwrap();
    let create_output = create.wait_with_output().unwrap();
    assert_success("zm create encrypted TZAP for salvage", &create_output);

    let mut repair = Command::new(zm_path())
        .args(["repair", archive.to_str().unwrap(), "--json", "--password-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    repair.stdin.take().unwrap().write_all(b"incorrect\n").unwrap();
    let failed = repair.wait_with_output().unwrap();
    assert_failure("zm repair with a rejected password", &failed);
    let response: serde_json::Value = serde_json::from_slice(&failed.stdout).unwrap();
    assert_eq!(response["error"], "repair_failed");
    assert_eq!(response["can_salvage"], true);

    let destination = temp.path("restored");
    let mut extract = Command::new(zm_path())
        .args(["extract", archive.to_str().unwrap(), "--salvage", "-C", destination.to_str().unwrap(), "--json", "--password-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    extract.stdin.take().unwrap().write_all(b"secret\n").unwrap();
    let output = extract.wait_with_output().unwrap();
    assert_success("zm extract --salvage", &output);
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["ok"], true);
    assert_eq!(response["salvage"], true);
    assert!(response["restored_entries"].as_u64().unwrap() > 0);
    assert_eq!(std::fs::read(destination.join("payload.txt")).unwrap(), b"salvage payload");

    let mut overwrite = Command::new(zm_path())
        .args(["extract", archive.to_str().unwrap(), "--salvage", "-C", destination.to_str().unwrap(), "--password-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    overwrite.stdin.take().unwrap().write_all(b"secret\n").unwrap();
    let overwrite_output = overwrite.wait_with_output().unwrap();
    assert_failure("salvage refuses an existing output file", &overwrite_output);
    assert_eq!(std::fs::read(destination.join("payload.txt")).unwrap(), b"salvage payload");

    let invalid = Command::new(zm_path()).args(["extract", "missing.zip", "--salvage", "--json"]).output().unwrap();
    assert_failure("zm extract --salvage non-TZAP", &invalid);
}

#[test]
fn extract_salvage_rejects_unsupported_selection_and_overwrite_options() {
    let archive = basic_tzap_fixture();
    let selected = Command::new(zm_path()).args(["extract", archive.to_str().unwrap(), "--salvage", "--include", "*.txt"]).output().unwrap();
    assert_failure("zm extract --salvage --include", &selected);

    let overwrite = Command::new(zm_path()).args(["extract", archive.to_str().unwrap(), "--salvage", "--overwrite", "always"]).output().unwrap();
    assert_failure("zm extract --salvage --overwrite", &overwrite);
}
