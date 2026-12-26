use kr_security_evidence::{
    calendar_date, load_catalog, read_json, validate, Catalog, CheckReport, MAX_JSON_BYTES,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> std::io::Result<Self> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kr_sec_ev_test_{}_{}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn setup_env() -> (TempDir, PathBuf, Catalog, Value) {
    let tmp = TempDir::new().expect("tempdir");
    let root = fs::canonicalize(tmp.path()).expect("canonicalize root");
    fs::write(root.join("doc"), b"sample").expect("write doc");
    let cat = load_catalog(None).expect("load embedded catalog");
    let rec = json!({
        "id": "GOV-01",
        "state": "recorded",
        "recorded_on": "2026-12-01",
        "review_due": "2027-01-01",
        "evidence": "doc",
        "sha256": sha256_hex(b"sample"),
    });
    (tmp, root, cat, rec)
}

fn evaluate(cat: &Catalog, root: &Path, items: Vec<Value>, now: &str) -> CheckReport {
    let manifest = json!({
        "schema_version": 1,
        "attestations": items,
    });
    validate(cat, &manifest, root, calendar_date(now).unwrap()).expect("validate")
}

fn status(cat: &Catalog, root: &Path, item: Value, now: &str) -> String {
    evaluate(cat, root, vec![item], now).checks[0]
        .status
        .clone()
}

#[test]
fn test_documented_and_unreported() {
    let (_tmp, root, cat, rec) = setup_env();
    let report = evaluate(&cat, &root, vec![rec], "2026-12-16");
    let mut expected = BTreeMap::new();
    expected.insert("evidence_recorded".to_string(), 1);
    expected.insert("missing".to_string(), 13);
    assert_eq!(report.counts, expected);
}

#[test]
fn test_file_modified() {
    let (_tmp, root, cat, rec) = setup_env();
    fs::write(root.join("doc"), b"modified").unwrap();
    assert_eq!(status(&cat, &root, rec, "2026-12-16"), "hash_mismatch");
}

#[test]
fn test_due_boundary() {
    let (_tmp, root, cat, rec) = setup_env();
    assert_eq!(
        status(&cat, &root, rec.clone(), "2027-01-01"),
        "evidence_recorded"
    );
    assert_eq!(status(&cat, &root, rec, "2027-01-02"), "review_overdue");
}

#[test]
fn test_missing_and_traversal() {
    let (_tmp, root, cat, rec) = setup_env();
    for p in ["missing", "../doc", "C:/test", "/etc/hosts", "./doc", "x//y"] {
        let mut r = rec.clone();
        r["evidence"] = json!(p);
        assert_eq!(
            status(&cat, &root, r, "2026-12-16"),
            "evidence_unavailable_or_unsafe",
            "failed for path: {p}"
        );
    }
}

#[test]
fn test_symlink() {
    let (_tmp, root, cat, mut rec) = setup_env();
    let link_path = root.join("link");

    #[cfg(unix)]
    let created = std::os::unix::fs::symlink(root.join("doc"), &link_path).is_ok();
    #[cfg(windows)]
    let created = std::os::windows::fs::symlink_file(root.join("doc"), &link_path).is_ok();

    if created {
        rec["evidence"] = json!("link");
        assert_eq!(
            status(&cat, &root, rec, "2026-12-16"),
            "evidence_unavailable_or_unsafe"
        );
    }
}

#[test]
fn test_exclusion_human_review_no_echo() {
    let (_tmp, root, cat, _rec) = setup_env();
    let report = evaluate(
        &cat,
        &root,
        vec![json!({
            "id": "GOV-01",
            "state": "review_exclusion",
            "reason_code": "A_SECRET_TEXT",
        })],
        "2026-12-16",
    );
    assert_eq!(report.checks[0].status, "exclusion_review_needed");
    let serialized = serde_json::to_string(&report).unwrap();
    assert!(!serialized.contains("A_SECRET_TEXT"));
}

#[test]
fn test_file_hash_not_in_output() {
    let (_tmp, root, cat, rec) = setup_env();
    let hash = rec["sha256"].as_str().unwrap().to_string();
    let report = evaluate(&cat, &root, vec![rec], "2026-12-16");
    let serialized = serde_json::to_string(&report).unwrap();
    assert!(!serialized.contains(&hash));
}

#[test]
fn test_dates() {
    let (_tmp, root, cat, rec) = setup_env();
    for s in ["2026-02-30", "20261202", "2027-02-01"] {
        let mut r = rec.clone();
        r["recorded_on"] = json!(s);
        let manifest = json!({"schema_version": 1, "attestations": [r]});
        assert!(
            validate(&cat, &manifest, &root, calendar_date("2026-12-16").unwrap()).is_err(),
            "expected error for recorded_on={s}"
        );
    }
}

#[test]
fn test_hash_validation() {
    let (_tmp, root, cat, mut rec) = setup_env();
    rec["sha256"] = json!("bad");
    let manifest = json!({"schema_version": 1, "attestations": [rec]});
    assert!(validate(&cat, &manifest, &root, calendar_date("2026-12-16").unwrap()).is_err());
}

#[test]
fn test_repeat_and_unknown_control() {
    let (_tmp, root, cat, rec) = setup_env();
    let dup = json!({"schema_version": 1, "attestations": [rec.clone(), rec.clone()]});
    assert!(validate(&cat, &dup, &root, calendar_date("2026-12-16").unwrap()).is_err());

    let mut unknown = rec;
    unknown["id"] = json!("UNKNOWN");
    let unk = json!({"schema_version": 1, "attestations": [unknown]});
    assert!(validate(&cat, &unk, &root, calendar_date("2026-12-16").unwrap()).is_err());
}

#[test]
fn test_no_duplicate_or_nonfinite_json() {
    let (_tmp, root, _cat, _rec) = setup_env();
    let p = root.join("data");
    for raw in [r#"{"a":1,"a":2}"#, r#"{"a":Infinity}"#, r#"{"a":NaN}"#] {
        fs::write(&p, raw).unwrap();
        assert!(
            read_json(&p, MAX_JSON_BYTES).is_err(),
            "expected error for JSON: {raw}"
        );
    }
}

#[test]
fn test_catalog_all_sources_and_unique_ids() {
    let cat = load_catalog(None).unwrap();
    let sources: HashSet<&str> = cat.sources.iter().map(|x| x.id.as_str()).collect();
    let control_ids: HashSet<&str> = cat.controls.iter().map(|y| y.id.as_str()).collect();
    assert_eq!(cat.controls.len(), control_ids.len());

    let referenced_sources: HashSet<&str> = cat
        .controls
        .iter()
        .flat_map(|y| y.sources.iter())
        .map(|s| s.split_whitespace().next().unwrap())
        .collect();
    assert_eq!(referenced_sources, sources);
}

#[test]
fn test_cli_catalog_and_examples_check() {
    let bin = env!("CARGO_BIN_EXE_kr-security-evidence");
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();

    // `catalog` subcommand exits 0 and prints valid JSON with 14 controls.
    let out = Command::new(bin).arg("catalog").output().unwrap();
    assert!(out.status.success());
    let cat: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(cat["controls"].as_array().unwrap().len(), 14);

    // `check` on examples/manifest.json exits 1 (1 recorded, 1 exclusion, 12 missing).
    let out = Command::new(bin)
        .args([
            "check",
            repo_root.join("examples/manifest.json").to_str().unwrap(),
            "--evidence-root",
            repo_root.join("examples").to_str().unwrap(),
            "--as-of",
            "2026-12-16",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    // On LF checkouts demo-evidence.txt matches its SHA-256; on CRLF checkouts it is hash_mismatch.
    assert!(
        report["counts"]["evidence_recorded"] == 1 || report["counts"]["hash_mismatch"] == 1,
        "unexpected counts: {:?}",
        report["counts"]
    );
    assert_eq!(report["counts"]["exclusion_review_needed"], 1);
    assert_eq!(report["counts"]["missing"], 12);

    // Temp-dir CLI test with all 14 controls recorded -> exit code 0.
    let tmp = TempDir::new().unwrap();
    let ev_file = tmp.path().join("ev.bin");
    fs::write(&ev_file, b"verified-evidence").unwrap();
    let digest = sha256_hex(b"verified-evidence");
    let full_cat = load_catalog(None).unwrap();
    let attestations: Vec<Value> = full_cat
        .controls
        .iter()
        .map(|c| {
            json!({
                "id": c.id,
                "state": "recorded",
                "recorded_on": "2026-12-01",
                "review_due": "2027-01-01",
                "evidence": "ev.bin",
                "sha256": digest,
            })
        })
        .collect();
    let manifest_path = tmp.path().join("full-manifest.json");
    fs::write(
        &manifest_path,
        json!({"schema_version": 1, "attestations": attestations}).to_string(),
    )
    .unwrap();
    let ok_out = Command::new(bin)
        .args([
            "check",
            manifest_path.to_str().unwrap(),
            "--evidence-root",
            tmp.path().to_str().unwrap(),
            "--as-of",
            "2026-12-16",
        ])
        .output()
        .unwrap();
    assert_eq!(ok_out.status.code(), Some(0));
    let ok_report: Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(ok_report["counts"]["evidence_recorded"], 14);

    // Custom --controls path works identically.
    let out_custom = Command::new(bin)
        .args([
            "--controls",
            repo_root.join("controls.json").to_str().unwrap(),
            "check",
            repo_root.join("examples/manifest.json").to_str().unwrap(),
            "--evidence-root",
            repo_root.join("examples").to_str().unwrap(),
            "--as-of",
            "2026-12-16",
        ])
        .output()
        .unwrap();
    assert_eq!(out_custom.status.code(), Some(1));
    assert_eq!(out.stdout, out_custom.stdout);

    // Invalid input exits 2 without leaking path on stderr.
    let bad = Command::new(bin)
        .args([
            "check",
            "nonexistent_secret_manifest.json",
            "--evidence-root",
            repo_root.join("examples").to_str().unwrap(),
            "--as-of",
            "2026-12-16",
        ])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(!stderr.contains("nonexistent_secret_manifest.json"));
}
