//! Offline evidence register. A matching hash does not prove compliance.

use rayon::prelude::*;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

/// Maximum allowed evidence file size (32 MiB).
pub const LIMIT: u64 = 32 * 1024 * 1024;
/// Maximum allowed number of attestations in a manifest.
pub const MAX_RECORDS: usize = 100;
/// Maximum allowed JSON file size (1 MiB).
pub const MAX_JSON_BYTES: usize = 1024 * 1024;

/// Default embedded controls catalog (`controls.json`).
pub const EMBEDDED_CONTROLS_JSON: &str = include_str!("../../controls.json");

pub const REPORT_NOTICE: &str =
    "증빙 존재·무결성·재검토 시점만 확인. 인증, 적합성 판단 또는 공식 문서가 아님.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceError(pub String);

impl fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for EvidenceError {}

impl From<std::io::Error> for EvidenceError {
    fn from(err: std::io::Error) -> Self {
        EvidenceError(err.to_string())
    }
}

/// Validated Gregorian calendar date (`YYYY-MM-DD`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CalendarDate {
    pub year: u16,
    pub month: u8,
    pub day: u8,
}

impl fmt::Display for CalendarDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

fn is_leap_year(year: u16) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Parse a strict `YYYY-MM-DD` calendar date.
pub fn calendar_date(v: &str) -> Result<CalendarDate, EvidenceError> {
    let bytes = v.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes[0..4].iter().all(u8::is_ascii_digit)
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
        || !bytes[8..10].iter().all(u8::is_ascii_digit)
    {
        return Err(EvidenceError(
            "날짜는 YYYY-MM-DD 형식이어야 합니다".to_string(),
        ));
    }

    let year: u16 = v[0..4]
        .parse()
        .map_err(|_| EvidenceError("날짜는 YYYY-MM-DD 형식이어야 합니다".to_string()))?;
    let month: u8 = v[5..7]
        .parse()
        .map_err(|_| EvidenceError("날짜는 YYYY-MM-DD 형식이어야 합니다".to_string()))?;
    let day: u8 = v[8..10]
        .parse()
        .map_err(|_| EvidenceError("날짜는 YYYY-MM-DD 형식이어야 합니다".to_string()))?;

    if year == 0 || !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
        return Err(EvidenceError("유효하지 않은 달력 날짜입니다".to_string()));
    }

    Ok(CalendarDate { year, month, day })
}

/// Strict JSON parser that rejects duplicate object keys and non-finite numbers.
struct StrictValueSeed;

impl<'de> DeserializeSeed<'de> for StrictValueSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        struct StrictVisitor;

        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = Value;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("any valid JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(Value::Bool(v))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(Value::Number(v.into()))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(Value::Number(v.into()))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                serde_json::Number::from_f64(v)
                    .map(Value::Number)
                    .ok_or_else(|| de::Error::custom("JSON에서 NaN·Infinity를 허용하지 않습니다"))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(Value::String(v.to_owned()))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(Value::String(v))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(Value::Null)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(Value::Null)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut vec = Vec::new();
                while let Some(elem) = seq.next_element_seed(StrictValueSeed)? {
                    vec.push(elem);
                }
                Ok(Value::Array(vec))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut out = Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if out.contains_key(&key) {
                        return Err(de::Error::custom("중복 JSON 키"));
                    }
                    let val = map.next_value_seed(StrictValueSeed)?;
                    out.insert(key, val);
                }
                Ok(Value::Object(out))
            }
        }

        deserializer.deserialize_any(StrictVisitor)
    }
}

/// Parse JSON strictly (rejects duplicate keys, NaN/Infinity, and trailing data).
pub fn parse_strict_json(raw: &str) -> Result<Value, EvidenceError> {
    let mut de = serde_json::Deserializer::from_str(raw);
    let val = StrictValueSeed
        .deserialize(&mut de)
        .map_err(|e| EvidenceError(e.to_string()))?;
    de.end().map_err(|e| EvidenceError(e.to_string()))?;
    Ok(val)
}

/// Read a JSON file with a strict byte limit, rejecting duplicate keys and non-finite numbers.
pub fn read_json(path: &Path, max_bytes: usize) -> Result<Value, EvidenceError> {
    let f = File::open(path)?;
    let mut data = Vec::new();
    f.take((max_bytes as u64) + 1).read_to_end(&mut data)?;
    if data.len() > max_bytes {
        return Err(EvidenceError("JSON 크기 한도 초과".to_string()));
    }
    let text = String::from_utf8(data).map_err(|e| EvidenceError(e.to_string()))?;
    parse_strict_json(&text)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SourceEntry {
    pub id: String,
    pub title: String,
    pub edition: String,
    pub role: String,
    pub anchor: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Control {
    pub id: String,
    pub title: String,
    pub scope: String,
    pub sources: Vec<String>,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Catalog {
    pub version: String,
    pub notice: String,
    pub sources: Vec<SourceEntry>,
    pub controls: Vec<Control>,
}

/// Parse a `Catalog` from a JSON string with strict duplicate-key checking.
pub fn parse_catalog_str(raw: &str) -> Result<Catalog, EvidenceError> {
    let val = parse_strict_json(raw)?;
    serde_json::from_value(val).map_err(|e| EvidenceError(e.to_string()))
}

/// Load a `Catalog` from a file path, or fall back to the embedded `controls.json`.
pub fn load_catalog(path: Option<&Path>) -> Result<Catalog, EvidenceError> {
    match path {
        Some(p) => {
            let val = read_json(p, MAX_JSON_BYTES)?;
            serde_json::from_value(val).map_err(|e| EvidenceError(e.to_string()))
        }
        None => parse_catalog_str(EMBEDDED_CONTROLS_JSON),
    }
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_token(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Safely resolve a relative POSIX-style evidence path under `root` and compute its SHA-256 hex digest.
pub fn file_digest(root: &Path, rel: &str) -> Result<String, EvidenceError> {
    if rel.chars().count() > 260
        || rel.contains('\\')
        || rel.contains(':')
        || rel.chars().any(|c| (c as u32) < 32)
    {
        return Err(EvidenceError("invalid relative path".to_string()));
    }

    let parts: Vec<&str> = rel.split('/').collect();
    if parts.is_empty() || parts.iter().any(|p| *p == "" || *p == "." || *p == "..") {
        return Err(EvidenceError("invalid relative path".to_string()));
    }

    let mut p = root.to_path_buf();
    for part in &parts {
        p.push(part);
        let meta = fs::symlink_metadata(&p)?;
        if meta.file_type().is_symlink() {
            return Err(EvidenceError("symlink".to_string()));
        }
    }

    let real = fs::canonicalize(&p)?;
    if !real.starts_with(root) || !real.is_file() {
        return Err(EvidenceError("not an in-scope regular file".to_string()));
    }

    let meta = fs::metadata(&real)?;
    if meta.len() > LIMIT {
        return Err(EvidenceError("file size limit".to_string()));
    }

    let mut file = File::open(&real)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut total: u64 = 0;

    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > LIMIT {
            return Err(EvidenceError("file size limit".to_string()));
        }
        hasher.update(&buf[..n]);
    }

    Ok(hex::encode(hasher.finalize()))
}

enum ValidatedItem {
    Recorded {
        review_due: CalendarDate,
        evidence: Option<String>,
        sha256: String,
    },
    ReviewExclusion,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckRow {
    pub id: String,
    pub title: String,
    pub scope: String,
    pub sources: Vec<String>,
    pub kind: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckReport {
    pub catalog_version: String,
    pub as_of: String,
    pub counts: BTreeMap<String, usize>,
    pub checks: Vec<CheckRow>,
    pub notice: String,
}

fn exact_keys(obj: &Map<String, Value>, expected: &[&str]) -> bool {
    if obj.len() != expected.len() {
        return false;
    }
    expected.iter().all(|k| obj.contains_key(*k))
}

/// Validate a manifest against a control catalog and verify evidence files in parallel using `rayon`.
pub fn validate(
    catalogue: &Catalog,
    records: &Value,
    evidence_root: &Path,
    as_of: CalendarDate,
) -> Result<CheckReport, EvidenceError> {
    let rec_obj = records
        .as_object()
        .ok_or_else(|| EvidenceError("schema_version 1과 attestations가 필요합니다".to_string()))?;

    if !exact_keys(rec_obj, &["schema_version", "attestations"]) {
        return Err(EvidenceError(
            "schema_version 1과 attestations가 필요합니다".to_string(),
        ));
    }

    match rec_obj.get("schema_version") {
        Some(Value::Number(n)) if n.as_i64() == Some(1) => {}
        _ => {
            return Err(EvidenceError(
                "schema_version 1과 attestations가 필요합니다".to_string(),
            ))
        }
    }

    let entries = rec_obj
        .get("attestations")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            EvidenceError("attestations에는 최대 100개만 입력할 수 있습니다".to_string())
        })?;

    if entries.len() > MAX_RECORDS {
        return Err(EvidenceError(
            "attestations에는 최대 100개만 입력할 수 있습니다".to_string(),
        ));
    }

    let expected_ids: HashSet<&str> = catalogue.controls.iter().map(|c| c.id.as_str()).collect();
    let mut by_id: HashMap<String, ValidatedItem> = HashMap::with_capacity(entries.len());

    for item in entries {
        let obj = item
            .as_object()
            .ok_or_else(|| EvidenceError("유효한 점검 ID를 중복 없이 입력하세요".to_string()))?;

        let id = obj
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| EvidenceError("유효한 점검 ID를 중복 없이 입력하세요".to_string()))?;

        if !expected_ids.contains(id) || by_id.contains_key(id) {
            return Err(EvidenceError(
                "유효한 점검 ID를 중복 없이 입력하세요".to_string(),
            ));
        }

        let state = obj.get("state").and_then(Value::as_str);
        match state {
            Some("recorded") => {
                if !exact_keys(
                    obj,
                    &[
                        "id",
                        "state",
                        "recorded_on",
                        "review_due",
                        "evidence",
                        "sha256",
                    ],
                ) {
                    return Err(EvidenceError(
                        "recorded 상태의 필수 필드를 확인하세요".to_string(),
                    ));
                }

                let sha256 = obj
                    .get("sha256")
                    .and_then(Value::as_str)
                    .filter(|s| is_lower_hex_64(s))
                    .ok_or_else(|| {
                        EvidenceError("sha256은 소문자 64자리 16진수입니다".to_string())
                    })?;

                let recorded_on_str = obj
                    .get("recorded_on")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        EvidenceError("날짜는 YYYY-MM-DD 형식이어야 합니다".to_string())
                    })?;
                let review_due_str = obj
                    .get("review_due")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        EvidenceError("날짜는 YYYY-MM-DD 형식이어야 합니다".to_string())
                    })?;

                let recorded_on = calendar_date(recorded_on_str)?;
                let review_due = calendar_date(review_due_str)?;

                if recorded_on > review_due || recorded_on > as_of {
                    return Err(EvidenceError(
                        "기록일, 검토기준일, 재검토기한 순서를 확인하세요".to_string(),
                    ));
                }

                let evidence = obj.get("evidence").and_then(Value::as_str).map(String::from);

                by_id.insert(
                    id.to_string(),
                    ValidatedItem::Recorded {
                        review_due,
                        evidence,
                        sha256: sha256.to_string(),
                    },
                );
            }
            Some("review_exclusion") => {
                if !exact_keys(obj, &["id", "state", "reason_code"]) {
                    return Err(EvidenceError(
                        "제외 요청에는 64자 이하 사유 코드만 허용합니다".to_string(),
                    ));
                }
                let reason = obj
                    .get("reason_code")
                    .and_then(Value::as_str)
                    .filter(|s| is_valid_token(s))
                    .ok_or_else(|| {
                        EvidenceError("제외 요청에는 64자 이하 사유 코드만 허용합니다".to_string())
                    })?;
                let _ = reason;
                by_id.insert(id.to_string(), ValidatedItem::ReviewExclusion);
            }
            _ => {
                return Err(EvidenceError(
                    "state는 recorded 또는 review_exclusion입니다".to_string(),
                ));
            }
        }
    }

    // Verify evidence files in parallel while preserving catalog control order.
    let checks: Vec<CheckRow> = catalogue
        .controls
        .par_iter()
        .map(|control| {
            let status = match by_id.get(&control.id) {
                None => "missing",
                Some(ValidatedItem::ReviewExclusion) => "exclusion_review_needed",
                Some(ValidatedItem::Recorded {
                    review_due,
                    evidence,
                    sha256,
                }) => match evidence.as_deref() {
                    Some(rel) => match file_digest(evidence_root, rel) {
                        Ok(actual) => {
                            if actual != *sha256 {
                                "hash_mismatch"
                            } else if *review_due < as_of {
                                "review_overdue"
                            } else {
                                "evidence_recorded"
                            }
                        }
                        Err(_) => "evidence_unavailable_or_unsafe",
                    },
                    None => "evidence_unavailable_or_unsafe",
                },
            };

            CheckRow {
                id: control.id.clone(),
                title: control.title.clone(),
                scope: control.scope.clone(),
                sources: control.sources.clone(),
                kind: control.kind.clone(),
                status: status.to_string(),
            }
        })
        .collect();

    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for row in &checks {
        *counts.entry(row.status.clone()).or_insert(0) += 1;
    }

    Ok(CheckReport {
        catalog_version: catalogue.version.clone(),
        as_of: as_of.to_string(),
        counts,
        checks,
        notice: REPORT_NOTICE.to_string(),
    })
}
