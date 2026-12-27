use clap::{Parser, Subcommand};
use kr_security_evidence::{calendar_date, load_catalog, read_json, validate, EvidenceError, MAX_JSON_BYTES};
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(
    name = "kr-security-evidence",
    about = "공공 보안 주제별 오프라인 증빙 자체점검"
)]
struct Cli {
    /// Custom controls.json path (defaults to embedded catalog)
    #[arg(long, global = true)]
    controls: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Print the embedded or custom control catalog as JSON
    Catalog,
    /// Validate an evidence manifest and verify SHA-256 hashes in parallel
    Check {
        /// Path to manifest JSON
        manifest: PathBuf,
        /// Root directory containing evidence files
        #[arg(long)]
        evidence_root: PathBuf,
        /// Review reference date (YYYY-MM-DD)
        #[arg(long)]
        as_of: String,
    },
}

fn run(cli: Cli) -> Result<u8, EvidenceError> {
    let catalog = load_catalog(cli.controls.as_deref())?;

    match cli.command {
        Commands::Catalog => {
            let out = serde_json::to_string_pretty(&catalog)
                .map_err(|e| EvidenceError(e.to_string()))?;
            println!("{out}");
            Ok(0)
        }
        Commands::Check {
            manifest,
            evidence_root,
            as_of,
        } => {
            let root = fs::canonicalize(&evidence_root)?;
            if !root.is_dir() {
                return Err(EvidenceError("증빙 루트를 폴더로 지정하세요".to_string()));
            }
            let records = read_json(&manifest, MAX_JSON_BYTES)?;
            let ref_date = calendar_date(&as_of)?;
            let report = validate(&catalog, &records, &root, ref_date)?;
            let out = serde_json::to_string_pretty(&report)
                .map_err(|e| EvidenceError(e.to_string()))?;
            println!("{out}");
            let has_non_recorded = report.counts.keys().any(|k| k != "evidence_recorded");
            Ok(u8::from(has_non_recorded))
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(_) => {
            // Never leak paths or JSON decode details on stderr.
            eprintln!("입력 또는 파일 접근 오류. README의 입력 형식과 경로를 확인하세요.");
            ExitCode::from(2)
        }
    }
}
