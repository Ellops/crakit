#![forbid(unsafe_code)]
//! CLI frontend for `crakit`: EU Cyber Resilience Act (CRA) SBOM generation,
//! policy compliance gating, and Ed25519 signed release bundles.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use chrono::{Datelike, NaiveDate, Utc};
use clap::{Parser, Subcommand, ValueEnum};
use comfy_table::{presets::UTF8_FULL_CONDENSED, Cell, Color, Table};
use crakit_core::bundle::{
    digest_file, maybe_inspect_tgwpkg, verify_bundle, write_signed_bundle, ReleaseManifest,
    ReleaseSigningKey, ReleaseVerifyingKey,
};
use crakit_core::lockfile::DependencyGraph;
use crakit_core::policy::{evaluate_project, CheckStatus, Policy};
use crakit_core::report::render_markdown;
use crakit_core::sbom::{render_sbom, SbomFormat, SbomOptions};
use crakit_core::vex::{load_advisories, VexDocument};

#[derive(Parser)]
#[command(
    name = "crakit",
    version,
    about = "EU Cyber Resilience Act (CRA) SBOM, policy gate, and Ed25519 release attestation tool"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliSbomFormat {
    Cyclonedx,
    Spdx,
}

impl From<CliSbomFormat> for SbomFormat {
    fn from(value: CliSbomFormat) -> Self {
        match value {
            CliSbomFormat::Cyclonedx => Self::CycloneDx,
            CliSbomFormat::Spdx => Self::Spdx,
        }
    }
}

#[derive(Subcommand)]
#[allow(clippy::doc_markdown)]
enum Commands {
    /// Scaffold a starter `crakit.toml` policy file in a project directory.
    Init {
        /// Target project directory.
        #[arg(long, default_value = ".")]
        project: PathBuf,
        /// Product name (defaults to directory name).
        #[arg(long)]
        product: Option<String>,
        /// Overwrite existing `crakit.toml`.
        #[arg(long)]
        force: bool,
    },
    /// Generate an Ed25519 release signing keypair (`release.key` + `release.pub`).
    Keygen {
        /// Output directory for key files.
        #[arg(long)]
        out: PathBuf,
    },
    /// Generate a deterministic CycloneDX 1.5 or SPDX 2.3 JSON SBOM from `Cargo.lock`.
    Sbom {
        /// Project directory containing `Cargo.lock` (and optionally `Cargo.toml`).
        #[arg(long, default_value = ".")]
        project: PathBuf,
        /// Output SBOM format.
        #[arg(long, value_enum, default_value_t = CliSbomFormat::Cyclonedx)]
        format: CliSbomFormat,
        /// Output JSON path (prints to stdout when omitted).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Optional supplier name.
        #[arg(long)]
        supplier: Option<String>,
        /// Optional RFC 3339 timestamp (omitted by default for byte-reproducible output).
        #[arg(long)]
        timestamp: Option<String>,
    },
    /// Evaluate CRA readiness controls, license rules, and offline OSV/VEX advisories.
    Check {
        /// Project directory containing `Cargo.lock`.
        #[arg(long, default_value = ".")]
        project: PathBuf,
        /// Policy TOML path (defaults to `<project>/crakit.toml` if present).
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Offline OSV-style advisory array JSON.
        #[arg(long)]
        advisories: Option<PathBuf>,
        /// OpenVEX-style justification JSON.
        #[arg(long)]
        vex: Option<PathBuf>,
        /// Optional Markdown report output path.
        #[arg(long)]
        report: Option<PathBuf>,
        /// Emit machine-readable JSON instead of a table.
        #[arg(long)]
        json: bool,
    },
    /// Build a signed release bundle (artifact copy, CycloneDX + SPDX SBOMs, report, manifest, sig).
    Bundle {
        /// Project directory containing `Cargo.lock`.
        #[arg(long, default_value = ".")]
        project: PathBuf,
        /// Primary release binary or firmware image (supports `TGWPKG01` header inspection).
        #[arg(long)]
        artifact: PathBuf,
        /// Ed25519 private signing key file (64 hex chars).
        #[arg(long)]
        key: PathBuf,
        /// Output bundle directory.
        #[arg(long)]
        out: PathBuf,
        /// Optional policy TOML file.
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Optional offline advisory JSON file.
        #[arg(long)]
        advisories: Option<PathBuf>,
        /// Optional VEX justification JSON file.
        #[arg(long)]
        vex: Option<PathBuf>,
        /// Optional hardware revision code.
        #[arg(long)]
        hw_rev: Option<u16>,
        /// Optional support end date (`YYYY-MM-DD`).
        #[arg(long)]
        support_until: Option<String>,
        /// Optional git commit SHA string.
        #[arg(long)]
        git_commit: Option<String>,
    },
    /// Verify a signed release bundle offline against an Ed25519 public key.
    Verify {
        /// Path to the release bundle directory.
        #[arg(long)]
        bundle: PathBuf,
        /// Ed25519 public key (64 hex chars or path to `.pub` file).
        #[arg(long)]
        pubkey: String,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli.command) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(1)
        }
    }
}

#[allow(clippy::too_many_lines)]
fn run(cmd: Commands) -> Result<ExitCode, String> {
    match cmd {
        Commands::Init {
            project,
            product,
            force,
        } => {
            let target = project.join("crakit.toml");
            if target.exists() && !force {
                return Err(format!(
                    "{} already exists; pass --force to overwrite",
                    target.display()
                ));
            }
            let name = product.unwrap_or_else(|| {
                project
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("product")
                    .to_string()
            });
            let today = Utc::now().date_naive();
            let support_end =
                NaiveDate::from_ymd_opt(today.year() + 5, today.month(), today.day().min(28))
                    .unwrap_or(today);
            let content = Policy::starter_toml(&name, &support_end.format("%Y-%m-%d").to_string());
            fs::create_dir_all(&project).map_err(|e| format!("create dir: {e}"))?;
            fs::write(&target, content).map_err(|e| format!("write {}: {e}", target.display()))?;
            println!("wrote {}", target.display());
            Ok(ExitCode::SUCCESS)
        }
        Commands::Keygen { out } => {
            fs::create_dir_all(&out).map_err(|e| format!("create {}: {e}", out.display()))?;
            let sk = ReleaseSigningKey::generate();
            let vk = sk.verifying_key();
            let priv_path = out.join("release.key");
            let pub_path = out.join("release.pub");
            fs::write(&priv_path, format!("{}\n", sk.to_hex()))
                .map_err(|e| format!("write private key: {e}"))?;
            set_owner_only_permissions(&priv_path);
            fs::write(&pub_path, format!("{}\n", vk.to_hex()))
                .map_err(|e| format!("write public key: {e}"))?;
            println!("private key: {}", priv_path.display());
            println!("public key:  {}", pub_path.display());
            println!("verifying_key_hex={}", vk.to_hex());
            Ok(ExitCode::SUCCESS)
        }
        Commands::Sbom {
            project,
            format,
            out,
            supplier,
            timestamp,
        } => {
            let graph = DependencyGraph::from_project_dir(&project).map_err(|e| e.to_string())?;
            let opts = SbomOptions {
                timestamp,
                supplier,
                tool_version: None,
            };
            let doc = render_sbom(&graph, format.into(), &opts);
            let text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
            if let Some(path) = out {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                    }
                }
                fs::write(&path, format!("{text}\n")).map_err(|e| e.to_string())?;
                println!(
                    "wrote {} ({} packages)",
                    path.display(),
                    graph.packages.len()
                );
            } else {
                println!("{text}");
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Check {
            project,
            policy,
            advisories,
            vex,
            report,
            json,
        } => {
            let graph = DependencyGraph::from_project_dir(&project).map_err(|e| e.to_string())?;
            let pol = load_policy(&project, policy.as_deref(), &graph)?;
            let adv = match advisories {
                Some(p) => load_advisories(&p).map_err(|e| e.to_string())?,
                None => Vec::new(),
            };
            let vex_doc = match vex {
                Some(p) => Some(VexDocument::from_file(&p).map_err(|e| e.to_string())?),
                None => None,
            };
            let eval = evaluate_project(
                &project,
                &graph,
                &pol,
                &adv,
                vex_doc.as_ref(),
                Utc::now().date_naive(),
            );
            if let Some(report_path) = report {
                fs::write(&report_path, render_markdown(&eval)).map_err(|e| e.to_string())?;
            }
            if json {
                let text = serde_json::to_string_pretty(&eval).map_err(|e| e.to_string())?;
                println!("{text}");
            } else {
                print_eval_table(&eval);
            }
            if eval.passed {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }
        Commands::Bundle {
            project,
            artifact,
            key,
            out,
            policy,
            advisories,
            vex,
            hw_rev,
            support_until,
            git_commit,
        } => {
            let graph = DependencyGraph::from_project_dir(&project).map_err(|e| e.to_string())?;
            let mut pol = load_policy(&project, policy.as_deref(), &graph)?;
            if support_until.is_some() {
                pol.support_until.clone_from(&support_until);
            }
            let key_hex =
                fs::read_to_string(&key).map_err(|e| format!("read key {}: {e}", key.display()))?;
            let signing_key = ReleaseSigningKey::from_hex(&key_hex).map_err(|e| e.to_string())?;

            let adv = match advisories {
                Some(p) => load_advisories(&p).map_err(|e| e.to_string())?,
                None => Vec::new(),
            };
            let vex_doc = match vex.as_deref() {
                Some(p) => Some(VexDocument::from_file(p).map_err(|e| e.to_string())?),
                None => None,
            };

            let eval = evaluate_project(
                &project,
                &graph,
                &pol,
                &adv,
                vex_doc.as_ref(),
                Utc::now().date_naive(),
            );
            fs::create_dir_all(&out).map_err(|e| format!("create {}: {e}", out.display()))?;

            let artifact_name = artifact
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| "invalid artifact filename".to_string())?
                .to_string();
            let bundle_artifact = out.join(&artifact_name);
            fs::copy(&artifact, &bundle_artifact).map_err(|e| format!("copy artifact: {e}"))?;

            let opts = SbomOptions {
                timestamp: None,
                supplier: pol.supplier.clone(),
                tool_version: None,
            };
            let cdx_path = out.join("sbom.cyclonedx.json");
            let spdx_path = out.join("sbom.spdx.json");
            let report_path = out.join("cra-report.md");

            let cdx =
                serde_json::to_string_pretty(&render_sbom(&graph, SbomFormat::CycloneDx, &opts))
                    .map_err(|e| e.to_string())?;
            let spdx = serde_json::to_string_pretty(&render_sbom(&graph, SbomFormat::Spdx, &opts))
                .map_err(|e| e.to_string())?;
            fs::write(&cdx_path, format!("{cdx}\n")).map_err(|e| e.to_string())?;
            fs::write(&spdx_path, format!("{spdx}\n")).map_err(|e| e.to_string())?;
            fs::write(&report_path, render_markdown(&eval)).map_err(|e| e.to_string())?;

            let mut files = vec![
                digest_file(&bundle_artifact, &artifact_name, "artifact")
                    .map_err(|e| e.to_string())?,
                digest_file(&cdx_path, "sbom.cyclonedx.json", "sbom_cyclonedx")
                    .map_err(|e| e.to_string())?,
                digest_file(&spdx_path, "sbom.spdx.json", "sbom_spdx")
                    .map_err(|e| e.to_string())?,
                digest_file(&report_path, "cra-report.md", "report").map_err(|e| e.to_string())?,
            ];

            if let Some(src_vex) = vex {
                let dst_vex = out.join("vex.json");
                fs::copy(&src_vex, &dst_vex).map_err(|e| format!("copy vex: {e}"))?;
                files.push(digest_file(&dst_vex, "vex.json", "vex").map_err(|e| e.to_string())?);
            }

            let tgwpkg = maybe_inspect_tgwpkg(&bundle_artifact);
            let manifest = ReleaseManifest {
                schema_version: 1,
                product: pol.product,
                version: graph.root_version,
                supplier: pol.supplier,
                hw_rev,
                support_until: pol.support_until,
                security_contact: pol.security_contact,
                git_commit,
                created_at: Utc::now().to_rfc3339(),
                signing_pubkey_hex: signing_key.verifying_key().to_hex(),
                tgwpkg,
                files,
            };

            let (manifest_path, sig_path) =
                write_signed_bundle(&out, &manifest, &signing_key).map_err(|e| e.to_string())?;
            println!("bundle ready: {}", out.display());
            println!("  manifest:   {}", manifest_path.display());
            println!("  signature:  {}", sig_path.display());
            println!("  files:      {}", manifest.files.len());
            println!(
                "  cra check:  {} ({} fail, {} warn)",
                if eval.passed { "PASS" } else { "FAIL" },
                eval.fail_count(),
                eval.warn_count()
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::Verify { bundle, pubkey } => {
            let key_text = if Path::new(&pubkey).is_file() {
                fs::read_to_string(&pubkey).map_err(|e| format!("read pubkey {pubkey}: {e}"))?
            } else {
                pubkey
            };
            let verifying_key =
                ReleaseVerifyingKey::from_hex(&key_text).map_err(|e| e.to_string())?;
            let manifest = verify_bundle(&bundle, &verifying_key).map_err(|e| e.to_string())?;
            println!(
                "VERIFIED {} v{} ({} files, signed {})",
                manifest.product,
                manifest.version,
                manifest.files.len(),
                manifest.created_at
            );
            if let Some(pkg) = manifest.tgwpkg {
                println!(
                    "  TGWPKG01: version_code={} hw_rev={} image_bytes={} crc_ok={}",
                    pkg.version_code, pkg.hw_rev, pkg.actual_image_size, pkg.frame_crc_ok
                );
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn load_policy(
    project: &Path,
    explicit: Option<&Path>,
    graph: &DependencyGraph,
) -> Result<Policy, String> {
    if let Some(path) = explicit {
        return Policy::from_file(path).map_err(|e| e.to_string());
    }
    let default_path = project.join("crakit.toml");
    if default_path.is_file() {
        Policy::from_file(&default_path).map_err(|e| e.to_string())
    } else {
        Ok(Policy {
            product: graph.root_name.clone(),
            ..Policy::default()
        })
    }
}

fn print_eval_table(eval: &crakit_core::policy::EvaluationReport) {
    let mut table = Table::new();
    table.load_preset(UTF8_FULL_CONDENSED);
    table.set_header(vec!["Control", "Check", "Status", "Details"]);
    for c in &eval.controls {
        let (label, color) = match c.status {
            CheckStatus::Pass => ("PASS", Color::Green),
            CheckStatus::Warn => ("WARN", Color::Yellow),
            CheckStatus::Fail => ("FAIL", Color::Red),
        };
        table.add_row(vec![
            Cell::new(&c.id),
            Cell::new(&c.title),
            Cell::new(label).fg(color),
            Cell::new(&c.detail),
        ]);
    }
    println!(
        "{} — {} packages ({} external)",
        eval.product, eval.package_count, eval.external_count
    );
    println!("{table}");
    println!(
        "Verdict: {} ({} fail, {} warn)",
        if eval.passed { "PASS" } else { "FAIL" },
        eval.fail_count(),
        eval.warn_count()
    );
}

#[cfg(unix)]
fn set_owner_only_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn set_owner_only_permissions(_path: &Path) {}
