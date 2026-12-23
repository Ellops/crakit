#![forbid(unsafe_code)]
//! The `crakit` program. See the README for what each command does.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use comfy_table::{presets::UTF8_FULL_CONDENSED, Cell, Color, ContentArrangement, Table};
use crakit_core::advisory::AdvisoryDb;
use crakit_core::bundle::{
    verify_bundle, write_signed_bundle, FileDigest, ReleaseManifest, ReleaseSigningKey,
    ReleaseVerifyingKey, MANIFEST_FILE, MANIFEST_VERSION, SIGNATURE_FILE,
};
use crakit_core::lockfile::DependencyGraph;
use crakit_core::policy::{evaluate_project, CheckStatus, EvaluationReport, Policy};
use crakit_core::report::render_markdown;
use crakit_core::sbom::{render_sbom, SbomFormat, SbomOptions};
use crakit_core::tgwpkg::inspect_tgwpkg;
use crakit_core::vex::VexDocument;
use jiff::civil::Date;
use jiff::tz::TimeZone;
use jiff::Timestamp;

#[derive(Parser)]
#[command(
    name = "crakit",
    version,
    about = "Checks a Rust project before a release, makes its SBOM, and signs the result"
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
    /// Write a `crakit.toml` to start from.
    Init {
        /// Target project directory.
        #[arg(long, default_value = ".")]
        project: PathBuf,
        /// Product name. Default: the root package, or else the folder.
        #[arg(long)]
        product: Option<String>,
        /// Overwrite existing `crakit.toml`.
        #[arg(long)]
        force: bool,
    },
    /// Generate an Ed25519 key pair, `release.key` and `release.pub`. Never replaces a key.
    Keygen {
        /// Output directory for key files.
        #[arg(long)]
        out: PathBuf,
    },
    /// Generate a reproducible CycloneDX 1.6 or SPDX 2.3 JSON SBOM from `Cargo.lock`.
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
        /// Supplier name (default: `supplier` in `crakit.toml`).
        #[arg(long)]
        supplier: Option<String>,
        /// Time of the SBOM, such as `2026-12-23T12:00:00Z`. Default: `SOURCE_DATE_EPOCH` if
        /// set, otherwise none, so the output is the same on every run.
        #[arg(long)]
        timestamp: Option<Timestamp>,
    },
    /// Check the project: known vulnerabilities, disclosure policy, support period, release key.
    ///
    /// Exits with 0 when no check fails, 2 when one does, and 1 on an error.
    Check {
        /// Project directory containing `Cargo.lock`.
        #[arg(long, default_value = ".")]
        project: PathBuf,
        /// Policy TOML path (defaults to `<project>/crakit.toml` if present).
        #[arg(long)]
        policy: Option<PathBuf>,
        /// OSV advisories: a JSON file, or a folder of them.
        #[arg(long)]
        advisories: Option<PathBuf>,
        /// OpenVEX document that explains advisories.
        #[arg(long)]
        vex: Option<PathBuf>,
        /// Also write the results to this Markdown file.
        #[arg(long)]
        report: Option<PathBuf>,
        /// Print JSON instead of a table.
        #[arg(long)]
        json: bool,
    },
    /// Check a project, then sign a release: the artifact, both SBOMs, the report and the VEX
    /// document.
    ///
    /// Exits with 2 and writes nothing when a check fails.
    Bundle(BundleArgs),
    /// Verify a bundle offline: the signature, every file, and that no other file is there.
    Verify {
        /// Path to the release bundle directory.
        #[arg(long)]
        bundle: PathBuf,
        /// Public key: 64 hex characters, or the path of `release.pub`.
        #[arg(long)]
        pubkey: String,
    },
}

#[derive(Args)]
struct BundleArgs {
    /// Project directory containing `Cargo.lock`.
    #[arg(long, default_value = ".")]
    project: PathBuf,
    /// The release binary or firmware image. A `TGWPKG01` OTA package is checked too.
    #[arg(long)]
    artifact: PathBuf,
    /// Private key file from `crakit keygen`.
    #[arg(long)]
    key: PathBuf,
    /// Folder for the bundle. It must be new or empty.
    #[arg(long)]
    out: PathBuf,
    /// Policy TOML path (defaults to `<project>/crakit.toml` if present).
    #[arg(long)]
    policy: Option<PathBuf>,
    /// OSV advisories: a JSON file, or a folder of them.
    #[arg(long)]
    advisories: Option<PathBuf>,
    /// OpenVEX document that explains advisories.
    #[arg(long)]
    vex: Option<PathBuf>,
    /// Hardware revision. Taken from the artifact if that is an OTA package.
    #[arg(long)]
    hw_rev: Option<u16>,
    /// Last day of security updates (`YYYY-MM-DD`), instead of the one in `crakit.toml`.
    #[arg(long)]
    support_until: Option<Date>,
    /// Git commit of the release.
    #[arg(long)]
    git_commit: Option<String>,
    /// Sign even if a check fails. The manifest records that it did.
    #[arg(long)]
    allow_failing: bool,
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let _ = err.print();
            // clap would exit with 2, but that means here that a check failed.
            return ExitCode::from(u8::from(err.use_stderr()));
        }
    };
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
            fs::create_dir_all(&project).map_err(|e| format!("create dir: {e}"))?;
            let name = product.unwrap_or_else(|| product_name(&project));
            fs::write(&target, Policy::starter_toml(&name))
                .map_err(|e| format!("write {}: {e}", target.display()))?;
            println!("wrote {}", target.display());
            Ok(ExitCode::SUCCESS)
        }
        Commands::Keygen { out } => {
            fs::create_dir_all(&out).map_err(|e| format!("create {}: {e}", out.display()))?;
            let sk = ReleaseSigningKey::generate();
            let vk = sk.verifying_key();
            let priv_path = out.join("release.key");
            let pub_path = out.join("release.pub");
            if pub_path.exists() {
                return Err(format!("{} already exists", pub_path.display()));
            }
            write_new(&priv_path, &sk.to_hex(), true)?;
            write_new(&pub_path, &vk.to_hex(), false)?;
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
            let (graph, pol) = load_project(&project, None)?;
            let opts = SbomOptions {
                timestamp: match timestamp {
                    Some(given) => Some(to_seconds(given)?),
                    None => source_date_epoch()?,
                },
                supplier: supplier.or_else(|| pol.supplier.clone()),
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
                    "wrote {} ({} packages; {} used only by tests left out)",
                    path.display(),
                    graph.shipped().count(),
                    graph.packages.len() - graph.shipped().count()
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
            let (graph, pol) = load_project(&project, policy.as_deref())?;
            let eval = evaluate(
                &project,
                &graph,
                &pol,
                advisories.as_deref(),
                vex.as_deref(),
            )?;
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
        Commands::Bundle(args) => bundle(args),
        Commands::Verify { bundle, pubkey } => {
            let is_key = |c: char| c.is_ascii_hexdigit();
            let key_text = if pubkey.len() == 64 && pubkey.chars().all(is_key) {
                pubkey
            } else {
                fs::read_to_string(&pubkey).map_err(|e| format!("read public key {pubkey}: {e}"))?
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
            if let Some(offer) = manifest.tgwpkg {
                println!(
                    "  OTA package: version code {}, hardware revision {}, {} bytes",
                    offer.version_code, offer.hw_rev, offer.image_size
                );
            }
            if !manifest.checks_passed {
                println!("  WARNING: signed although a check failed, see {REPORT_FILE}");
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// Files that `bundle` writes itself.
const CYCLONEDX_FILE: &str = "sbom.cyclonedx.json";
const SPDX_FILE: &str = "sbom.spdx.json";
const REPORT_FILE: &str = "cra-report.md";
const VEX_FILE: &str = "vex.json";

fn bundle(args: BundleArgs) -> Result<ExitCode, String> {
    let (graph, mut policy) = load_project(&args.project, args.policy.as_deref())?;
    let version = graph
        .root_version
        .clone()
        .ok_or("the workspace members have different versions: set `version` in crakit.toml")?;
    policy.support_until = args.support_until.or(policy.support_until);

    let key = load_release_key(&args.key, &policy)?;
    let name = artifact_name(&args.artifact)?;
    let artifact = read(&args.artifact)?;
    let offer = inspect_tgwpkg(&artifact).map_err(|e| format!("{name}: {e}"))?;
    if let (Some(wanted), Some(offer)) = (args.hw_rev, &offer) {
        if wanted != offer.hw_rev {
            return Err(format!(
                "{name} is for hardware revision {}, not {wanted}",
                offer.hw_rev
            ));
        }
    }

    let eval = evaluate(
        &args.project,
        &graph,
        &policy,
        args.advisories.as_deref(),
        args.vex.as_deref(),
    )?;
    if !eval.passed && !args.allow_failing {
        print_eval_table(&eval);
        eprintln!("not signed: fix what failed, or pass --allow-failing");
        return Ok(ExitCode::from(2));
    }

    let now = to_seconds(Timestamp::now())?;
    let opts = SbomOptions {
        timestamp: Some(source_date_epoch()?.unwrap_or_else(|| now.clone())),
        supplier: policy.supplier.clone(),
    };
    let sbom = |format| {
        serde_json::to_string_pretty(&render_sbom(&graph, format, &opts))
            .map(|text| format!("{text}\n").into_bytes())
            .map_err(|e| e.to_string())
    };
    let mut files = vec![
        (name.as_str(), "artifact", artifact),
        (
            CYCLONEDX_FILE,
            "sbom_cyclonedx",
            sbom(SbomFormat::CycloneDx)?,
        ),
        (SPDX_FILE, "sbom_spdx", sbom(SbomFormat::Spdx)?),
        (REPORT_FILE, "report", render_markdown(&eval).into_bytes()),
    ];
    if let Some(vex) = &args.vex {
        files.push((VEX_FILE, "vex", read(vex)?));
    }

    // Nothing is written before this point, so a refused release leaves no files behind.
    let create = |e| format!("create {}: {e}", args.out.display());
    fs::create_dir_all(&args.out).map_err(create)?;
    if fs::read_dir(&args.out).map_err(create)?.next().is_some() {
        return Err(format!("{} is not empty", args.out.display()));
    }
    for (name, _, bytes) in &files {
        fs::write(args.out.join(name), bytes).map_err(|e| format!("write {name}: {e}"))?;
    }
    let manifest = ReleaseManifest {
        schema_version: MANIFEST_VERSION,
        product: policy.product,
        version,
        supplier: policy.supplier,
        hw_rev: args.hw_rev.or(offer.as_ref().map(|o| o.hw_rev)),
        support_until: policy.support_until.map(|d| d.to_string()),
        security_contact: policy.security_contact,
        git_commit: args.git_commit,
        created_at: now,
        signing_pubkey_hex: key.verifying_key().to_hex(),
        tgwpkg: offer,
        checks_passed: eval.passed,
        files: files
            .iter()
            .map(|(name, role, bytes)| FileDigest::new(name, role, bytes))
            .collect(),
    };
    write_signed_bundle(&args.out, &manifest, &key).map_err(|e| e.to_string())?;
    println!(
        "signed {} {}: {} files in {}",
        manifest.product,
        manifest.version,
        manifest.files.len(),
        args.out.display()
    );
    println!(
        "checks: {} ({} failed, {} warnings), see {REPORT_FILE}",
        if eval.passed { "PASS" } else { "FAIL" },
        eval.fail_count(),
        eval.warn_count()
    );
    Ok(ExitCode::SUCCESS)
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))
}

/// Reads the private key. If crakit.toml names a release key, it must be that one.
fn load_release_key(path: &Path, policy: &Policy) -> Result<ReleaseSigningKey, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let key = ReleaseSigningKey::from_hex(&text).map_err(|e| e.to_string())?;
    let given = key.verifying_key().to_hex();
    match &policy.release_pubkey_hex {
        Some(pinned) if !pinned.eq_ignore_ascii_case(&given) => Err(format!(
            "{} is not the release key: crakit.toml has {pinned}, this one is {given}",
            path.display()
        )),
        _ => Ok(key),
    }
}

/// The file name of the artifact, unless the bundle needs that name for another file.
/// Windows and macOS do not tell `VEX.json` from `vex.json`.
fn artifact_name(artifact: &Path) -> Result<String, String> {
    let name = artifact
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("{} has no usable file name", artifact.display()))?;
    let reserved = [
        CYCLONEDX_FILE,
        SPDX_FILE,
        REPORT_FILE,
        VEX_FILE,
        MANIFEST_FILE,
        SIGNATURE_FILE,
    ];
    if reserved.iter().any(|r| r.eq_ignore_ascii_case(name)) {
        return Err(format!(
            "the bundle has its own {name}: rename the artifact"
        ));
    }
    Ok(name.to_string())
}

/// The name of the root package, or else of the folder.
fn product_name(project: &Path) -> String {
    if let Ok(graph) = DependencyGraph::from_project_dir(project) {
        return graph.root_name;
    }
    // `.` has no name of its own, so ask for the full path.
    fs::canonicalize(project)
        .ok()
        .and_then(|full| Some(full.file_name()?.to_str()?.to_string()))
        .unwrap_or_else(|| "product".to_string())
}

/// Reads the project and its policy. The policy names a workspace that has no root package.
fn load_project(
    project: &Path,
    policy: Option<&Path>,
) -> Result<(DependencyGraph, Policy), String> {
    let mut graph = DependencyGraph::from_project_dir(project).map_err(|e| e.to_string())?;
    let policy = load_policy(project, policy, &graph)?;
    graph.name_workspace(&policy.product, policy.version.as_deref());
    Ok((graph, policy))
}

/// `SOURCE_DATE_EPOCH` is the usual way to ask for reproducible dates
/// (<https://reproducible-builds.org/specs/source-date-epoch/>).
fn source_date_epoch() -> Result<Option<String>, String> {
    let Ok(raw) = std::env::var("SOURCE_DATE_EPOCH") else {
        return Ok(None);
    };
    let time = raw
        .trim()
        .parse()
        .ok()
        .and_then(|secs| Timestamp::from_second(secs).ok())
        .ok_or_else(|| format!("SOURCE_DATE_EPOCH is not a Unix time: `{raw}`"))?;
    to_seconds(time).map(Some)
}

/// SPDX allows no fractions of a second.
fn to_seconds(time: Timestamp) -> Result<String, String> {
    Timestamp::from_second(time.as_second())
        .map(|t| t.to_string())
        .map_err(|e| e.to_string())
}

fn evaluate(
    project: &Path,
    graph: &DependencyGraph,
    policy: &Policy,
    advisories: Option<&Path>,
    vex: Option<&Path>,
) -> Result<EvaluationReport, String> {
    let advisories = advisories
        .map(AdvisoryDb::load)
        .transpose()
        .map_err(|e| e.to_string())?;
    let vex = vex
        .map(VexDocument::from_file)
        .transpose()
        .map_err(|e| e.to_string())?;
    Ok(evaluate_project(
        project,
        graph,
        policy,
        advisories.as_ref(),
        vex.as_ref(),
        TimeZone::UTC.to_datetime(Timestamp::now()).date(),
    ))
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
        Ok(Policy::new(graph.root_name.clone()))
    }
}

fn print_eval_table(eval: &EvaluationReport) {
    let mut table = Table::new();
    table.load_preset(UTF8_FULL_CONDENSED);
    table.set_content_arrangement(ContentArrangement::Dynamic);
    table.set_header(vec!["Check", "CRA", "Result", "Details"]);
    for c in &eval.controls {
        let (label, color) = match c.status {
            CheckStatus::Pass => ("PASS", Color::Green),
            CheckStatus::Warn => ("WARN", Color::Yellow),
            CheckStatus::Fail => ("FAIL", Color::Red),
        };
        table.add_row(vec![
            Cell::new(c.title),
            Cell::new(c.reference),
            Cell::new(label).fg(color),
            Cell::new(&c.detail),
        ]);
    }
    println!(
        "{}: {} packages ({} external)",
        eval.product, eval.package_count, eval.external_count
    );
    println!("{table}");
    println!(
        "Result: {} ({} failed, {} warnings)",
        if eval.passed { "PASS" } else { "FAIL" },
        eval.fail_count(),
        eval.warn_count()
    );
}

/// Creates a key file. An existing one is never replaced: without the old private key, no
/// update can be signed for devices that trust it.
fn write_new(path: &Path, text: &str, private: bool) -> Result<(), String> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private; // the file gets the permissions of its folder
    options
        .open(path)
        .and_then(|mut file| writeln!(file, "{text}"))
        .map_err(|e| format!("create {}: {e}", path.display()))
}
