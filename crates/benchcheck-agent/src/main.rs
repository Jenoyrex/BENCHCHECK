mod collector;
mod diagnostics;
mod runner;
mod subprocess;

use anyhow::{bail, Context, Result};

use benchcheck_core::{
    calculate_readiness, CheckStatus, MachineReport, Profile, ReadinessStatus,
    REPORT_SCHEMA_VERSION,
};

use clap::{Args, Parser, Subcommand};

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Parser)]
#[command(
    name = "benchcheck",
    version,
    about = "BENCHCHECK - Computer Lab Readiness Engine"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Scan(ScanArgs),
    Upload(UploadArgs),
}

#[derive(Args)]
struct ScanArgs {
    #[arg(short, long, default_value = "examples/profiles/data-science.json")]
    profile: PathBuf,

    #[arg(short, long, default_value = "reports/benchcheck-report.json")]
    output: PathBuf,
}

#[derive(Args)]
struct UploadArgs {
    #[arg(long, default_value = "http://127.0.0.1:8080")]
    server: String,

    #[arg(short, long, default_value = "reports/benchcheck-report.json")]
    report: PathBuf,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan(args) => run_scan(args)?,
        Commands::Upload(args) => run_upload(args)?,
    }

    Ok(())
}

fn run_scan(args: ScanArgs) -> Result<()> {
    println!();
    println!("========================================");
    println!("       BENCHCHECK DIAGNOSTIC ENGINE");
    println!("========================================");
    println!();

    println!("[1/5] Loading readiness profile...");

    let profile_content = fs::read_to_string(&args.profile)
        .with_context(|| format!("Could not read profile: {}", args.profile.display()))?;

    let profile: Profile =
        serde_json::from_str(&profile_content).context("Invalid profile JSON")?;

    if profile.id.trim().is_empty() {
        bail!("Profile ID cannot be empty.");
    }

    if profile.checks.is_empty() {
        bail!("Profile does not contain any checks.");
    }

    println!("      Loaded: {}", profile.name);

    println!();
    println!("[2/5] Collecting machine information...");

    let machine = collector::collect_machine_info();

    println!("      Hostname: {}", machine.hostname);
    println!("      OS: {}", machine.operating_system);
    println!("      Architecture: {}", machine.architecture);
    println!("      Logical CPUs: {}", machine.logical_cpu_count);

    let gib = 1024.0 * 1024.0 * 1024.0;

    println!(
        "      Available RAM: {:.2} GiB",
        machine.available_memory_bytes as f64 / gib
    );

    println!(
        "      Total RAM: {:.2} GiB",
        machine.total_memory_bytes as f64 / gib
    );

    println!();
    println!("[3/5] Running diagnostic checks...");

    let results = runner::run_checks(&profile, &machine);

    for result in &results {
        println!(
            "      [{:<5}] {}",
            check_status_label(result.status),
            result.name
        );
    }

    println!();
    println!("[4/5] Calculating machine readiness...");

    let readiness = calculate_readiness(&results);

    println!("      RESULT: {}", readiness_label(readiness));

    println!();
    println!("[5/5] Generating JSON report...");

    let generated_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let report = MachineReport {
        schema_version: REPORT_SCHEMA_VERSION,
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        generated_at_unix_seconds: generated_at,
        profile_id: profile.id.clone(),
        profile_name: profile.name.clone(),
        profile_version: profile.version,
        machine,
        readiness,
        results,
    };

    let json = serde_json::to_string_pretty(&report)?;

    if let Some(parent) = args.output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    fs::write(&args.output, json)?;

    println!("      Saved: {}", args.output.display());

    println!();
    println!("========================================");
    println!("          SCAN COMPLETED");
    println!("========================================");
    println!();

    Ok(())
}

fn run_upload(args: UploadArgs) -> Result<()> {
    println!();
    println!("========================================");
    println!("       BENCHCHECK REPORT UPLOADER");
    println!("========================================");
    println!();

    println!("[1/3] Loading diagnostic report...");

    let report_content = fs::read_to_string(&args.report)
        .with_context(|| format!("Could not read report: {}", args.report.display()))?;

    let report: MachineReport =
        serde_json::from_str(&report_content).context("Invalid diagnostic report JSON")?;

    println!("      Machine: {}", report.machine.hostname);
    println!("      Profile: {}", report.profile_name);
    println!("      Readiness: {}", readiness_label(report.readiness));

    if report.schema_version != REPORT_SCHEMA_VERSION {
        bail!(
            "Unsupported report schema version: {}",
            report.schema_version
        );
    }

    println!();
    println!("[2/3] Checking agent credential...");

    let token = std::env::var("BENCHCHECK_AGENT_TOKEN")
        .context("BENCHCHECK_AGENT_TOKEN is not set. Load the machine credential first.")?;

    let token = token.trim();

    if token.len() != 64 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("Agent credential is invalid. Check the environment variable or issue a new credential.");
    }

    println!("      Credential loaded.");

    let server = args.server.trim().trim_end_matches('/');

    if !(server.starts_with("http://") || server.starts_with("https://")) {
        bail!("Server address must begin with http:// or https://");
    }

    let endpoint = format!("{}/api/v1/agents/reports", server);

    println!();
    println!("[3/3] Uploading report to central server...");
    println!("      Endpoint: {}", endpoint);

    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("Could not initialize HTTP client")?;

    let response = client
        .post(&endpoint)
        .bearer_auth(token)
        .json(&report)
        .send()
        .context("Could not connect to BENCHCHECK Central Server")?;

    let status = response.status();

    let response_body = response
        .text()
        .context("Could not read central server response")?;

    if !status.is_success() {
        bail!(
            "Server rejected the report (HTTP {}). Response: {}",
            status,
            response_body
        );
    }

    println!();
    println!("========================================");
    println!("       REPORT UPLOAD ACCEPTED");
    println!("========================================");

    if !response_body.trim().is_empty() {
        println!();
        println!("Central server response:");
        println!("{}", response_body);
    }

    println!();

    Ok(())
}

fn readiness_label(status: ReadinessStatus) -> &'static str {
    match status {
        ReadinessStatus::Ready => "READY",
        ReadinessStatus::NeedsAttention => "NEEDS ATTENTION",
        ReadinessStatus::Blocked => "BLOCKED",
        ReadinessStatus::Unknown => "UNKNOWN",
    }
}

fn check_status_label(status: CheckStatus) -> &'static str {
    match status {
        CheckStatus::Pass => "PASS",
        CheckStatus::Warn => "WARN",
        CheckStatus::Fail => "FAIL",
        CheckStatus::Error => "ERROR",
    }
}
