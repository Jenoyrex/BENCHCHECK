mod collector;
mod diagnostics;
mod local_secret;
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
    Enroll(EnrollArgs),
    Run(RunArgs),
    Status,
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

#[derive(Args)]
struct EnrollArgs {
    #[arg(long)]
    server: String,
}

#[derive(Args)]
struct RunArgs {
    #[arg(long, default_value_t = 60)]
    heartbeat_seconds: u64,
    #[arg(long, default_value_t = 20)]
    poll_seconds: u64,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan(args) => run_scan(args)?,
        Commands::Upload(args) => run_upload(args)?,
        Commands::Enroll(args) => run_enroll(args)?,
        Commands::Run(args) => run_agent(args)?,
        Commands::Status => print_status()?,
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

    let server = validate_server_url(&args.server)?;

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

    if !status.is_success() {
        bail!("Server rejected the report (HTTP {}).", status);
    }

    println!();
    println!("========================================");
    println!("       REPORT UPLOAD ACCEPTED");
    println!("========================================");

    println!();

    Ok(())
}

fn validate_server_url(value: &str) -> Result<String> {
    let url = reqwest::Url::parse(value.trim()).context("Invalid Central URL")?;
    let host = url.host_str().unwrap_or_default();
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback());
    if url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
        bail!("Central must use HTTPS outside loopback for Agent traffic");
    }
    if url.username() != ""
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        bail!("Central URL must not contain user information, query, or fragment");
    }
    Ok(value.trim().trim_end_matches('/').to_string())
}

fn build_agent_http_client(timeout: Duration) -> Result<reqwest::blocking::Client> {
    let mut builder = reqwest::blocking::Client::builder()
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none());
    if let Some(path) = std::env::var_os("BENCHCHECK_CA_CERT_PATH") {
        let pem =
            std::fs::read(path).context("Could not read configured Central CA certificate")?;
        let certificate = reqwest::Certificate::from_pem(&pem)
            .context("Configured Central CA certificate is invalid")?;
        builder = builder.add_root_certificate(certificate);
    }
    builder.build().context("Could not initialize HTTPS client")
}

#[cfg(windows)]
fn read_pairing_code() -> Result<String> {
    use std::io::{self, Write};
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT, STD_INPUT_HANDLE,
    };
    print!("One-time enrollment code: ");
    io::stdout().flush()?;
    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    let mut mode = 0;
    let changed = unsafe { GetConsoleMode(handle, &mut mode) } != 0
        && unsafe { SetConsoleMode(handle, mode & !ENABLE_ECHO_INPUT) } != 0;
    let mut code = String::new();
    let result = io::stdin().read_line(&mut code);
    if changed {
        let _ = unsafe { SetConsoleMode(handle, mode) };
        println!();
    }
    result?;
    Ok(code.trim().to_string())
}

#[cfg(not(windows))]
fn read_pairing_code() -> Result<String> {
    use std::io::{self, Write};
    print!("One-time enrollment code: ");
    io::stdout().flush()?;
    let mut code = String::new();
    io::stdin().read_line(&mut code)?;
    Ok(code.trim().to_string())
}

fn run_enroll(args: EnrollArgs) -> Result<()> {
    let server = validate_server_url(&args.server)?;
    let code = read_pairing_code()?;
    if code.len() != 32 || !code.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("Enrollment code format is invalid");
    }
    let machine = collector::collect_machine_info();
    let client = build_agent_http_client(Duration::from_secs(15))?;
    let response = client
        .post(format!("{server}/api/v1/agents/enroll"))
        .json(&serde_json::json!({
            "code": code,
            "hostname": machine.hostname,
            "operating_system": machine.operating_system,
            "architecture": machine.architecture,
            "logical_cpu_count": machine.logical_cpu_count,
            "total_memory_bytes": machine.total_memory_bytes,
        }))
        .send()
        .context("Could not reach Central enrollment service")?;
    if !response.status().is_success() {
        bail!(
            "Enrollment request was rejected (HTTP {})",
            response.status()
        );
    }
    let enrollment: serde_json::Value = response.json().context("Invalid enrollment response")?;
    let pending_id = enrollment["pending_machine_id"]
        .as_str()
        .context("Enrollment response is incomplete")?
        .to_string();
    let polling_token = enrollment["polling_token"]
        .as_str()
        .context("Enrollment response is incomplete")?
        .to_string();
    if polling_token.len() != 64 || !polling_token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("Enrollment response is invalid");
    }

    let mut delay = Duration::from_secs(2);
    let expiry = enrollment["expires_at_unix_seconds"].as_u64().unwrap_or(0);
    loop {
        if current_unix_seconds() >= expiry {
            bail!("Enrollment request expired before approval");
        }
        std::thread::sleep(
            delay
                + Duration::from_millis(
                    (SystemTime::now()
                        .duration_since(UNIX_EPOCH)?
                        .subsec_millis()
                        % 500) as u64,
                ),
        );
        match client
            .get(format!("{server}/api/v1/agents/enrollments/{pending_id}"))
            .bearer_auth(&polling_token)
            .send()
        {
            Ok(response) if response.status().is_success() => {
                let poll: serde_json::Value = response.json()?;
                match poll["status"].as_str().unwrap_or_default() {
                    "pending" => {}
                    "approved" => {
                        let machine_id = poll["machine_id"]
                            .as_str()
                            .context("Approval response is incomplete")?;
                        let token = poll["agent_token"]
                            .as_str()
                            .context("Approval response is incomplete")?;
                        local_secret::save(&local_secret::AgentConfig {
                            server: server.clone(),
                            machine_id: machine_id.to_string(),
                            token: token.to_string(),
                        })?;
                        println!("Enrollment approved. Credentials stored with Windows DPAPI.");
                        return Ok(());
                    }
                    _ => bail!("Enrollment was rejected, expired, or revoked"),
                }
            }
            Ok(response) if response.status().is_client_error() => {
                bail!("Enrollment polling was rejected")
            }
            _ => {}
        }
        delay = (delay * 2).min(Duration::from_secs(30));
    }
}

fn current_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn build_report(profile: &Profile) -> MachineReport {
    let machine = collector::collect_machine_info();
    let results = runner::run_checks(profile, &machine);
    MachineReport {
        schema_version: REPORT_SCHEMA_VERSION,
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        generated_at_unix_seconds: current_unix_seconds(),
        profile_id: profile.id.clone(),
        profile_name: profile.name.clone(),
        profile_version: profile.version,
        machine,
        readiness: calculate_readiness(&results),
        results,
    }
}

fn run_agent(args: RunArgs) -> Result<()> {
    if !(10..=3600).contains(&args.heartbeat_seconds) || !(5..=3600).contains(&args.poll_seconds) {
        bail!("Heartbeat and polling intervals must be between 5 seconds and one hour");
    }
    let config = local_secret::load()?;
    let server = validate_server_url(&config.server)?;
    let client = build_agent_http_client(Duration::from_secs(20))?;
    let mut last_heartbeat = 0_u64;
    let mut delay = Duration::from_secs(2);
    loop {
        let now = current_unix_seconds();
        let mut cycle_ok = true;
        if now.saturating_sub(last_heartbeat) >= args.heartbeat_seconds {
            let response = client
                .post(format!("{server}/api/v1/agents/heartbeat"))
                .bearer_auth(&config.token)
                .json(&serde_json::json!({
                    "agent_version": env!("CARGO_PKG_VERSION"),
                    "capabilities": ["typed-checks-v1", "scheduled-jobs-v1"],
                }))
                .send();
            match response {
                Ok(response) if response.status().is_success() => last_heartbeat = now,
                _ => cycle_ok = false,
            }
        }
        if let Ok(response) = client
            .get(format!("{server}/api/v1/agents/jobs/next"))
            .bearer_auth(&config.token)
            .send()
        {
            if response.status().is_success()
                && response.status() != reqwest::StatusCode::NO_CONTENT
            {
                let job: serde_json::Value = response.json()?;
                let job_id = job["job_id"].as_str().context("Scan job is incomplete")?;
                let profile: Profile = serde_json::from_value(job["profile"].clone())
                    .context("Scan profile is invalid")?;
                let report = build_report(&profile);
                match client
                    .post(format!("{server}/api/v1/agents/jobs/{job_id}/report"))
                    .bearer_auth(&config.token)
                    .json(&report)
                    .send()
                {
                    Ok(response) if response.status().is_success() => {
                        println!("Diagnostic job completed: {}", job_id);
                    }
                    _ => {
                        let _ = client
                            .post(format!("{server}/api/v1/agents/jobs/{job_id}/failed"))
                            .bearer_auth(&config.token)
                            .send();
                        cycle_ok = false;
                    }
                }
            }
        } else {
            cycle_ok = false;
        }
        if cycle_ok {
            delay = Duration::from_secs(args.poll_seconds);
        } else {
            let jitter = (SystemTime::now()
                .duration_since(UNIX_EPOCH)?
                .subsec_millis()
                % 1000) as u64;
            std::thread::sleep(delay + Duration::from_millis(jitter));
            delay = (delay * 2).min(Duration::from_secs(300));
            continue;
        }
        std::thread::sleep(delay);
    }
}

fn print_status() -> Result<()> {
    let config = local_secret::load()?;
    println!("Machine: {}", config.machine_id);
    println!("Central: {}", config.server);
    println!("Credential: protected in current Windows user profile");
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

#[cfg(test)]
mod transport_configuration_tests {
    use super::validate_server_url;

    #[test]
    fn plaintext_agent_transport_is_limited_to_loopback() {
        assert!(validate_server_url("http://127.0.0.1:8081").is_ok());
        assert!(validate_server_url("http://localhost:8081").is_ok());
        assert!(validate_server_url("http://192.168.1.20:8081").is_err());
    }

    #[test]
    fn https_agent_transport_accepts_a_dns_name() {
        assert_eq!(
            validate_server_url("https://benchcheck-central.college.example:8081").unwrap(),
            "https://benchcheck-central.college.example:8081"
        );
    }

    #[test]
    fn server_url_rejects_credentials_and_query_string() {
        assert!(validate_server_url("https://user@central.example:8081").is_err());
        assert!(validate_server_url("https://central.example:8081/?token=hidden").is_err());
    }
}
