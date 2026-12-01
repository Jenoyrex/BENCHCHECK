use benchcheck_core::{CheckDefinition, CheckKind, CheckResult, CheckStatus, MachineInfo, Profile};

use std::process::{Command, Stdio};

use std::time::Duration;

use wait_timeout::ChildExt;

pub fn run_checks(profile: &Profile, machine: &MachineInfo) -> Vec<CheckResult> {
    profile
        .checks
        .iter()
        .map(|check| run_single_check(check, machine))
        .collect()
}

fn run_single_check(check: &CheckDefinition, machine: &MachineInfo) -> CheckResult {
    match &check.kind {
        CheckKind::PythonAvailable => match find_python_version() {
            Ok(version) => CheckResult {
                id: check.id.clone(),
                name: check.name.clone(),
                required: check.required,
                status: CheckStatus::Pass,
                expected: "Python runtime available".to_string(),
                observed: version.clone(),
                message: format!("Python runtime detected: {}", version),
            },

            Err(error) => CheckResult {
                id: check.id.clone(),
                name: check.name.clone(),
                required: check.required,
                status: CheckStatus::Fail,
                expected: "Python runtime available".to_string(),
                observed: "Not found".to_string(),
                message: error,
            },
        },

        CheckKind::MinimumRamGb { minimum } => {
            let gib = 1024.0 * 1024.0 * 1024.0;

            let available_gib = machine.available_memory_bytes as f64 / gib;

            let passed = available_gib >= *minimum as f64;

            let status = if passed {
                CheckStatus::Pass
            } else {
                CheckStatus::Fail
            };

            CheckResult {
                id: check.id.clone(),
                name: check.name.clone(),
                required: check.required,
                status,
                expected: format!("At least {} GiB available RAM", minimum),
                observed: format!("{:.2} GiB available", available_gib),
                message: if passed {
                    "Available memory meets the requirement.".to_string()
                } else {
                    format!(
                        "Insufficient available memory. Required: {} GiB, available: {:.2} GiB.",
                        minimum, available_gib
                    )
                },
            }
        }

        CheckKind::MinimumLogicalCpus { minimum } => {
            let passed = machine.logical_cpu_count >= *minimum;

            let status = if passed {
                CheckStatus::Pass
            } else {
                CheckStatus::Fail
            };

            CheckResult {
                id: check.id.clone(),
                name: check.name.clone(),
                required: check.required,
                status,
                expected: format!("At least {} logical CPUs", minimum),
                observed: format!("{} logical CPUs", machine.logical_cpu_count),
                message: if passed {
                    "CPU requirement satisfied.".to_string()
                } else {
                    "Insufficient logical CPU count.".to_string()
                },
            }
        }
    }
}

fn find_python_version() -> Result<String, String> {
    let candidates: Vec<(&str, Vec<&str>)> = if cfg!(windows) {
        vec![
            ("py", vec!["-3", "--version"]),
            ("python", vec!["--version"]),
        ]
    } else {
        vec![
            ("python3", vec!["--version"]),
            ("python", vec!["--version"]),
        ]
    };

    let mut last_error = "Python runtime was not found.".to_string();

    for (program, arguments) in candidates {
        match run_version_command(program, &arguments) {
            Ok(version) => return Ok(version),
            Err(error) => last_error = error,
        }
    }

    Err(last_error)
}

fn run_version_command(program: &str, arguments: &[&str]) -> Result<String, String> {
    let mut child = Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("Could not start {}: {}", program, error))?;

    let status = match child.wait_timeout(Duration::from_secs(5)) {
        Ok(Some(status)) => status,

        Ok(None) => {
            let _ = child.kill();
            let _ = child.wait();

            return Err(format!("{} version command timed out.", program));
        }

        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();

            return Err(format!("Could not wait for {}: {}", program, error));
        }
    };

    let output = child
        .wait_with_output()
        .map_err(|error| error.to_string())?;

    if !status.success() {
        return Err(format!("{} exited unsuccessfully.", program));
    }

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();

    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();

    let version = if stdout.is_empty() { stderr } else { stdout };

    if version.is_empty() {
        Ok("Python available".to_string())
    } else {
        Ok(version)
    }
}
