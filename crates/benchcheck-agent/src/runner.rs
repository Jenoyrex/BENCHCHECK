use benchcheck_core::{
    CheckDefinition, CheckKind, CheckResult, CheckStatus, MachineInfo, Profile, PythonPackage,
};

use std::process::{Command, Stdio};

use std::time::Duration;

use wait_timeout::ChildExt;

const COMMAND_TIMEOUT_SECONDS: u64 = 15;

// -----------------------------------------------
// RUN ALL PROFILE CHECKS
// -----------------------------------------------

pub fn run_checks(profile: &Profile, machine: &MachineInfo) -> Vec<CheckResult> {
    profile
        .checks
        .iter()
        .map(|check| run_single_check(check, machine))
        .collect()
}

// -----------------------------------------------
// RUN INDIVIDUAL CHECK
// -----------------------------------------------

fn run_single_check(check: &CheckDefinition, machine: &MachineInfo) -> CheckResult {
    match &check.kind {
        CheckKind::PythonAvailable => {
            let script = "import sys; print('.'.join(map(str, sys.version_info[:3])))";

            match run_python_script(script) {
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
                    observed: "Unavailable".to_string(),
                    message: error,
                },
            }
        }

        CheckKind::PythonMinimumVersion {
            minimum_major,
            minimum_minor,
        } => {
            let script = "import sys; print('.'.join(map(str, sys.version_info[:3])))";

            match run_python_script(script) {
                Ok(version) => {
                    let actual = parse_python_version(&version);

                    let passed = actual.map_or(false, |(major, minor, _)| {
                        (major, minor) >= (*minimum_major, *minimum_minor)
                    });

                    CheckResult {
                        id: check.id.clone(),
                        name: check.name.clone(),
                        required: check.required,
                        status: if passed {
                            CheckStatus::Pass
                        } else {
                            CheckStatus::Fail
                        },
                        expected: format!("Python {}.{} or later", minimum_major, minimum_minor),
                        observed: format!("Python {}", version),
                        message: if passed {
                            "Python version satisfies the requirement.".to_string()
                        } else {
                            format!(
                                "Python version is too old or invalid. Detected: {}",
                                version
                            )
                        },
                    }
                }

                Err(error) => CheckResult {
                    id: check.id.clone(),
                    name: check.name.clone(),
                    required: check.required,
                    status: CheckStatus::Fail,
                    expected: format!("Python {}.{} or later", minimum_major, minimum_minor),
                    observed: "Unavailable".to_string(),
                    message: error,
                },
            }
        }

        CheckKind::PythonPackageImport { package } => {
            let (module_name, display_name) = match package {
                PythonPackage::Numpy => ("numpy", "NumPy"),
                PythonPackage::Pandas => ("pandas", "Pandas"),
            };

            let script = format!(
                "import importlib; m=importlib.import_module({:?}); print(getattr(m, '__version__', 'installed'))",
                module_name
            );

            match run_python_script(&script) {
                Ok(version) => CheckResult {
                    id: check.id.clone(),
                    name: check.name.clone(),
                    required: check.required,
                    status: CheckStatus::Pass,
                    expected: format!("{} import succeeds", display_name),
                    observed: format!("{} version {}", display_name, version),
                    message: format!("{} imported successfully.", display_name),
                },

                Err(error) => CheckResult {
                    id: check.id.clone(),
                    name: check.name.clone(),
                    required: check.required,
                    status: CheckStatus::Fail,
                    expected: format!("{} import succeeds", display_name),
                    observed: "Import failed".to_string(),
                    message: format!("{} could not be imported: {}", display_name, error),
                },
            }
        }

        CheckKind::MinimumRamGb { minimum } => {
            let gib = 1024.0 * 1024.0 * 1024.0;

            let available_gib = machine.available_memory_bytes as f64 / gib;

            let passed = available_gib >= *minimum as f64;

            CheckResult {
                id: check.id.clone(),
                name: check.name.clone(),
                required: check.required,
                status: if passed {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Fail
                },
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

            CheckResult {
                id: check.id.clone(),
                name: check.name.clone(),
                required: check.required,
                status: if passed {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Fail
                },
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

// -----------------------------------------------
// PYTHON VERSION PARSER
// -----------------------------------------------

fn parse_python_version(version: &str) -> Option<(u32, u32, u32)> {
    let mut parts = version.trim().split('.');

    Some((
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    ))
}

// -----------------------------------------------
// FIND THE PYTHON INTERPRETER
// -----------------------------------------------

fn resolve_python_interpreter() -> Result<(&'static str, Vec<&'static str>), String> {
    let candidates: Vec<(&str, Vec<&str>)> = if cfg!(windows) {
        vec![("py", vec!["-3"]), ("python", vec![])]
    } else {
        vec![("python3", vec![]), ("python", vec![])]
    };

    let mut errors = Vec::new();

    for (program, prefix) in candidates {
        let mut arguments = prefix.clone();
        arguments.push("--version");

        match execute_command(program, &arguments) {
            Ok(_) => {
                return Ok((program, prefix));
            }

            Err(error) => {
                errors.push(format!("{}: {}", program, error));
            }
        }
    }

    Err(format!(
        "No usable Python interpreter found. {}",
        errors.join(" | ")
    ))
}

// -----------------------------------------------
// EXECUTE A CONTROLLED PYTHON SCRIPT
// -----------------------------------------------

fn run_python_script(script: &str) -> Result<String, String> {
    let (program, mut arguments) = resolve_python_interpreter()?;

    arguments.push("-c");
    arguments.push(script);

    execute_command(program, &arguments)
}

// -----------------------------------------------
// PROCESS EXECUTION WITH TIMEOUT
// -----------------------------------------------

fn execute_command(program: &str, arguments: &[&str]) -> Result<String, String> {
    let mut child = Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("Could not start {}: {}", program, error))?;

    let status = match child.wait_timeout(Duration::from_secs(COMMAND_TIMEOUT_SECONDS)) {
        Ok(Some(status)) => status,

        Ok(None) => {
            let _ = child.kill();
            let _ = child.wait();

            return Err(format!(
                "{} timed out after {} seconds.",
                program, COMMAND_TIMEOUT_SECONDS
            ));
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

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();

    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();

    if !status.success() {
        let detail = if stderr.is_empty() { stdout } else { stderr };

        return Err(if detail.is_empty() {
            format!("{} exited with status {}.", program, status)
        } else {
            detail
        });
    }

    let result = if stdout.is_empty() { stderr } else { stdout };

    if result.is_empty() {
        return Err(format!("{} produced no output.", program));
    }

    Ok(result)
}
