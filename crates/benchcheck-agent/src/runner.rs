use crate::diagnostics::{check_tcp_connection, query_windows_service_state};
use benchcheck_core::{
    CheckDefinition, CheckKind, CheckResult, CheckStatus, MachineInfo, Profile, PythonPackage,
};

use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sysinfo::Disks;
use wait_timeout::ChildExt;

const COMMAND_TIMEOUT_SECONDS: u64 = 15;
const GIB_BYTES: f64 = 1024.0 * 1024.0 * 1024.0;

// ==================================================
// RUN ALL PROFILE CHECKS
// ==================================================

pub fn run_checks(profile: &Profile, machine: &MachineInfo) -> Vec<CheckResult> {
    profile
        .checks
        .iter()
        .map(|check| run_single_check(check, machine))
        .collect()
}

// ==================================================
// INDIVIDUAL CHECK EXECUTION
// ==================================================

fn run_single_check(check: &CheckDefinition, machine: &MachineInfo) -> CheckResult {
    match &check.kind {
        // ------------------------------------------
        // PYTHON AVAILABILITY
        // ------------------------------------------
        CheckKind::PythonAvailable => {
            let script = "import sys; print('.'.join(map(str, sys.version_info[:3])))";

            match run_python_script(script) {
                Ok(version) => CheckResult {
                    id: check.id.clone(),
                    name: check.name.clone(),
                    required: check.required,
                    status: CheckStatus::Pass,
                    expected: "Python runtime available".to_string(),
                    observed: format!("Python {}", version),
                    message: format!("Python runtime detected: {}", version),
                },

                Err(error) => failure(
                    check,
                    CheckStatus::Fail,
                    "Python runtime available",
                    "Unavailable",
                    &error,
                ),
            }
        }

        // ------------------------------------------
        // PYTHON MINIMUM VERSION
        // ------------------------------------------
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
                            format!("Python version is too old or invalid: {}", version)
                        },
                    }
                }

                Err(error) => failure(
                    check,
                    CheckStatus::Fail,
                    &format!("Python {}.{} or later", minimum_major, minimum_minor),
                    "Unavailable",
                    &error,
                ),
            }
        }

        // ------------------------------------------
        // PYTHON PACKAGE IMPORT
        // ------------------------------------------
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

                Err(error) => failure(
                    check,
                    CheckStatus::Fail,
                    &format!("{} import succeeds", display_name),
                    "Import failed",
                    &format!("{} could not be imported: {}", display_name, error),
                ),
            }
        }

        // ------------------------------------------
        // TCP CONNECTIVITY
        // ------------------------------------------
        CheckKind::TcpConnect {
            host,
            port,
            timeout_seconds,
        } => {
            let expected = format!("TCP connection to {}:{}", host, port);

            match check_tcp_connection(host, *port, *timeout_seconds) {
                Ok(observed) => CheckResult {
                    id: check.id.clone(),
                    name: check.name.clone(),
                    required: check.required,
                    status: CheckStatus::Pass,
                    expected,
                    observed,
                    message: "TCP endpoint is reachable.".to_string(),
                },

                Err(error) => failure(
                    check,
                    CheckStatus::Fail,
                    &expected,
                    "Connection failed",
                    &error,
                ),
            }
        }

        // ------------------------------------------
        // WINDOWS SERVICE
        // ------------------------------------------
        CheckKind::WindowsServiceRunning { service_name } => {
            let expected = format!("Windows service {} is running", service_name);

            match query_windows_service_state(service_name) {
                Ok(state) if state == "RUNNING" => CheckResult {
                    id: check.id.clone(),
                    name: check.name.clone(),
                    required: check.required,
                    status: CheckStatus::Pass,
                    expected,
                    observed: state,
                    message: format!("Windows service {} is running.", service_name),
                },

                Ok(state) => failure(
                    check,
                    CheckStatus::Fail,
                    &expected,
                    &format!("Service state: {}", state),
                    "Windows service is not running.",
                ),

                Err(error) => failure(
                    check,
                    CheckStatus::Error,
                    &expected,
                    "Service state unavailable",
                    &error,
                ),
            }
        }

        // ------------------------------------------
        // MINIMUM TOTAL RAM
        // ------------------------------------------
        CheckKind::MinimumRamGb { minimum } => {
            // A hardware requirement must use installed RAM,
            // not memory currently available to applications.
            let total_gib = machine.total_memory_bytes as f64 / GIB_BYTES;

            let passed = total_gib >= *minimum as f64;

            CheckResult {
                id: check.id.clone(),
                name: check.name.clone(),
                required: check.required,
                status: if passed {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Fail
                },
                expected: format!("At least {} GiB total RAM", minimum),
                observed: format!("{:.2} GiB total RAM", total_gib),
                message: if passed {
                    "Installed memory meets the requirement.".to_string()
                } else {
                    format!(
                        "Insufficient installed RAM. Required: {} GiB, detected: {:.2} GiB.",
                        minimum, total_gib
                    )
                },
            }
        }

        // ------------------------------------------
        // MINIMUM CPU COUNT
        // ------------------------------------------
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

        // ------------------------------------------
        // MINIMUM DISK SPACE
        // ------------------------------------------
        CheckKind::MinimumDiskSpaceGb {
            mount_point,
            minimum,
        } => match inspect_disk_space(mount_point) {
            Ok((actual_mount, available_bytes)) => {
                let available_gib = available_bytes as f64 / GIB_BYTES;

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
                    expected: format!("At least {} GiB free on {}", minimum, actual_mount),
                    observed: format!("{:.2} GiB available on {}", available_gib, actual_mount),
                    message: if passed {
                        "Disk space requirement satisfied.".to_string()
                    } else {
                        format!(
                            "Insufficient disk space. Required: {} GiB, available: {:.2} GiB.",
                            minimum, available_gib
                        )
                    },
                }
            }

            Err(error) => failure(
                check,
                CheckStatus::Error,
                &format!("{} GiB free on {}", minimum, mount_point),
                "Could not inspect disk",
                &error,
            ),
        },

        // ------------------------------------------
        // JAVA JDK COMPILE AND EXECUTION TEST
        // ------------------------------------------
        CheckKind::JavaCompileAndRun { minimum_major } => match check_java_jdk(*minimum_major) {
            Ok(details) => CheckResult {
                id: check.id.clone(),
                name: check.name.clone(),
                required: check.required,
                status: CheckStatus::Pass,
                expected: format!(
                    "JDK {}+ compiles and executes a Java program",
                    minimum_major
                ),
                observed: details,
                message: "Java compilation and execution succeeded.".to_string(),
            },

            Err(error) => failure(
                check,
                CheckStatus::Fail,
                &format!(
                    "JDK {}+ compiles and executes a Java program",
                    minimum_major
                ),
                "Java verification failed",
                &error,
            ),
        },
    }
}

// ==================================================
// CREATE A STANDARD CHECK FAILURE
// ==================================================

fn failure(
    check: &CheckDefinition,
    status: CheckStatus,
    expected: &str,
    observed: &str,
    message: &str,
) -> CheckResult {
    CheckResult {
        id: check.id.clone(),
        name: check.name.clone(),
        required: check.required,
        status,
        expected: expected.to_string(),
        observed: observed.to_string(),
        message: message.to_string(),
    }
}

// ==================================================
// PYTHON INTERPRETER DISCOVERY
// ==================================================

fn resolve_python_interpreter() -> Result<(String, Vec<OsString>), String> {
    let candidates: Vec<(&str, Vec<&str>)> = if cfg!(windows) {
        vec![("py", vec!["-3"]), ("python", vec![])]
    } else {
        vec![("python3", vec![]), ("python", vec![])]
    };

    let mut errors = Vec::new();

    for (program, prefix) in candidates {
        let mut arguments: Vec<OsString> = prefix.iter().map(OsString::from).collect();

        arguments.push(OsString::from("--version"));

        match execute_command(program, &arguments, 10) {
            Ok(_) => {
                return Ok((
                    program.to_string(),
                    prefix.iter().map(OsString::from).collect(),
                ));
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

// ==================================================
// PYTHON SCRIPT EXECUTION
// ==================================================

fn run_python_script(script: &str) -> Result<String, String> {
    let (program, mut arguments) = resolve_python_interpreter()?;

    arguments.push(OsString::from("-c"));
    arguments.push(OsString::from(script));

    execute_command(&program, &arguments, COMMAND_TIMEOUT_SECONDS)
}

// ==================================================
// PYTHON VERSION PARSER
// ==================================================

fn parse_python_version(version: &str) -> Option<(u32, u32, u32)> {
    let mut parts = version.trim().split('.');

    Some((
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    ))
}

// ==================================================
// DISK SPACE INSPECTION
// ==================================================

fn inspect_disk_space(requested_mount: &str) -> Result<(String, u64), String> {
    let target = if requested_mount.eq_ignore_ascii_case("system") {
        if cfg!(windows) {
            let drive = env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());

            format!("{}\\", drive.trim_end_matches(|c| c == '\\' || c == '/'))
        } else {
            "/".to_string()
        }
    } else {
        requested_mount.to_string()
    };

    let requested_normalized = normalize_mount_point(&target);

    let disks = Disks::new_with_refreshed_list();

    let disk = disks
        .list()
        .iter()
        .find(|disk| {
            normalize_mount_point(&disk.mount_point().to_string_lossy()) == requested_normalized
        })
        .ok_or_else(|| format!("Could not find a mounted disk matching '{}'.", target))?;

    Ok((
        disk.mount_point().to_string_lossy().to_string(),
        disk.available_space(),
    ))
}

fn normalize_mount_point(value: &str) -> String {
    let normalized = value.replace('\\', "/");

    let trimmed = if normalized.len() > 1 {
        normalized.trim_end_matches('/').to_string()
    } else {
        normalized
    };

    if cfg!(windows) {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed
    }
}

// ==================================================
// TEMPORARY JAVA TEST DIRECTORY
// ==================================================

struct TempDirectory {
    path: PathBuf,
}

impl TempDirectory {
    fn create() -> Result<Self, String> {
        let base = env::temp_dir();

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();

        for attempt in 0..20 {
            let path = base.join(format!(
                "benchcheck-java-{}-{}-{}",
                std::process::id(),
                timestamp,
                attempt
            ));

            match fs::create_dir(&path) {
                Ok(()) => {
                    return Ok(Self { path });
                }

                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    continue;
                }

                Err(error) => {
                    return Err(format!(
                        "Could not create temporary Java directory: {}",
                        error
                    ));
                }
            }
        }

        Err("Could not allocate a unique temporary Java directory.".to_string())
    }

    fn path(&self) -> &PathBuf {
        &self.path
    }
}

impl Drop for TempDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

// ==================================================
// JAVA VERSION PARSER
// ==================================================

fn parse_java_major(version: &str) -> Option<u32> {
    let token = version.split_whitespace().last()?;

    let numbers: Vec<u32> = token
        .split(|character: char| !character.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .filter_map(|part| part.parse().ok())
        .collect();

    let first = *numbers.first()?;

    // Legacy Java format: 1.8 means Java 8.
    if first == 1 {
        numbers.get(1).copied()
    } else {
        Some(first)
    }
}

// ==================================================
// JAVA JDK COMPILE AND EXECUTION TEST
// ==================================================

fn check_java_jdk(minimum_major: u32) -> Result<String, String> {
    // First verify that javac is available.
    let version_output = execute_command("javac", &[OsString::from("--version")], 10)?;

    let major = parse_java_major(&version_output).ok_or_else(|| {
        format!(
            "Could not interpret Java compiler version: {}",
            version_output
        )
    })?;

    if major < minimum_major {
        return Err(format!(
            "Java JDK {} detected, but JDK {} or later is required.",
            major, minimum_major
        ));
    }

    // Allocate an isolated temporary working directory.
    let temporary = TempDirectory::create()?;

    let source_file = temporary.path().join("BenchCheckProbe.java");

    let source_code = r#"
public class BenchCheckProbe {
    public static void main(String[] args) {
        System.out.println("BENCHCHECK_JAVA_OK");
    }
}
"#;

    fs::write(&source_file, source_code)
        .map_err(|error| format!("Could not create Java test source: {}", error))?;

    // Compile the temporary Java program.
    let compile_arguments = vec![
        OsString::from("-encoding"),
        OsString::from("UTF-8"),
        OsString::from("-d"),
        temporary.path().as_os_str().to_os_string(),
        source_file.as_os_str().to_os_string(),
    ];

    execute_command("javac", &compile_arguments, 45)
        .map_err(|error| format!("Java compilation failed: {}", error))?;

    // Execute the compiled test class.
    let execution_arguments = vec![
        OsString::from("-cp"),
        temporary.path().as_os_str().to_os_string(),
        OsString::from("BenchCheckProbe"),
    ];

    let execution_output = execute_command("java", &execution_arguments, 15)
        .map_err(|error| format!("Java execution failed: {}", error))?;

    if execution_output.trim() != "BENCHCHECK_JAVA_OK" {
        return Err(format!(
            "Java executed but produced unexpected output: {}",
            execution_output
        ));
    }

    Ok(format!(
        "{}; compilation successful; runtime verification successful",
        version_output.trim()
    ))
}

// ==================================================
// CONTROLLED PROCESS EXECUTION WITH TIMEOUT
// NOTE: Pipe draining is addressed in a later step.
// ==================================================

fn execute_command(
    program: &str,
    arguments: &[OsString],
    timeout_seconds: u64,
) -> Result<String, String> {
    let mut child = Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("Could not start {}: {}", program, error))?;

    let status = match child.wait_timeout(Duration::from_secs(timeout_seconds)) {
        Ok(Some(status)) => status,

        Ok(None) => {
            let _ = child.kill();
            let _ = child.wait();

            return Err(format!(
                "{} timed out after {} seconds.",
                program, timeout_seconds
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
            detail.chars().take(1200).collect()
        });
    }

    if !stdout.is_empty() {
        Ok(stdout)
    } else {
        Ok(stderr)
    }
}

// ==================================================
// UNIT TESTS
// ==================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn minimum_ram_check(minimum: u64) -> CheckDefinition {
        CheckDefinition {
            id: "minimum-ram".to_string(),
            name: "Minimum RAM".to_string(),
            required: true,
            kind: CheckKind::MinimumRamGb { minimum },
        }
    }

    fn machine_with_memory(total_gib: u64, available_gib: u64) -> MachineInfo {
        MachineInfo {
            hostname: "TEST-PC".to_string(),
            operating_system: "windows".to_string(),
            architecture: "x86_64".to_string(),
            logical_cpu_count: 8,
            total_memory_bytes: total_gib * 1024 * 1024 * 1024,
            available_memory_bytes: available_gib * 1024 * 1024 * 1024,
        }
    }

    #[test]
    fn minimum_ram_uses_total_memory_even_when_available_memory_is_low() {
        let check = minimum_ram_check(8);
        let machine = machine_with_memory(16, 2);

        let result = run_single_check(&check, &machine);

        assert_eq!(result.status, CheckStatus::Pass);
        assert_eq!(result.expected, "At least 8 GiB total RAM");
        assert_eq!(result.observed, "16.00 GiB total RAM");
    }

    #[test]
    fn minimum_ram_fails_when_total_memory_is_below_requirement() {
        let check = minimum_ram_check(8);
        let machine = machine_with_memory(4, 3);

        let result = run_single_check(&check, &machine);

        assert_eq!(result.status, CheckStatus::Fail);
        assert_eq!(result.expected, "At least 8 GiB total RAM");
        assert_eq!(result.observed, "4.00 GiB total RAM");
    }

    #[test]
    fn parses_python_version() {
        assert_eq!(parse_python_version("3.12.4"), Some((3, 12, 4)));
    }

    #[test]
    fn rejects_invalid_python_version() {
        assert_eq!(parse_python_version("Python Unknown"), None);
    }

    #[test]
    fn parses_modern_java_version() {
        assert_eq!(parse_java_major("javac 21.0.5"), Some(21));
    }

    #[test]
    fn parses_legacy_java_version() {
        assert_eq!(parse_java_major("javac 1.8.0_401"), Some(8));
    }

    #[test]
    fn rejects_invalid_java_version() {
        assert_eq!(parse_java_major("unknown"), None);
    }
}
