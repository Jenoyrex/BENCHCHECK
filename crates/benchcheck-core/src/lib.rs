use serde::{Deserialize, Serialize};

pub const REPORT_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadinessStatus {
    Ready,
    NeedsAttention,
    Blocked,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineInfo {
    pub hostname: String,
    pub operating_system: String,
    pub architecture: String,
    pub logical_cpu_count: usize,
    pub total_memory_bytes: u64,
    pub available_memory_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckDefinition {
    pub id: String,
    pub name: String,

    #[serde(default = "default_required")]
    pub required: bool,

    #[serde(flatten)]
    pub kind: CheckKind,
}

fn default_required() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PythonPackage {
    Numpy,
    Pandas,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CheckKind {
    PythonAvailable,

    PythonMinimumVersion {
        minimum_major: u32,
        minimum_minor: u32,
    },

    PythonPackageImport {
        package: PythonPackage,
    },

    MinimumRamGb {
        minimum: u64,
    },

    MinimumLogicalCpus {
        minimum: usize,
    },

    MinimumDiskSpaceGb {
        mount_point: String,
        minimum: u64,
    },

    JavaCompileAndRun {
        minimum_major: u32,
    },

    TcpConnect {
        host: String,
        port: u16,
        timeout_seconds: u64,
    },

    WindowsServiceRunning {
        service_name: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub version: u32,
    pub checks: Vec<CheckDefinition>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    pub id: String,
    pub name: String,
    pub required: bool,
    pub status: CheckStatus,
    pub expected: String,
    pub observed: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineReport {
    pub schema_version: u32,
    pub agent_version: String,
    pub generated_at_unix_seconds: u64,
    pub profile_id: String,
    pub profile_name: String,
    pub profile_version: u32,
    pub machine: MachineInfo,
    pub readiness: ReadinessStatus,
    pub results: Vec<CheckResult>,
}

pub fn calculate_readiness(results: &[CheckResult]) -> ReadinessStatus {
    if results.is_empty() {
        return ReadinessStatus::Unknown;
    }

    let has_required_failure = results.iter().any(|result| {
        result.required && matches!(result.status, CheckStatus::Fail | CheckStatus::Error)
    });

    if has_required_failure {
        return ReadinessStatus::Blocked;
    }

    let has_issues = results.iter().any(|result| {
        matches!(
            result.status,
            CheckStatus::Warn | CheckStatus::Fail | CheckStatus::Error
        )
    });

    if has_issues {
        return ReadinessStatus::NeedsAttention;
    }

    ReadinessStatus::Ready
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_result(required: bool, status: CheckStatus) -> CheckResult {
        CheckResult {
            id: "test".to_string(),
            name: "Test check".to_string(),
            required,
            status,
            expected: "Pass".to_string(),
            observed: "Test".to_string(),
            message: "Test result".to_string(),
        }
    }

    #[test]
    fn mandatory_failure_blocks_machine() {
        let results = vec![
            sample_result(true, CheckStatus::Pass),
            sample_result(true, CheckStatus::Fail),
        ];

        assert_eq!(calculate_readiness(&results), ReadinessStatus::Blocked);
    }

    #[test]
    fn optional_failure_needs_attention() {
        let results = vec![
            sample_result(true, CheckStatus::Pass),
            sample_result(false, CheckStatus::Fail),
        ];

        assert_eq!(
            calculate_readiness(&results),
            ReadinessStatus::NeedsAttention
        );
    }

    #[test]
    fn all_pass_means_ready() {
        let results = vec![
            sample_result(true, CheckStatus::Pass),
            sample_result(true, CheckStatus::Pass),
        ];

        assert_eq!(calculate_readiness(&results), ReadinessStatus::Ready);
    }

    #[test]
    fn empty_results_mean_unknown() {
        let results = vec![];

        assert_eq!(calculate_readiness(&results), ReadinessStatus::Unknown);
    }
}
