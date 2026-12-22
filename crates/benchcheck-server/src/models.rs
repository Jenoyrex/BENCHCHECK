use benchcheck_core::{CheckKind, Profile};
use serde::{Deserialize, Serialize};

// ==================================================
// LAB MODELS
// ==================================================

#[derive(Debug, Deserialize)]
pub struct CreateLabRequest {
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct UpdateLabRequest {
    pub name: String,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct LabResponse {
    pub lab_id: String,
    pub name: String,
    pub created_at_unix_seconds: i64,
    pub archived_at_unix_seconds: Option<i64>,
}

// ==================================================
// MACHINE MODELS
// ==================================================

#[derive(Debug, Deserialize)]
pub struct RegisterMachineRequest {
    pub lab_id: Option<String>,
    pub hostname: String,
    pub operating_system: String,
    pub architecture: String,
    pub logical_cpu_count: u32,
    pub total_memory_bytes: u64,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct MachineResponse {
    pub machine_id: String,
    pub lab_id: Option<String>,
    pub hostname: String,
    pub operating_system: String,
    pub architecture: String,
    pub logical_cpu_count: i64,
    pub total_memory_bytes: i64,
    pub first_seen_unix_seconds: i64,
    pub last_seen_unix_seconds: i64,
    pub decommissioned_at_unix_seconds: Option<i64>,
}

// ==================================================
// PROFILE MODELS
// ==================================================

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct ProfileSummary {
    pub profile_id: String,
    pub version: i64,
    pub name: String,
    pub created_at_unix_seconds: i64,
}

pub fn validate_profile(profile: &Profile) -> Result<(), &'static str> {
    if profile.id.trim() != profile.id || profile.id.is_empty() || profile.id.len() > 64 {
        return Err("Invalid profile ID.");
    }

    if profile.name.trim() != profile.name || profile.name.is_empty() || profile.name.len() > 120 {
        return Err("Invalid profile name.");
    }

    if profile.version == 0 {
        return Err("Profile version must be greater than zero.");
    }

    if profile.checks.is_empty() || profile.checks.len() > 100 {
        return Err("Profile must contain between 1 and 100 checks.");
    }

    let mut ids = std::collections::HashSet::new();

    for check in &profile.checks {
        if check.id.trim() != check.id || check.id.is_empty() || check.id.len() > 128 {
            return Err("Invalid check ID.");
        }

        if check.name.trim().is_empty() || check.name.len() > 200 {
            return Err("Invalid check name.");
        }

        if !ids.insert(&check.id) {
            return Err("Duplicate check ID in profile.");
        }

        match &check.kind {
            CheckKind::PythonAvailable | CheckKind::PythonPackageImport { .. } => {}
            CheckKind::PythonMinimumVersion {
                minimum_major,
                minimum_minor,
            } if *minimum_major > 0 || *minimum_minor > 0 => {}
            CheckKind::MinimumRamGb { minimum } if (1..=4096).contains(minimum) => {}
            CheckKind::MinimumLogicalCpus { minimum } if (1..=1024).contains(minimum) => {}
            CheckKind::MinimumDiskSpaceGb {
                mount_point,
                minimum,
            } if !mount_point.trim().is_empty()
                && mount_point.len() <= 260
                && (1..=1_000_000).contains(minimum) => {}
            CheckKind::JavaCompileAndRun { minimum_major } if (1..=99).contains(minimum_major) => {}
            CheckKind::TcpConnect {
                host,
                port,
                timeout_seconds,
            } if !host.trim().is_empty()
                && host.len() <= 253
                && !host.chars().any(char::is_whitespace)
                && *port > 0
                && (1..=60).contains(timeout_seconds) => {}
            CheckKind::WindowsServiceRunning { service_name }
                if !service_name.trim().is_empty() && service_name.len() <= 256 => {}
            _ => return Err("Profile check has invalid thresholds or parameters."),
        }
    }

    Ok(())
}

// ==================================================
// CREDENTIAL RESPONSE
// ==================================================

#[derive(Debug, Serialize)]
pub struct CredentialIssuedResponse {
    pub machine_id: String,
    pub token: String,
    pub message: String,
}

// ==================================================
// REPORT RESPONSE
// ==================================================

#[derive(Debug, Serialize)]
pub struct ReportAcceptedResponse {
    pub run_id: String,
    pub machine_id: String,
    pub readiness: String,
    pub received_at_unix_seconds: i64,
}

// ==================================================
// GENERAL RESPONSES
// ==================================================

#[derive(Debug, Serialize)]
pub struct OverviewResponse {
    pub labs: i64,
    pub machines: i64,
    pub profiles: i64,
    pub check_runs: i64,
}

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub service: &'static str,
    pub status: &'static str,
    pub database: &'static str,
}

#[derive(Debug, Serialize)]
pub struct ErrorResponse {
    pub error: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateEnrollmentCodeRequest {
    pub expires_in_seconds: u32,
}

#[derive(Debug, Serialize)]
pub struct EnrollmentCodeCreatedResponse {
    pub code_id: String,
    pub code: String,
    pub created_at_unix_seconds: i64,
    pub expires_at_unix_seconds: i64,
    pub message: String,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct EnrollmentCodeSummary {
    pub code_id: String,
    pub created_by: String,
    pub created_at_unix_seconds: i64,
    pub expires_at_unix_seconds: i64,
    pub consumed_at_unix_seconds: Option<i64>,
    pub revoked_at_unix_seconds: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AgentEnrollmentRequest {
    pub code: String,
    pub hostname: String,
    pub operating_system: String,
    pub architecture: String,
    pub logical_cpu_count: u32,
    pub total_memory_bytes: u64,
}

#[derive(Debug, Serialize)]
pub struct AgentEnrollmentCreatedResponse {
    pub pending_machine_id: String,
    pub polling_token: String,
    pub expires_at_unix_seconds: i64,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct PendingMachineResponse {
    pub pending_machine_id: String,
    pub hostname: String,
    pub operating_system: String,
    pub architecture: String,
    pub logical_cpu_count: i64,
    pub total_memory_bytes: i64,
    pub status: String,
    pub requested_at_unix_seconds: i64,
    pub expires_at_unix_seconds: i64,
    pub reviewed_at_unix_seconds: Option<i64>,
    pub reviewed_by: Option<String>,
    pub assigned_lab_id: Option<String>,
    pub machine_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ApproveEnrollmentRequest {
    pub assigned_lab_id: String,
}

#[derive(Debug, Serialize)]
pub struct EnrollmentDecisionResponse {
    pub pending_machine_id: String,
    pub status: String,
    pub machine_id: Option<String>,
    pub message: String,
}

#[derive(Debug, Serialize)]
pub struct EnrollmentPollResponse {
    pub status: String,
    pub machine_id: Option<String>,
    pub agent_token: Option<String>,
    pub message: String,
}

#[derive(Debug, Serialize)]
pub struct AssignedProfileResponse {
    pub profile: Profile,
}

#[derive(Debug, Deserialize)]
pub struct AssignProfileRequest {
    pub profile_id: String,
    pub version: u32,
}

#[derive(Debug, Deserialize)]
pub struct QueueScanRequest {
    pub profile_id: String,
    pub profile_version: u32,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct ScanJobSummary {
    pub job_id: String,
    pub machine_id: Option<String>,
    pub profile_id: String,
    pub profile_version: i64,
    pub status: String,
    pub attempt_count: i64,
    pub max_attempts: i64,
    pub created_at_unix_seconds: i64,
    pub lease_expires_at_unix_seconds: Option<i64>,
    pub completed_at_unix_seconds: Option<i64>,
    pub last_error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AgentScanJobResponse {
    pub job_id: String,
    pub lease_expires_at_unix_seconds: i64,
    pub profile: Profile,
}

#[derive(Debug, Deserialize)]
pub struct AgentHeartbeatRequest {
    pub agent_version: String,
    pub capabilities: Vec<String>,
}

// ==================================================
// LAB VALIDATION
// ==================================================

pub fn validate_lab_name(name: &str) -> Result<String, &'static str> {
    let normalized = name.trim();

    if normalized.is_empty() {
        return Err("Laboratory name cannot be empty.");
    }

    if normalized.chars().count() > 100 {
        return Err("Laboratory name cannot exceed 100 characters.");
    }

    Ok(normalized.to_string())
}

// ==================================================
// MACHINE VALIDATION
// ==================================================

pub fn validate_machine_request(request: &RegisterMachineRequest) -> Result<(), &'static str> {
    if request.hostname.trim().is_empty() || request.hostname.len() > 255 {
        return Err("Invalid hostname.");
    }

    if request.operating_system.trim().is_empty() || request.operating_system.len() > 64 {
        return Err("Invalid operating system.");
    }

    if request.architecture.trim().is_empty() || request.architecture.len() > 64 {
        return Err("Invalid CPU architecture.");
    }

    if request.logical_cpu_count == 0 || request.logical_cpu_count > 1024 {
        return Err("Logical CPU count must be between 1 and 1024.");
    }

    if request.total_memory_bytes == 0 || request.total_memory_bytes > i64::MAX as u64 {
        return Err("Invalid total memory value.");
    }

    if let Some(lab_id) = &request.lab_id {
        if lab_id.trim().is_empty() || lab_id.len() > 64 {
            return Err("Invalid laboratory ID.");
        }
    }

    Ok(())
}

// ==================================================
// UNIT TESTS
// ==================================================

#[cfg(test)]
mod tests {

    use super::*;

    fn valid_machine() -> RegisterMachineRequest {
        RegisterMachineRequest {
            lab_id: None,
            hostname: "MICHAEL".to_string(),
            operating_system: "windows".to_string(),
            architecture: "x86_64".to_string(),
            logical_cpu_count: 12,
            total_memory_bytes: 16_929_980_416,
        }
    }

    fn valid_profile(check: CheckKind) -> Profile {
        Profile {
            id: "course-lab".to_string(),
            name: "Course Lab".to_string(),
            version: 1,
            checks: vec![benchcheck_core::CheckDefinition {
                id: "requirement-1".to_string(),
                name: "Requirement 1".to_string(),
                required: true,
                kind: check,
            }],
        }
    }

    #[test]
    fn trims_lab_name() {
        assert_eq!(
            validate_lab_name("  Data Science Lab  ").unwrap(),
            "Data Science Lab"
        );
    }

    #[test]
    fn rejects_empty_lab_name() {
        assert!(validate_lab_name("   ").is_err());
    }

    #[test]
    fn rejects_long_lab_name() {
        let name = "A".repeat(101);
        assert!(validate_lab_name(&name).is_err());
    }

    #[test]
    fn accepts_valid_machine() {
        assert!(validate_machine_request(&valid_machine()).is_ok());
    }

    #[test]
    fn rejects_empty_hostname() {
        let mut machine = valid_machine();
        machine.hostname = " ".to_string();
        assert!(validate_machine_request(&machine).is_err());
    }

    #[test]
    fn rejects_invalid_cpu_count() {
        let mut machine = valid_machine();
        machine.logical_cpu_count = 0;
        assert!(validate_machine_request(&machine).is_err());
    }

    #[test]
    fn rejects_invalid_memory() {
        let mut machine = valid_machine();
        machine.total_memory_bytes = 0;
        assert!(validate_machine_request(&machine).is_err());
    }

    #[test]
    fn rejects_impossible_typed_profile_thresholds() {
        assert!(validate_profile(&valid_profile(CheckKind::MinimumRamGb { minimum: 0 })).is_err());
        assert!(
            validate_profile(&valid_profile(CheckKind::MinimumLogicalCpus { minimum: 0 })).is_err()
        );
        assert!(validate_profile(&valid_profile(CheckKind::TcpConnect {
            host: "lab.example.edu".to_string(),
            port: 443,
            timeout_seconds: 0,
        }))
        .is_err());
    }

    #[test]
    fn accepts_supported_profile_thresholds() {
        assert!(validate_profile(&valid_profile(CheckKind::MinimumRamGb { minimum: 16 })).is_ok());
        assert!(validate_profile(&valid_profile(CheckKind::TcpConnect {
            host: "lab.example.edu".to_string(),
            port: 443,
            timeout_seconds: 10,
        }))
        .is_ok());
    }
}

// ==================================================
// DIAGNOSTIC HISTORY AND RETRIEVAL MODELS
// ==================================================

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct CheckRunSummaryResponse {
    pub run_id: String,
    pub machine_id: String,
    pub profile_id: String,
    pub profile_version: i64,
    pub profile_name: String,
    pub readiness: String,
    pub generated_at_unix_seconds: i64,
    pub received_at_unix_seconds: i64,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct CheckResultResponse {
    pub result_id: i64,
    pub check_id: String,
    pub check_name: String,
    pub required: bool,
    pub status: String,
    pub expected: String,
    pub observed: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectivityStatus {
    Online,
    Stale,
    Offline,
    NotYetConnected,
}

impl ConnectivityStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Online => "online",
            Self::Stale => "stale",
            Self::Offline => "offline",
            Self::NotYetConnected => "not_yet_connected",
        }
    }
}

#[derive(Debug, Serialize)]
pub struct MachineReadinessResponse {
    pub machine_id: String,
    pub hostname: String,
    pub operating_system: String,
    pub connectivity_status: ConnectivityStatus,
    pub last_agent_seen_unix_seconds: Option<i64>,
    pub agent_version: Option<String>,
    pub agent_capabilities: Vec<String>,
    pub readiness: String,
    pub diagnostic_readiness: Option<String>,
    pub latest_run_id: Option<String>,
    pub latest_profile_name: Option<String>,
    pub latest_generated_at_unix_seconds: Option<i64>,
    pub latest_received_at_unix_seconds: Option<i64>,
    pub diagnostic_stale: bool,
    pub readiness_reason: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct RunDetailResponse {
    pub run: CheckRunSummaryResponse,
    pub results: Vec<CheckResultResponse>,
}

#[derive(Debug, Serialize)]
pub struct LabReadinessResponse {
    pub lab_id: String,
    pub lab_name: String,
    pub total_machines: i64,
    pub ready: i64,
    pub needs_attention: i64,
    pub blocked: i64,
    pub unknown: i64,
    pub not_yet_checked: i64,
    pub stale: i64,
    pub stale_diagnostics: i64,
    pub offline: i64,
    pub not_yet_connected: i64,
    pub machines: Vec<MachineReadinessResponse>,
}

#[derive(Debug, Deserialize)]
pub struct ReportExportQuery {
    pub from_unix_seconds: Option<i64>,
    pub to_unix_seconds: Option<i64>,
    pub lab_id: Option<String>,
    pub machine_id: Option<String>,
    pub profile_id: Option<String>,
    pub readiness: Option<String>,
}

#[derive(Debug, sqlx::FromRow)]
pub struct ReportExportRecord {
    pub run_id: String,
    pub machine_id: String,
    pub hostname: String,
    pub lab_name: Option<String>,
    pub profile_id: String,
    pub profile_version: i64,
    pub profile_name: Option<String>,
    pub readiness: String,
    pub generated_at_unix_seconds: i64,
    pub received_at_unix_seconds: i64,
    pub check_id: Option<String>,
    pub check_name: Option<String>,
    pub required: Option<i64>,
    pub status: Option<String>,
    pub expected: Option<String>,
    pub observed: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ReportTrendQuery {
    pub from_unix_seconds: Option<i64>,
    pub to_unix_seconds: Option<i64>,
    pub lab_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ReportTrendPoint {
    pub utc_day: String,
    pub ready: i64,
    pub needs_attention: i64,
    pub blocked: i64,
    pub unknown: i64,
    pub total_reports: i64,
}
