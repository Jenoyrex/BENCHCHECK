mod audit;
mod db;
mod local_access;
mod models;

use anyhow::Result;

use axum::{
    extract::{Path, State},
    http::{header::AUTHORIZATION, HeaderMap, StatusCode},
    response::IntoResponse,
    routing::get,
    Json, Router,
};

use benchcheck_core::{
    calculate_readiness, CheckStatus, MachineReport, Profile, ReadinessStatus,
    REPORT_SCHEMA_VERSION,
};

use models::*;

use serde_json;

use sha2::{Digest, Sha256};
use std::fmt;

use sqlx::SqlitePool;

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use uuid::Uuid;

const AGENT_TOKEN_BYTES: usize = 32;

#[derive(Debug)]
struct TokenGenerationError;

impl fmt::Display for TokenGenerationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("secure token generation failed")
    }
}

fn generate_agent_token() -> Result<String, TokenGenerationError> {
    generate_agent_token_with(getrandom::fill)
}

fn generate_agent_token_with<E>(
    fill_random: impl FnOnce(&mut [u8]) -> Result<(), E>,
) -> Result<String, TokenGenerationError> {
    let mut bytes = [0_u8; AGENT_TOKEN_BYTES];
    fill_random(&mut bytes).map_err(|_| TokenGenerationError)?;
    let mut token = String::with_capacity(AGENT_TOKEN_BYTES * 2);
    for byte in bytes {
        use std::fmt::Write;
        write!(&mut token, "{byte:02x}").expect("writing to a String cannot fail");
    }
    Ok(token)
}

#[cfg(test)]
mod credential_token_tests {
    use super::{generate_agent_token, generate_agent_token_with, AGENT_TOKEN_BYTES};

    #[test]
    fn generated_token_is_64_lowercase_hex_characters_decoding_to_32_bytes() {
        let token = generate_agent_token().expect("OS random generator should be available");

        assert_eq!(token.len(), 64);
        assert!(token
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
        let decoded: Vec<u8> = (0..token.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&token[index..index + 2], 16).unwrap())
            .collect();
        assert_eq!(decoded.len(), AGENT_TOKEN_BYTES);
    }

    #[test]
    fn random_source_failure_returns_generic_error_without_sensitive_details() {
        let result = generate_agent_token_with(|_| Err("sensitive source detail"));

        let error = result.expect_err("random source failure must fail generation");
        assert_eq!(error.to_string(), "secure token generation failed");
        assert!(!error.to_string().contains("sensitive source detail"));
    }
}

#[cfg(test)]
mod administrator_audit_tests {
    use super::*;
    use benchcheck_core::{CheckDefinition, CheckKind};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DATABASE_ID: AtomicU64 = AtomicU64::new(0);

    struct TestDatabase {
        path: PathBuf,
        pool: SqlitePool,
    }

    impl TestDatabase {
        async fn new() -> Self {
            let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "benchcheck-admin-audit-{}-{timestamp}-{id}.db",
                std::process::id()
            ));
            let pool = db::connect_and_initialize(&path).await.unwrap();
            Self { path, pool }
        }

        fn state(&self) -> AppState {
            AppState {
                pool: self.pool.clone(),
            }
        }

        async fn cleanup(self) {
            self.pool.close().await;
            let _ = std::fs::remove_file(self.path);
        }
    }

    async fn event_count(pool: &SqlitePool) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
            .fetch_one(pool)
            .await
            .unwrap()
    }

    fn test_now() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    async fn event_details(pool: &SqlitePool, action: &str) -> serde_json::Value {
        let details: String =
            sqlx::query_scalar("SELECT details_json FROM audit_events WHERE action = ?")
                .bind(action)
                .fetch_one(pool)
                .await
                .unwrap();
        serde_json::from_str(&details).unwrap()
    }

    async fn add_machine(pool: &SqlitePool, machine_id: &str) {
        sqlx::query(
            r#"INSERT INTO machines (
                machine_id, lab_id, hostname, operating_system, architecture,
                logical_cpu_count, total_memory_bytes,
                first_seen_unix_seconds, last_seen_unix_seconds
            ) VALUES (?, NULL, ?, ?, ?, ?, ?, ?, ?)"#,
        )
        .bind(machine_id)
        .bind("AUDIT-PC")
        .bind("windows")
        .bind("x86_64")
        .bind(8_i64)
        .bind(16_i64 * 1024 * 1024 * 1024)
        .bind(1_i64)
        .bind(1_i64)
        .execute(pool)
        .await
        .unwrap_or_else(|_| panic!("test machine insert should succeed"));
    }

    #[tokio::test]
    async fn lab_creation_writes_one_matching_audit_event() {
        let database = TestDatabase::new().await;
        let (status, Json(lab)) = create_lab(
            State(database.state()),
            Json(CreateLabRequest {
                name: "Audit Lab".to_string(),
            }),
        )
        .await
        .unwrap_or_else(|_| panic!("lab creation should succeed"));

        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(event_count(&database.pool).await, 1);
        let details = event_details(&database.pool, "lab.created").await;
        assert_eq!(details["lab_id"], lab.lab_id);
        assert_eq!(details["name"], "Audit Lab");

        database.cleanup().await;
    }

    #[tokio::test]
    async fn machine_registration_and_profile_creation_are_audited() {
        let database = TestDatabase::new().await;
        let (_, Json(machine)) = register_machine(
            State(database.state()),
            Json(RegisterMachineRequest {
                lab_id: None,
                hostname: "AUDIT-PC".to_string(),
                operating_system: "windows".to_string(),
                architecture: "x86_64".to_string(),
                logical_cpu_count: 8,
                total_memory_bytes: 16 * 1024 * 1024 * 1024,
            }),
        )
        .await
        .unwrap_or_else(|_| panic!("machine registration should succeed"));
        let agent_seen: Option<i64> = sqlx::query_scalar(
            "SELECT last_agent_seen_unix_seconds FROM machines WHERE machine_id = ?",
        )
        .bind(&machine.machine_id)
        .fetch_one(&database.pool)
        .await
        .unwrap();
        assert_eq!(agent_seen, None);
        let latest = get_machine_latest(State(database.state()), Path(machine.machine_id.clone()))
            .await
            .unwrap_or_else(|_| panic!("registered machine readiness should be available"));
        assert_eq!(
            latest.0.connectivity_status,
            ConnectivityStatus::NotYetConnected
        );
        assert_eq!(latest.0.readiness, "not_yet_checked");
        let machine_details = event_details(&database.pool, "machine.registered").await;
        assert_eq!(machine_details["machine_id"], machine.machine_id);
        assert_eq!(machine_details["hostname"], "AUDIT-PC");

        let profile = Profile {
            id: "audit-profile".to_string(),
            name: "Audit Profile".to_string(),
            version: 1,
            checks: vec![CheckDefinition {
                id: "python".to_string(),
                name: "Python available".to_string(),
                required: true,
                kind: CheckKind::PythonAvailable,
            }],
        };
        let (status, Json(profile_summary)) =
            create_profile(State(database.state()), Json(profile))
                .await
                .unwrap_or_else(|_| panic!("profile creation should succeed"));
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(profile_summary.profile_id, "audit-profile");

        let profile_details = event_details(&database.pool, "profile.created").await;
        assert_eq!(profile_details["profile_id"], "audit-profile");
        assert_eq!(profile_details["version"], 1);
        assert_eq!(profile_details["check_count"], 1);
        assert_eq!(event_count(&database.pool).await, 2);

        database.cleanup().await;
    }

    #[tokio::test]
    async fn credential_issuance_audit_excludes_token_and_hash() {
        let database = TestDatabase::new().await;
        add_machine(&database.pool, "machine-audit").await;

        let (_, Json(response)) =
            issue_credential(State(database.state()), Path("machine-audit".to_string()))
                .await
                .unwrap_or_else(|_| panic!("credential issuance should succeed"));
        let details = event_details(&database.pool, "agent_credential.issued").await;
        let details_text = details.to_string();
        let token_hash: Vec<u8> =
            sqlx::query_scalar("SELECT token_hash FROM agent_credentials WHERE credential_id = ?")
                .bind(details["credential_id"].as_str().unwrap())
                .fetch_one(&database.pool)
                .await
                .unwrap();
        let hash_hex = token_hash
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();

        assert_eq!(details["machine_id"], "machine-audit");
        assert!(!details_text.contains(&response.token));
        assert!(!details_text.contains(&hash_hex));
        assert_eq!(
            token_hash,
            Sha256::digest(response.token.as_bytes()).to_vec()
        );
        assert_eq!(event_count(&database.pool).await, 1);

        database.cleanup().await;
    }

    #[tokio::test]
    async fn audit_insert_failure_rolls_back_lab_and_credential_changes() {
        let database = TestDatabase::new().await;
        sqlx::query(
            "CREATE TRIGGER reject_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'audit rejected'); END",
        )
        .execute(&database.pool)
        .await
        .unwrap();

        let lab_result = create_lab(
            State(database.state()),
            Json(CreateLabRequest {
                name: "Must Roll Back".to_string(),
            }),
        )
        .await;
        assert!(lab_result.is_err());
        let lab_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM labs")
            .fetch_one(&database.pool)
            .await
            .unwrap();
        assert_eq!(lab_count, 0);

        add_machine(&database.pool, "machine-rollback").await;
        let credential_result = issue_credential(
            State(database.state()),
            Path("machine-rollback".to_string()),
        )
        .await;
        assert!(credential_result.is_err());
        let credential_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM agent_credentials")
            .fetch_one(&database.pool)
            .await
            .unwrap();
        assert_eq!(credential_count, 0);
        assert_eq!(event_count(&database.pool).await, 0);

        database.cleanup().await;
    }

    #[tokio::test]
    async fn read_only_administrator_operation_does_not_write_audit_event() {
        let database = TestDatabase::new().await;
        let labs = list_labs(State(database.state()))
            .await
            .unwrap_or_else(|_| panic!("listing labs should succeed"));

        assert!(labs.0.is_empty());
        assert_eq!(event_count(&database.pool).await, 0);

        database.cleanup().await;
    }

    fn python_profile() -> Profile {
        Profile {
            id: "connectivity-profile".to_string(),
            name: "Connectivity Profile".to_string(),
            version: 1,
            checks: vec![CheckDefinition {
                id: "python".to_string(),
                name: "Python available".to_string(),
                required: true,
                kind: CheckKind::PythonAvailable,
            }],
        }
    }

    fn report(profile: &Profile, generated_at: u64) -> MachineReport {
        MachineReport {
            schema_version: REPORT_SCHEMA_VERSION,
            agent_version: "test-agent".to_string(),
            generated_at_unix_seconds: generated_at,
            profile_id: profile.id.clone(),
            profile_name: profile.name.clone(),
            profile_version: profile.version,
            machine: benchcheck_core::MachineInfo {
                hostname: "REPORT-PC".to_string(),
                operating_system: "windows".to_string(),
                architecture: "x86_64".to_string(),
                logical_cpu_count: 8,
                total_memory_bytes: 16 * 1024 * 1024 * 1024,
                available_memory_bytes: 4 * 1024 * 1024 * 1024,
            },
            readiness: ReadinessStatus::Ready,
            results: vec![benchcheck_core::CheckResult {
                id: "python".to_string(),
                name: "Python available".to_string(),
                required: true,
                status: CheckStatus::Pass,
                expected: "Python available".to_string(),
                observed: "Python installed".to_string(),
                message: "OK".to_string(),
            }],
        }
    }

    async fn register_report_profile(pool: &SqlitePool, profile: &Profile) {
        sqlx::query(
            "INSERT INTO profiles (profile_id, version, name, definition_json, created_at_unix_seconds) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&profile.id)
        .bind(i64::from(profile.version))
        .bind(&profile.name)
        .bind(serde_json::to_string(profile).unwrap())
        .bind(test_now())
        .execute(pool)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn accepted_authenticated_report_sets_central_communication_time() {
        let database = TestDatabase::new().await;
        add_machine(&database.pool, "report-machine").await;
        let profile = python_profile();
        register_report_profile(&database.pool, &profile).await;

        let token = "a".repeat(64);
        sqlx::query(
            "INSERT INTO agent_credentials (credential_id, machine_id, token_hash, created_at_unix_seconds) VALUES (?, ?, ?, ?)",
        )
        .bind("report-credential")
        .bind("report-machine")
        .bind(Sha256::digest(token.as_bytes()).to_vec())
        .bind(test_now())
        .execute(&database.pool)
        .await
        .unwrap();

        let before = test_now();
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
        let generated_at = (before - 3600) as u64;
        let (_, Json(response)) = submit_report(
            State(database.state()),
            headers,
            Json(report(&profile, generated_at)),
        )
        .await
        .unwrap_or_else(|_| panic!("valid authenticated report should be accepted"));

        let (last_seen, received, generated): (i64, i64, i64) = sqlx::query_as(
            r#"SELECT m.last_agent_seen_unix_seconds, r.received_at_unix_seconds,
                      r.generated_at_unix_seconds
               FROM machines m JOIN check_runs r ON r.machine_id = m.machine_id
               WHERE m.machine_id = ?"#,
        )
        .bind("report-machine")
        .fetch_one(&database.pool)
        .await
        .unwrap();
        assert_eq!(last_seen, response.received_at_unix_seconds);
        assert_eq!(received, response.received_at_unix_seconds);
        assert_eq!(generated, generated_at as i64);
        assert!(received >= before);
        assert_eq!(
            connectivity_status(Some(last_seen), test_now()),
            ConnectivityStatus::Online
        );

        database.cleanup().await;
    }

    #[tokio::test]
    async fn invalid_bearer_token_does_not_update_agent_communication_time() {
        let database = TestDatabase::new().await;
        add_machine(&database.pool, "report-machine").await;
        let profile = python_profile();
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, "Bearer invalid".parse().unwrap());

        let result = submit_report(
            State(database.state()),
            headers,
            Json(report(&profile, test_now() as u64)),
        )
        .await;

        assert!(result.is_err());
        let last_seen: Option<i64> = sqlx::query_scalar(
            "SELECT last_agent_seen_unix_seconds FROM machines WHERE machine_id = ?",
        )
        .bind("report-machine")
        .fetch_one(&database.pool)
        .await
        .unwrap();
        assert_eq!(last_seen, None);

        database.cleanup().await;
    }

    #[tokio::test]
    async fn lab_aggregation_excludes_stale_offline_and_unconnected_machines() {
        let database = TestDatabase::new().await;
        let now = test_now();
        for (lab_id, name) in [
            ("lab-all-ready", "All Ready"),
            ("lab-mixed", "Mixed"),
            ("lab-empty", "Empty"),
        ] {
            sqlx::query(
                "INSERT INTO labs (lab_id, name, created_at_unix_seconds) VALUES (?, ?, ?)",
            )
            .bind(lab_id)
            .bind(name)
            .bind(now)
            .execute(&database.pool)
            .await
            .unwrap();
        }
        sqlx::query(
            "INSERT INTO profiles (profile_id, version, name, definition_json, created_at_unix_seconds) VALUES (?, ?, ?, ?, ?)",
        )
        .bind("lab-profile")
        .bind(1_i64)
        .bind("Lab Profile")
        .bind("{}")
        .bind(now)
        .execute(&database.pool)
        .await
        .unwrap();

        let machine_specs = [
            ("machine-ready", "lab-all-ready", Some(now - 10), true),
            ("machine-mixed-ready", "lab-mixed", Some(now - 10), true),
            ("machine-stale", "lab-mixed", Some(now - 600), true),
            ("machine-offline", "lab-mixed", Some(now - 1900), true),
            ("machine-never", "lab-mixed", None, true),
            ("machine-unchecked", "lab-mixed", None, false),
        ];
        for (machine_id, lab_id, last_seen, has_run) in machine_specs {
            sqlx::query(
                r#"INSERT INTO machines (
                    machine_id, lab_id, hostname, operating_system, architecture,
                    logical_cpu_count, total_memory_bytes,
                    first_seen_unix_seconds, last_seen_unix_seconds,
                    last_agent_seen_unix_seconds
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
            )
            .bind(machine_id)
            .bind(lab_id)
            .bind(machine_id)
            .bind("windows")
            .bind("x86_64")
            .bind(8_i64)
            .bind(16_i64 * 1024 * 1024 * 1024)
            .bind(now)
            .bind(now)
            .bind(last_seen)
            .execute(&database.pool)
            .await
            .unwrap();
            if has_run {
                sqlx::query(
                    r#"INSERT INTO check_runs (
                        run_id, machine_id, profile_id, profile_version, readiness,
                        generated_at_unix_seconds, received_at_unix_seconds
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)"#,
                )
                .bind(format!("run-{machine_id}"))
                .bind(machine_id)
                .bind("lab-profile")
                .bind(1_i64)
                .bind("ready")
                .bind(now - 100_000)
                .bind(now - 20)
                .execute(&database.pool)
                .await
                .unwrap();
            }
        }

        let ready_lab = lab_readiness(State(database.state()), Path("lab-all-ready".to_string()))
            .await
            .unwrap_or_else(|_| panic!("ready lab lookup should succeed"))
            .0;
        assert_eq!(ready_lab.ready, 1);
        assert_eq!(ready_lab.total_machines, 1);

        let mixed_lab = lab_readiness(State(database.state()), Path("lab-mixed".to_string()))
            .await
            .unwrap_or_else(|_| panic!("mixed lab lookup should succeed"))
            .0;
        assert_eq!(mixed_lab.ready, 1);
        assert_eq!(mixed_lab.stale, 1);
        assert_eq!(mixed_lab.offline, 1);
        assert_eq!(mixed_lab.not_yet_connected, 2);
        assert_eq!(mixed_lab.not_yet_checked, 1);
        assert_eq!(mixed_lab.total_machines, 5);

        let empty_lab = lab_readiness(State(database.state()), Path("lab-empty".to_string()))
            .await
            .unwrap_or_else(|_| panic!("empty lab lookup should succeed"))
            .0;
        assert_eq!(empty_lab.total_machines, 0);
        assert_eq!(empty_lab.ready, 0);

        database.cleanup().await;
    }
}

// ==================================================
// APPLICATION STATE
// ==================================================

#[derive(Clone)]
struct AppState {
    pool: SqlitePool,
}

// ==================================================
// API ERROR
// ==================================================

struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> axum::response::Response {
        (self.0, Json(ErrorResponse { error: self.1 })).into_response()
    }
}

// ==================================================
// DATABASE ERROR HANDLING
// ==================================================

fn database_error(error: sqlx::Error) -> ApiError {
    eprintln!("[database] {}", error);

    ApiError(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Database operation failed.".to_string(),
    )
}

fn audit_error(_: anyhow::Error) -> ApiError {
    ApiError(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Audit logging failed; the operation was not completed.".to_string(),
    )
}

// ==================================================
// UNIX TIME
// ==================================================

fn now_unix_seconds() -> Result<i64, ApiError> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| {
            ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                "System clock error.".to_string(),
            )
        })?
        .as_secs();

    i64::try_from(seconds).map_err(|_| {
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Timestamp out of range.".to_string(),
        )
    })
}

// These are communication freshness windows, not a live connection signal.
// Agents currently communicate only when they upload a diagnostic report.
const ONLINE_FRESHNESS_SECONDS: i64 = 5 * 60;
const OFFLINE_GRACE_SECONDS: i64 = 30 * 60;
const DIAGNOSTIC_FRESHNESS_SECONDS: i64 = 24 * 60 * 60;

#[derive(sqlx::FromRow)]
struct MachineReadinessRecord {
    machine_id: String,
    hostname: String,
    operating_system: String,
    last_agent_seen_unix_seconds: Option<i64>,
    diagnostic_readiness: Option<String>,
    latest_run_id: Option<String>,
    latest_profile_name: Option<String>,
    latest_generated_at_unix_seconds: Option<i64>,
    latest_received_at_unix_seconds: Option<i64>,
}

fn connectivity_status(last_seen: Option<i64>, now: i64) -> ConnectivityStatus {
    let Some(last_seen) = last_seen else {
        return ConnectivityStatus::NotYetConnected;
    };

    let age = now.saturating_sub(last_seen);
    if age <= ONLINE_FRESHNESS_SECONDS {
        ConnectivityStatus::Online
    } else if age <= OFFLINE_GRACE_SECONDS {
        ConnectivityStatus::Stale
    } else {
        ConnectivityStatus::Offline
    }
}

fn machine_readiness_response(
    record: MachineReadinessRecord,
    now: i64,
) -> MachineReadinessResponse {
    let connectivity_status = connectivity_status(record.last_agent_seen_unix_seconds, now);
    let diagnostic_stale = record
        .latest_received_at_unix_seconds
        .is_some_and(|received| now.saturating_sub(received) > DIAGNOSTIC_FRESHNESS_SECONDS);

    let (readiness, readiness_reason) = if record.diagnostic_readiness.is_none() {
        (
            "not_yet_checked".to_string(),
            Some("no_diagnostic_history".to_string()),
        )
    } else if diagnostic_stale {
        (
            "stale".to_string(),
            Some("diagnostic_results_stale".to_string()),
        )
    } else if connectivity_status != ConnectivityStatus::Online {
        (
            connectivity_status.as_str().to_string(),
            Some(format!("agent_{}", connectivity_status.as_str())),
        )
    } else {
        let diagnostic = record.diagnostic_readiness.as_deref().unwrap_or("unknown");
        let reason = match diagnostic {
            "ready" => None,
            "needs_attention" => Some("diagnostics_need_attention".to_string()),
            "blocked" => Some("diagnostics_blocked".to_string()),
            _ => Some("diagnostic_readiness_unknown".to_string()),
        };
        (diagnostic.to_string(), reason)
    };

    MachineReadinessResponse {
        machine_id: record.machine_id,
        hostname: record.hostname,
        operating_system: record.operating_system,
        connectivity_status,
        last_agent_seen_unix_seconds: record.last_agent_seen_unix_seconds,
        readiness,
        diagnostic_readiness: record.diagnostic_readiness,
        latest_run_id: record.latest_run_id,
        latest_profile_name: record.latest_profile_name,
        latest_generated_at_unix_seconds: record.latest_generated_at_unix_seconds,
        latest_received_at_unix_seconds: record.latest_received_at_unix_seconds,
        diagnostic_stale,
        readiness_reason,
    }
}

#[cfg(test)]
mod connectivity_state_tests {
    use super::*;

    fn record(
        last_agent_seen_unix_seconds: Option<i64>,
        diagnostic_readiness: Option<&str>,
        latest_received_at_unix_seconds: Option<i64>,
    ) -> MachineReadinessRecord {
        MachineReadinessRecord {
            machine_id: "machine-test".to_string(),
            hostname: "TEST-PC".to_string(),
            operating_system: "windows".to_string(),
            last_agent_seen_unix_seconds,
            diagnostic_readiness: diagnostic_readiness.map(str::to_string),
            latest_run_id: latest_received_at_unix_seconds.map(|_| "run-test".to_string()),
            latest_profile_name: latest_received_at_unix_seconds.map(|_| "Test".to_string()),
            latest_generated_at_unix_seconds: latest_received_at_unix_seconds
                .map(|timestamp| timestamp - 100_000),
            latest_received_at_unix_seconds,
        }
    }

    #[test]
    fn classifies_connectivity_thresholds_and_null_timestamp() {
        let now = 100_000;
        assert_eq!(
            connectivity_status(Some(now - ONLINE_FRESHNESS_SECONDS), now),
            ConnectivityStatus::Online
        );
        assert_eq!(
            connectivity_status(Some(now - ONLINE_FRESHNESS_SECONDS - 1), now),
            ConnectivityStatus::Stale
        );
        assert_eq!(
            connectivity_status(Some(now - OFFLINE_GRACE_SECONDS - 1), now),
            ConnectivityStatus::Offline
        );
        assert_eq!(
            connectivity_status(None, now),
            ConnectivityStatus::NotYetConnected
        );
    }

    #[test]
    fn readiness_requires_fresh_diagnostics_and_online_agent() {
        let now = 100_000;
        let online = Some(now - 30);
        let fresh = Some(now - 60);

        let ready = machine_readiness_response(record(online, Some("ready"), fresh), now);
        assert_eq!(ready.readiness, "ready");
        assert_eq!(ready.diagnostic_readiness.as_deref(), Some("ready"));
        assert!(!ready.diagnostic_stale);

        let no_history = machine_readiness_response(record(online, None, None), now);
        assert_eq!(no_history.readiness, "not_yet_checked");
        assert_eq!(
            no_history.readiness_reason.as_deref(),
            Some("no_diagnostic_history")
        );

        let stale_run = machine_readiness_response(
            record(
                online,
                Some("ready"),
                Some(now - DIAGNOSTIC_FRESHNESS_SECONDS - 1),
            ),
            now,
        );
        assert_eq!(stale_run.readiness, "stale");
        assert_eq!(stale_run.diagnostic_readiness.as_deref(), Some("ready"));
        assert!(stale_run.diagnostic_stale);

        let attention =
            machine_readiness_response(record(online, Some("needs_attention"), fresh), now);
        assert_eq!(attention.readiness, "needs_attention");

        let blocked = machine_readiness_response(record(online, Some("blocked"), fresh), now);
        assert_eq!(blocked.readiness, "blocked");
    }

    #[test]
    fn non_online_connectivity_never_yields_ready() {
        let now = 100_000;
        let received = Some(now - 60);
        for (last_seen, expected) in [
            (Some(now - ONLINE_FRESHNESS_SECONDS - 1), "stale"),
            (Some(now - OFFLINE_GRACE_SECONDS - 1), "offline"),
            (None, "not_yet_connected"),
        ] {
            let result =
                machine_readiness_response(record(last_seen, Some("ready"), received), now);
            assert_eq!(result.readiness, expected);
            assert_eq!(result.diagnostic_readiness.as_deref(), Some("ready"));
        }
    }
}

// ==================================================
// HEALTH
// GET /health
// ==================================================

async fn health(State(state): State<AppState>) -> Result<Json<HealthResponse>, ApiError> {
    let _: i64 = sqlx::query_scalar("SELECT 1")
        .fetch_one(&state.pool)
        .await
        .map_err(database_error)?;

    Ok(Json(HealthResponse {
        service: "BENCHCHECK",
        status: "healthy",
        database: "connected",
    }))
}

// ==================================================
// OVERVIEW
// GET /api/v1/overview
// ==================================================

async fn overview(State(state): State<AppState>) -> Result<Json<OverviewResponse>, ApiError> {
    let labs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM labs")
        .fetch_one(&state.pool)
        .await
        .map_err(database_error)?;

    let machines: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM machines")
        .fetch_one(&state.pool)
        .await
        .map_err(database_error)?;

    let profiles: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM profiles")
        .fetch_one(&state.pool)
        .await
        .map_err(database_error)?;

    let check_runs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM check_runs")
        .fetch_one(&state.pool)
        .await
        .map_err(database_error)?;

    Ok(Json(OverviewResponse {
        labs,
        machines,
        profiles,
        check_runs,
    }))
}

// ==================================================
// CREATE LAB
// POST /api/v1/labs
// ==================================================

async fn create_lab(
    State(state): State<AppState>,
    Json(request): Json<CreateLabRequest>,
) -> Result<(StatusCode, Json<LabResponse>), ApiError> {
    let name = validate_lab_name(&request.name)
        .map_err(|message| ApiError(StatusCode::BAD_REQUEST, message.to_string()))?;

    let lab_id = Uuid::new_v4().to_string();
    let timestamp = now_unix_seconds()?;

    let mut transaction = state.pool.begin().await.map_err(database_error)?;
    let result = sqlx::query(
        r#"
        INSERT INTO labs (
            lab_id,
            name,
            created_at_unix_seconds
        )
        VALUES (?, ?, ?)
        "#,
    )
    .bind(&lab_id)
    .bind(&name)
    .bind(timestamp)
    .execute(&mut *transaction)
    .await;

    if let Err(error) = result {
        if let sqlx::Error::Database(database_error) = &error {
            if database_error.is_unique_violation() {
                return Err(ApiError(
                    StatusCode::CONFLICT,
                    "A laboratory with this name already exists.".to_string(),
                ));
            }
        }

        return Err(database_error(error));
    }

    audit::record_event(
        &mut transaction,
        audit::LOCAL_ADMIN_ACTOR,
        "lab.created",
        &serde_json::json!({"lab_id": &lab_id, "name": &name}),
    )
    .await
    .map_err(audit_error)?;
    transaction.commit().await.map_err(database_error)?;

    Ok((
        StatusCode::CREATED,
        Json(LabResponse {
            lab_id,
            name,
            created_at_unix_seconds: timestamp,
        }),
    ))
}

// ==================================================
// LIST LABS
// GET /api/v1/labs
// ==================================================

async fn list_labs(State(state): State<AppState>) -> Result<Json<Vec<LabResponse>>, ApiError> {
    let labs = sqlx::query_as::<_, LabResponse>(
        r#"
        SELECT lab_id, name, created_at_unix_seconds
        FROM labs
        ORDER BY name
        "#,
    )
    .fetch_all(&state.pool)
    .await
    .map_err(database_error)?;

    Ok(Json(labs))
}

// ==================================================
// REGISTER MACHINE
// POST /api/v1/machines
// ==================================================

async fn register_machine(
    State(state): State<AppState>,
    Json(request): Json<RegisterMachineRequest>,
) -> Result<(StatusCode, Json<MachineResponse>), ApiError> {
    validate_machine_request(&request)
        .map_err(|message| ApiError(StatusCode::BAD_REQUEST, message.to_string()))?;

    let lab_id = request.lab_id.as_deref().map(str::trim);

    if let Some(lab_id) = lab_id {
        let exists: i64 = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM labs WHERE lab_id = ?)")
            .bind(lab_id)
            .fetch_one(&state.pool)
            .await
            .map_err(database_error)?;

        if exists == 0 {
            return Err(ApiError(
                StatusCode::NOT_FOUND,
                "Laboratory not found.".to_string(),
            ));
        }
    }

    let machine_id = Uuid::new_v4().to_string();
    let timestamp = now_unix_seconds()?;

    let logical_cpu_count = i64::from(request.logical_cpu_count);

    let total_memory_bytes = i64::try_from(request.total_memory_bytes).map_err(|_| {
        ApiError(
            StatusCode::BAD_REQUEST,
            "Memory value out of range.".to_string(),
        )
    })?;

    let hostname = request.hostname.trim().to_string();
    let operating_system = request.operating_system.trim().to_string();
    let architecture = request.architecture.trim().to_string();

    let mut transaction = state.pool.begin().await.map_err(database_error)?;
    sqlx::query(
        r#"
        INSERT INTO machines (
            machine_id,
            lab_id,
            hostname,
            operating_system,
            architecture,
            logical_cpu_count,
            total_memory_bytes,
            first_seen_unix_seconds,
            last_seen_unix_seconds
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        "#,
    )
    .bind(&machine_id)
    .bind(lab_id)
    .bind(&hostname)
    .bind(&operating_system)
    .bind(&architecture)
    .bind(logical_cpu_count)
    .bind(total_memory_bytes)
    .bind(timestamp)
    .bind(timestamp)
    .execute(&mut *transaction)
    .await
    .map_err(database_error)?;

    audit::record_event(
        &mut transaction,
        audit::LOCAL_ADMIN_ACTOR,
        "machine.registered",
        &serde_json::json!({
            "machine_id": &machine_id,
            "lab_id": lab_id,
            "hostname": &hostname,
        }),
    )
    .await
    .map_err(audit_error)?;
    transaction.commit().await.map_err(database_error)?;

    Ok((
        StatusCode::CREATED,
        Json(MachineResponse {
            machine_id,
            lab_id: lab_id.map(str::to_string),
            hostname,
            operating_system,
            architecture,
            logical_cpu_count,
            total_memory_bytes,
            first_seen_unix_seconds: timestamp,
            last_seen_unix_seconds: timestamp,
        }),
    ))
}

// ==================================================
// LIST MACHINES
// ==================================================

async fn list_machines(
    State(state): State<AppState>,
) -> Result<Json<Vec<MachineResponse>>, ApiError> {
    let machines = sqlx::query_as::<_, MachineResponse>(
        r#"
        SELECT
            machine_id, lab_id, hostname, operating_system,
            architecture, logical_cpu_count, total_memory_bytes,
            first_seen_unix_seconds, last_seen_unix_seconds
        FROM machines
        ORDER BY hostname
        LIMIT 500
        "#,
    )
    .fetch_all(&state.pool)
    .await
    .map_err(database_error)?;

    Ok(Json(machines))
}

// ==================================================
// GET MACHINE
// ==================================================

async fn get_machine(
    State(state): State<AppState>,
    Path(machine_id): Path<String>,
) -> Result<Json<MachineResponse>, ApiError> {
    let machine = sqlx::query_as::<_, MachineResponse>(
        r#"
        SELECT
            machine_id, lab_id, hostname, operating_system,
            architecture, logical_cpu_count, total_memory_bytes,
            first_seen_unix_seconds, last_seen_unix_seconds
        FROM machines
        WHERE machine_id = ?
        "#,
    )
    .bind(&machine_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(database_error)?;

    machine
        .map(Json)
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "Machine not found.".to_string()))
}

// ==================================================
// CREATE / REGISTER READINESS PROFILE
// POST /api/v1/profiles
// ==================================================

async fn create_profile(
    State(state): State<AppState>,
    Json(profile): Json<Profile>,
) -> Result<(StatusCode, Json<ProfileSummary>), ApiError> {
    validate_profile(&profile)
        .map_err(|message| ApiError(StatusCode::BAD_REQUEST, message.to_string()))?;

    let definition = serde_json::to_string(&profile).map_err(|error| {
        ApiError(
            StatusCode::BAD_REQUEST,
            format!("Profile serialization failed: {}", error),
        )
    })?;

    let timestamp = now_unix_seconds()?;

    let mut transaction = state.pool.begin().await.map_err(database_error)?;
    let result = sqlx::query(
        r#"
        INSERT INTO profiles (
            profile_id,
            version,
            name,
            definition_json,
            created_at_unix_seconds
        )
        VALUES (?, ?, ?, ?, ?)
        "#,
    )
    .bind(&profile.id)
    .bind(i64::from(profile.version))
    .bind(&profile.name)
    .bind(&definition)
    .bind(timestamp)
    .execute(&mut *transaction)
    .await;

    if let Err(error) = result {
        if let sqlx::Error::Database(database_error) = &error {
            if database_error.is_unique_violation() {
                return Err(ApiError(
                    StatusCode::CONFLICT,
                    "This profile ID and version already exist.".to_string(),
                ));
            }
        }

        return Err(database_error(error));
    }

    audit::record_event(
        &mut transaction,
        audit::LOCAL_ADMIN_ACTOR,
        "profile.created",
        &serde_json::json!({
            "profile_id": &profile.id,
            "version": profile.version,
            "check_count": profile.checks.len(),
        }),
    )
    .await
    .map_err(audit_error)?;
    transaction.commit().await.map_err(database_error)?;

    Ok((
        StatusCode::CREATED,
        Json(ProfileSummary {
            profile_id: profile.id,
            version: i64::from(profile.version),
            name: profile.name,
            created_at_unix_seconds: timestamp,
        }),
    ))
}

// ==================================================
// LIST PROFILES
// GET /api/v1/profiles
// ==================================================

async fn list_profiles(
    State(state): State<AppState>,
) -> Result<Json<Vec<ProfileSummary>>, ApiError> {
    let profiles = sqlx::query_as::<_, ProfileSummary>(
        r#"
        SELECT
            profile_id,
            version,
            name,
            created_at_unix_seconds
        FROM profiles
        ORDER BY profile_id, version DESC
        "#,
    )
    .fetch_all(&state.pool)
    .await
    .map_err(database_error)?;

    Ok(Json(profiles))
}

// ==================================================
// ISSUE MACHINE CREDENTIAL
// POST /api/v1/machines/{id}/credentials
// ==================================================

async fn issue_credential(
    State(state): State<AppState>,
    Path(machine_id): Path<String>,
) -> Result<(StatusCode, Json<CredentialIssuedResponse>), ApiError> {
    let exists: i64 =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM machines WHERE machine_id = ?)")
            .bind(&machine_id)
            .fetch_one(&state.pool)
            .await
            .map_err(database_error)?;

    if exists == 0 {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "Machine not found.".to_string(),
        ));
    }

    let timestamp = now_unix_seconds()?;

    let token = generate_agent_token().map_err(|_| {
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Credential generation failed.".to_string(),
        )
    })?;

    // Store only a SHA-256 digest, never the raw token.
    let token_hash = Sha256::digest(token.as_bytes()).to_vec();

    let credential_id = Uuid::new_v4().to_string();

    let mut transaction = state.pool.begin().await.map_err(database_error)?;

    // Reissuing a credential revokes previous credentials
    // for this machine.
    let revoked_count = sqlx::query(
        r#"
        UPDATE agent_credentials
        SET revoked_at_unix_seconds = ?
        WHERE machine_id = ?
          AND revoked_at_unix_seconds IS NULL
        "#,
    )
    .bind(timestamp)
    .bind(&machine_id)
    .execute(&mut *transaction)
    .await
    .map_err(database_error)?
    .rows_affected();

    sqlx::query(
        r#"
        INSERT INTO agent_credentials (
            credential_id,
            machine_id,
            token_hash,
            created_at_unix_seconds,
            expires_at_unix_seconds,
            revoked_at_unix_seconds
        )
        VALUES (?, ?, ?, ?, NULL, NULL)
        "#,
    )
    .bind(&credential_id)
    .bind(&machine_id)
    .bind(&token_hash)
    .bind(timestamp)
    .execute(&mut *transaction)
    .await
    .map_err(database_error)?;

    audit::record_event(
        &mut transaction,
        audit::LOCAL_ADMIN_ACTOR,
        "agent_credential.issued",
        &serde_json::json!({
            "credential_id": &credential_id,
            "machine_id": &machine_id,
            "previous_credentials_revoked": revoked_count,
        }),
    )
    .await
    .map_err(audit_error)?;

    transaction.commit().await.map_err(database_error)?;

    Ok((
        StatusCode::CREATED,
        Json(CredentialIssuedResponse {
            machine_id,
            token,
            message: "Save this credential securely. It will not be displayed again.".to_string(),
        }),
    ))
}

// ==================================================
// AUTHENTICATE AGENT
// ==================================================

async fn authenticate_agent(pool: &SqlitePool, headers: &HeaderMap) -> Result<String, ApiError> {
    let authorization = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or_else(|| {
            ApiError(
                StatusCode::UNAUTHORIZED,
                "Missing or invalid Bearer token.".to_string(),
            )
        })?;

    if authorization.len() != 64 || !authorization.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "Invalid agent credential.".to_string(),
        ));
    }

    let token_hash = Sha256::digest(authorization.as_bytes()).to_vec();

    let timestamp = now_unix_seconds()?;

    let machine_id: Option<String> = sqlx::query_scalar(
        r#"
        SELECT machine_id
        FROM agent_credentials
        WHERE token_hash = ?
          AND revoked_at_unix_seconds IS NULL
          AND (
              expires_at_unix_seconds IS NULL
              OR expires_at_unix_seconds > ?
          )
        "#,
    )
    .bind(token_hash)
    .bind(timestamp)
    .fetch_optional(pool)
    .await
    .map_err(database_error)?;

    machine_id.ok_or_else(|| {
        ApiError(
            StatusCode::UNAUTHORIZED,
            "Agent credential is invalid, expired or revoked.".to_string(),
        )
    })
}

// ==================================================
// REPORT VALIDATION
// ==================================================

fn validate_report(report: &MachineReport, profile: &Profile, now: i64) -> Result<(), ApiError> {
    let bad_request = |message: &str| ApiError(StatusCode::BAD_REQUEST, message.to_string());

    if report.schema_version != REPORT_SCHEMA_VERSION {
        return Err(bad_request("Unsupported report schema version."));
    }

    if report.profile_id != profile.id
        || report.profile_version != profile.version
        || report.profile_name != profile.name
    {
        return Err(bad_request(
            "Report profile identity does not match the registered profile.",
        ));
    }

    if report.machine.hostname.trim().is_empty()
        || report.machine.hostname.len() > 255
        || report.machine.operating_system.is_empty()
        || report.machine.operating_system.len() > 64
        || report.machine.architecture.is_empty()
        || report.machine.architecture.len() > 64
    {
        return Err(bad_request("Invalid machine information."));
    }

    if report.machine.logical_cpu_count == 0
        || report.machine.logical_cpu_count > 1024
        || report.machine.total_memory_bytes == 0
        || report.machine.total_memory_bytes > i64::MAX as u64
    {
        return Err(bad_request("Invalid machine hardware values."));
    }

    if report.generated_at_unix_seconds == 0
        || report.generated_at_unix_seconds > (now as u64).saturating_add(600)
        || report.generated_at_unix_seconds > i64::MAX as u64
    {
        return Err(bad_request("Invalid report generation timestamp."));
    }

    if report.results.len() != profile.checks.len() {
        return Err(bad_request(
            "Report must contain exactly the checks defined by its profile.",
        ));
    }

    let mut received_ids = HashSet::new();

    for result in &report.results {
        if result.id.is_empty()
            || result.id.len() > 128
            || result.name.is_empty()
            || result.name.len() > 200
            || result.expected.len() > 4096
            || result.observed.len() > 4096
            || result.message.len() > 4096
        {
            return Err(bad_request("A diagnostic result contains invalid fields."));
        }

        if !received_ids.insert(result.id.as_str()) {
            return Err(bad_request("Duplicate diagnostic result ID."));
        }

        let definition = profile
            .checks
            .iter()
            .find(|check| check.id == result.id)
            .ok_or_else(|| bad_request("Unknown check ID in report."))?;

        if result.name != definition.name || result.required != definition.required {
            return Err(bad_request(
                "Diagnostic result metadata does not match the profile.",
            ));
        }
    }

    // Prevent inconsistent overall readiness values.
    let calculated = calculate_readiness(&report.results);

    if calculated != report.readiness {
        return Err(bad_request(
            "Reported readiness does not match individual results.",
        ));
    }

    Ok(())
}

// ==================================================
// READINESS STATUS CONVERSION
// ==================================================

fn readiness_to_string(readiness: ReadinessStatus) -> &'static str {
    match readiness {
        ReadinessStatus::Ready => "ready",
        ReadinessStatus::NeedsAttention => "needs_attention",
        ReadinessStatus::Blocked => "blocked",
        ReadinessStatus::Unknown => "unknown",
    }
}

fn check_status_to_string(status: CheckStatus) -> &'static str {
    match status {
        CheckStatus::Pass => "pass",
        CheckStatus::Warn => "warn",
        CheckStatus::Fail => "fail",
        CheckStatus::Error => "error",
    }
}

// ==================================================
// RECEIVE DIAGNOSTIC REPORT
// POST /api/v1/agents/reports
// ==================================================

async fn submit_report(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(report): Json<MachineReport>,
) -> Result<(StatusCode, Json<ReportAcceptedResponse>), ApiError> {
    // Authentication identifies the machine.
    let machine_id = authenticate_agent(&state.pool, &headers).await?;

    let timestamp = now_unix_seconds()?;

    // Resolve the exact profile version used by the agent.
    let definition_json: Option<String> = sqlx::query_scalar(
        r#"
        SELECT definition_json
        FROM profiles
        WHERE profile_id = ? AND version = ?
        "#,
    )
    .bind(&report.profile_id)
    .bind(i64::from(report.profile_version))
    .fetch_optional(&state.pool)
    .await
    .map_err(database_error)?;

    let definition_json = definition_json.ok_or_else(|| {
        ApiError(
            StatusCode::NOT_FOUND,
            "The report's readiness profile is not registered.".to_string(),
        )
    })?;

    let profile: Profile = serde_json::from_str(&definition_json).map_err(|error| {
        eprintln!("[profile] Stored profile is invalid: {}", error);
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Stored profile could not be read.".to_string(),
        )
    })?;

    // Check the report against the registered profile.
    validate_report(&report, &profile, timestamp)?;

    let run_id = Uuid::new_v4().to_string();

    let generated_at = i64::try_from(report.generated_at_unix_seconds).map_err(|_| {
        ApiError(
            StatusCode::BAD_REQUEST,
            "Invalid report timestamp.".to_string(),
        )
    })?;

    let logical_cpu_count = report.machine.logical_cpu_count as i64;

    let total_memory_bytes = report.machine.total_memory_bytes as i64;

    let mut transaction = state.pool.begin().await.map_err(database_error)?;

    // Update the machine inventory using the authenticated identity.
    let update = sqlx::query(
        r#"
        UPDATE machines
        SET
            hostname = ?,
            operating_system = ?,
            architecture = ?,
            logical_cpu_count = ?,
            total_memory_bytes = ?,
            last_seen_unix_seconds =
                MAX(last_seen_unix_seconds, ?),
            last_agent_seen_unix_seconds = ?
        WHERE machine_id = ?
        "#,
    )
    .bind(&report.machine.hostname)
    .bind(&report.machine.operating_system)
    .bind(&report.machine.architecture)
    .bind(logical_cpu_count)
    .bind(total_memory_bytes)
    .bind(timestamp)
    .bind(timestamp)
    .bind(&machine_id)
    .execute(&mut *transaction)
    .await
    .map_err(database_error)?;

    if update.rows_affected() != 1 {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "Registered machine no longer exists.".to_string(),
        ));
    }

    // Insert the verification run.
    sqlx::query(
        r#"
        INSERT INTO check_runs (
            run_id,
            machine_id,
            profile_id,
            profile_version,
            readiness,
            generated_at_unix_seconds,
            received_at_unix_seconds
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
        "#,
    )
    .bind(&run_id)
    .bind(&machine_id)
    .bind(&report.profile_id)
    .bind(i64::from(report.profile_version))
    .bind(readiness_to_string(report.readiness))
    .bind(generated_at)
    .bind(timestamp)
    .execute(&mut *transaction)
    .await
    .map_err(database_error)?;

    // Insert every individual diagnostic result.
    for result in &report.results {
        let required = if result.required { 1_i64 } else { 0_i64 };

        sqlx::query(
            r#"
            INSERT INTO check_results (
                run_id,
                check_id,
                check_name,
                required,
                status,
                expected,
                observed,
                message
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(&run_id)
        .bind(&result.id)
        .bind(&result.name)
        .bind(required)
        .bind(check_status_to_string(result.status))
        .bind(&result.expected)
        .bind(&result.observed)
        .bind(&result.message)
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?;
    }

    // Commit the machine update, run and all results atomically.
    transaction.commit().await.map_err(database_error)?;

    Ok((
        StatusCode::CREATED,
        Json(ReportAcceptedResponse {
            run_id,
            machine_id,
            readiness: readiness_to_string(report.readiness).to_string(),
            received_at_unix_seconds: timestamp,
        }),
    ))
}

// ==================================================
// MACHINE RUN HISTORY
// GET /api/v1/machines/{machine_id}/runs
// ==================================================

async fn ensure_machine_exists(state: &AppState, machine_id: &str) -> Result<(), ApiError> {
    let exists: i64 =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM machines WHERE machine_id = ?)")
            .bind(machine_id)
            .fetch_one(&state.pool)
            .await
            .map_err(database_error)?;

    if exists == 0 {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "Machine not found.".to_string(),
        ));
    }

    Ok(())
}

async fn list_machine_runs(
    State(state): State<AppState>,
    Path(machine_id): Path<String>,
) -> Result<Json<Vec<CheckRunSummaryResponse>>, ApiError> {
    ensure_machine_exists(&state, &machine_id).await?;

    let runs = sqlx::query_as::<_, CheckRunSummaryResponse>(
        r#"
        SELECT
            cr.run_id,
            cr.machine_id,
            cr.profile_id,
            cr.profile_version,
            p.name AS profile_name,
            cr.readiness,
            cr.generated_at_unix_seconds,
            cr.received_at_unix_seconds
        FROM check_runs cr
        INNER JOIN profiles p
            ON p.profile_id = cr.profile_id
           AND p.version = cr.profile_version
        WHERE cr.machine_id = ?
        ORDER BY
            cr.generated_at_unix_seconds DESC,
            cr.received_at_unix_seconds DESC,
            cr.run_id DESC
        LIMIT 100
        "#,
    )
    .bind(&machine_id)
    .fetch_all(&state.pool)
    .await
    .map_err(database_error)?;

    Ok(Json(runs))
}

// ==================================================
// GET COMPLETE DIAGNOSTIC RUN
// GET /api/v1/runs/{run_id}
// ==================================================

async fn get_run_detail(
    State(state): State<AppState>,
    Path(run_id): Path<String>,
) -> Result<Json<RunDetailResponse>, ApiError> {
    let run = sqlx::query_as::<_, CheckRunSummaryResponse>(
        r#"
        SELECT
            cr.run_id,
            cr.machine_id,
            cr.profile_id,
            cr.profile_version,
            p.name AS profile_name,
            cr.readiness,
            cr.generated_at_unix_seconds,
            cr.received_at_unix_seconds
        FROM check_runs cr
        INNER JOIN profiles p
            ON p.profile_id = cr.profile_id
           AND p.version = cr.profile_version
        WHERE cr.run_id = ?
        "#,
    )
    .bind(&run_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(database_error)?
    .ok_or_else(|| {
        ApiError(
            StatusCode::NOT_FOUND,
            "Diagnostic run not found.".to_string(),
        )
    })?;

    let results = sqlx::query_as::<_, CheckResultResponse>(
        r#"
        SELECT
            result_id,
            check_id,
            check_name,
            required,
            status,
            expected,
            observed,
            message
        FROM check_results
        WHERE run_id = ?
        ORDER BY result_id
        "#,
    )
    .bind(&run_id)
    .fetch_all(&state.pool)
    .await
    .map_err(database_error)?;

    Ok(Json(RunDetailResponse { run, results }))
}

// ==================================================
// LATEST MACHINE READINESS
// GET /api/v1/machines/{machine_id}/latest
// ==================================================

async fn get_machine_latest(
    State(state): State<AppState>,
    Path(machine_id): Path<String>,
) -> Result<Json<MachineReadinessResponse>, ApiError> {
    let machine = sqlx::query_as::<_, MachineReadinessRecord>(
        r#"
        SELECT
            m.machine_id,
            m.hostname,
            m.operating_system,
            m.last_agent_seen_unix_seconds,
            cr.readiness AS diagnostic_readiness,
            cr.run_id AS latest_run_id,
            p.name AS latest_profile_name,
            cr.generated_at_unix_seconds
                AS latest_generated_at_unix_seconds,
            cr.received_at_unix_seconds AS latest_received_at_unix_seconds
        FROM machines m
        LEFT JOIN check_runs cr
            ON cr.run_id = (
                SELECT r.run_id
                FROM check_runs r
                WHERE r.machine_id = m.machine_id
                ORDER BY
                    r.received_at_unix_seconds DESC,
                    r.generated_at_unix_seconds DESC,
                    r.run_id DESC
                LIMIT 1
            )
        LEFT JOIN profiles p
            ON p.profile_id = cr.profile_id
           AND p.version = cr.profile_version
        WHERE m.machine_id = ?
        "#,
    )
    .bind(&machine_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(database_error)?
    .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "Machine not found.".to_string()))?;

    Ok(Json(machine_readiness_response(
        machine,
        now_unix_seconds()?,
    )))
}

// ==================================================
// LAB READINESS SUMMARY
// GET /api/v1/labs/{lab_id}/readiness
// ==================================================

async fn lab_readiness(
    State(state): State<AppState>,
    Path(lab_id): Path<String>,
) -> Result<Json<LabReadinessResponse>, ApiError> {
    let lab_name: Option<String> = sqlx::query_scalar("SELECT name FROM labs WHERE lab_id = ?")
        .bind(&lab_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(database_error)?;

    let lab_name = lab_name
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "Laboratory not found.".to_string()))?;

    let now = now_unix_seconds()?;
    let records = sqlx::query_as::<_, MachineReadinessRecord>(
        r#"
        SELECT
            m.machine_id,
            m.hostname,
            m.operating_system,
            m.last_agent_seen_unix_seconds,
            cr.readiness AS diagnostic_readiness,
            cr.run_id AS latest_run_id,
            p.name AS latest_profile_name,
            cr.generated_at_unix_seconds
                AS latest_generated_at_unix_seconds,
            cr.received_at_unix_seconds AS latest_received_at_unix_seconds
        FROM machines m
        LEFT JOIN check_runs cr
            ON cr.run_id = (
                SELECT r.run_id
                FROM check_runs r
                WHERE r.machine_id = m.machine_id
                ORDER BY
                    r.received_at_unix_seconds DESC,
                    r.generated_at_unix_seconds DESC,
                    r.run_id DESC
                LIMIT 1
            )
        LEFT JOIN profiles p
            ON p.profile_id = cr.profile_id
           AND p.version = cr.profile_version
        WHERE m.lab_id = ?
        ORDER BY m.hostname
        "#,
    )
    .bind(&lab_id)
    .fetch_all(&state.pool)
    .await
    .map_err(database_error)?;
    let machines: Vec<_> = records
        .into_iter()
        .map(|record| machine_readiness_response(record, now))
        .collect();

    let total_machines = i64::try_from(machines.len()).map_err(|_| {
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Machine count out of range.".to_string(),
        )
    })?;

    let mut ready = 0_i64;
    let mut needs_attention = 0_i64;
    let mut blocked = 0_i64;
    let mut unknown = 0_i64;
    let mut not_yet_checked = 0_i64;
    let mut stale = 0_i64;
    let mut stale_diagnostics = 0_i64;
    let mut offline = 0_i64;
    let mut not_yet_connected = 0_i64;

    for machine in &machines {
        match machine.readiness.as_str() {
            "ready" => ready += 1,
            "needs_attention" => needs_attention += 1,
            "blocked" => blocked += 1,
            "unknown" => unknown += 1,
            "not_yet_checked" => not_yet_checked += 1,
            _ => {}
        }
        match machine.connectivity_status {
            ConnectivityStatus::Online => {}
            ConnectivityStatus::Stale => stale += 1,
            ConnectivityStatus::Offline => offline += 1,
            ConnectivityStatus::NotYetConnected => not_yet_connected += 1,
        }
        if machine.diagnostic_stale {
            stale_diagnostics += 1;
        }
    }

    Ok(Json(LabReadinessResponse {
        lab_id,
        lab_name,
        total_machines,
        ready,
        needs_attention,
        blocked,
        unknown,
        not_yet_checked,
        stale,
        stale_diagnostics,
        offline,
        not_yet_connected,
        machines,
    }))
}
// ==================================================
// APPLICATION STARTUP
// ==================================================

#[tokio::main]
async fn main() -> Result<()> {
    println!();
    println!("========================================");
    println!("       BENCHCHECK CENTRAL SERVER");
    println!("========================================");

    let database_path = PathBuf::from("data").join("benchcheck.db");

    println!("\n[1/4] Initializing SQLite database...");

    let pool = db::connect_and_initialize(&database_path).await?;

    println!("      Database: {}", database_path.display());

    let state = AppState { pool };

    println!("\n[2/4] Registering API routes...");

    let admin_routes = Router::new()
        .route("/api/v1/overview", get(overview))
        .route("/api/v1/labs", get(list_labs).post(create_lab))
        .route(
            "/api/v1/machines",
            get(list_machines).post(register_machine),
        )
        .route("/api/v1/machines/{machine_id}", get(get_machine))
        .route(
            "/api/v1/machines/{machine_id}/credentials",
            axum::routing::post(issue_credential),
        )
        .route("/api/v1/profiles", get(list_profiles).post(create_profile))
        .route("/api/v1/machines/{machine_id}/runs", get(list_machine_runs))
        .route(
            "/api/v1/machines/{machine_id}/latest",
            get(get_machine_latest),
        )
        .route("/api/v1/runs/{run_id}", get(get_run_detail))
        .route("/api/v1/labs/{lab_id}/readiness", get(lab_readiness))
        .route_layer(axum::middleware::from_fn(local_access::require_local_admin));

    let app = Router::new()
        .route("/health", get(health))
        .route("/api/v1/agents/reports", axum::routing::post(submit_report))
        .merge(admin_routes)
        .with_state(state);

    println!("      GET  /health");
    println!("      GET  /api/v1/overview");
    println!("      GET  /api/v1/labs");
    println!("      POST /api/v1/labs");
    println!("      GET  /api/v1/machines");
    println!("      POST /api/v1/machines");
    println!("      GET  /api/v1/machines/{{machine_id}}");
    println!("      POST /api/v1/machines/{{machine_id}}/credentials");
    println!("      GET  /api/v1/profiles");
    println!("      POST /api/v1/profiles");
    println!("      POST /api/v1/agents/reports");
    println!("      GET  /api/v1/machines/{{machine_id}}/runs");
    println!("      GET  /api/v1/machines/{{machine_id}}/latest");
    println!("      GET  /api/v1/runs/{{run_id}}");
    println!("      GET  /api/v1/labs/{{lab_id}}/readiness");

    // Remain localhost-only until admin authentication and
    // HTTPS are implemented for network deployment.
    let address = "127.0.0.1:8080";

    println!("\n[3/4] Starting HTTP listener...");

    let listener = tokio::net::TcpListener::bind(address).await?;

    println!("      Listening on http://{}", address);

    println!("\n[4/4] Server ready.");
    println!("      Press CTRL+C to stop.");
    println!("========================================\n");

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;

    Ok(())
}
