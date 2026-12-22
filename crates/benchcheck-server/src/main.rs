mod audit;
mod db;
mod db_lifecycle;
mod local_access;
mod local_secret;
mod models;

use anyhow::{Context, Result};
use base64::Engine;

use axum::{
    extract::{ConnectInfo, Path, Request, State},
    http::{
        header::{AUTHORIZATION, CONTENT_DISPOSITION, CONTENT_TYPE},
        HeaderMap, HeaderValue, StatusCode,
    },
    middleware::Next,
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};

use benchcheck_core::{
    calculate_readiness, CheckStatus, MachineReport, Profile, ReadinessStatus,
    REPORT_SCHEMA_VERSION,
};

use models::*;

use sha2::{Digest, Sha256};
use std::fmt;

use sqlx::SqlitePool;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::OnceLock;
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

fn generate_enrollment_code() -> Result<String, TokenGenerationError> {
    generate_token_with_length(16, getrandom::fill)
}

fn generate_polling_token() -> Result<String, TokenGenerationError> {
    generate_agent_token()
}

fn generate_token_with_length<E>(
    length: usize,
    fill_random: impl FnOnce(&mut [u8]) -> Result<(), E>,
) -> Result<String, TokenGenerationError> {
    let mut bytes = vec![0_u8; length];
    fill_random(&mut bytes).map_err(|_| TokenGenerationError)?;
    let mut token = String::with_capacity(length * 2);
    for byte in bytes {
        use std::fmt::Write;
        write!(&mut token, "{byte:02x}").expect("writing to a String cannot fail");
    }
    Ok(token)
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
    async fn profile_edits_publish_sequential_immutable_versions() {
        let database = TestDatabase::new().await;
        let first = Profile {
            id: "versioned-profile".to_string(),
            name: "Intro computing".to_string(),
            version: 1,
            checks: vec![CheckDefinition {
                id: "python".to_string(),
                name: "Python available".to_string(),
                required: true,
                kind: CheckKind::PythonAvailable,
            }],
        };
        let _ = create_profile(State(database.state()), Json(first.clone()))
            .await
            .unwrap();
        let mut second = first.clone();
        second.name = "Intro computing updated".to_string();
        second.version = 2;
        let _ = create_profile_version(
            State(database.state()),
            Path(second.id.clone()),
            Json(second.clone()),
        )
        .await
        .unwrap();
        let Json(stored_first) =
            get_profile_version(State(database.state()), Path((first.id.clone(), 1)))
                .await
                .unwrap();
        let Json(stored_second) =
            get_profile_version(State(database.state()), Path((first.id.clone(), 2)))
                .await
                .unwrap();
        assert_eq!(stored_first.name, first.name);
        assert_eq!(stored_first.version, 1);
        assert_eq!(stored_second.name, second.name);
        assert_eq!(stored_second.version, 2);
        let mut skipped = second;
        skipped.version = 4;
        assert!(create_profile_version(
            State(database.state()),
            Path(skipped.id.clone()),
            Json(skipped),
        )
        .await
        .is_err());
        database.cleanup().await;
    }

    #[tokio::test]
    async fn scan_job_cancellation_is_idempotent_and_audited() {
        let database = TestDatabase::new().await;
        let profile = Profile {
            id: "cancel-profile".to_string(),
            name: "Cancel profile".to_string(),
            version: 1,
            checks: vec![CheckDefinition {
                id: "python".to_string(),
                name: "Python".to_string(),
                required: true,
                kind: CheckKind::PythonAvailable,
            }],
        };
        register_report_profile(&database.pool, &profile).await;
        sqlx::query("INSERT INTO machines (machine_id, hostname, operating_system, architecture, logical_cpu_count, total_memory_bytes, first_seen_unix_seconds, last_seen_unix_seconds) VALUES ('cancel-machine', 'CANCEL-PC', 'windows', 'x86_64', 4, 8192, 1, 1)")
            .execute(&database.pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO scan_jobs (job_id, machine_id, profile_id, profile_version, status, created_at_unix_seconds, lease_expires_at_unix_seconds) VALUES ('cancel-job', 'cancel-machine', 'cancel-profile', 1, 'leased', 100, 200)")
            .execute(&database.pool)
            .await
            .unwrap();
        assert_eq!(
            cancel_scan_job(State(database.state()), Path("cancel-job".to_string()))
                .await
                .unwrap(),
            StatusCode::NO_CONTENT
        );
        cancel_scan_job(State(database.state()), Path("cancel-job".to_string()))
            .await
            .unwrap();
        let status: String =
            sqlx::query_scalar("SELECT status FROM scan_jobs WHERE job_id = 'cancel-job'")
                .fetch_one(&database.pool)
                .await
                .unwrap();
        let events: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_events WHERE action = 'scan_job.cancelled'",
        )
        .fetch_one(&database.pool)
        .await
        .unwrap();
        assert_eq!(status, "cancelled");
        assert_eq!(events, 1);
        database.cleanup().await;
    }

    #[tokio::test]
    async fn lab_can_be_renamed_and_archived_without_losing_machine_history() {
        let database = TestDatabase::new().await;
        let (_, Json(lab)) = create_lab(
            State(database.state()),
            Json(CreateLabRequest {
                name: "Original lab".to_string(),
            }),
        )
        .await
        .unwrap();
        let Json(updated) = update_lab(
            State(database.state()),
            Path(lab.lab_id.clone()),
            Json(UpdateLabRequest {
                name: "Renamed lab".to_string(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(updated.name, "Renamed lab");

        let machine_id = "archived-lab-machine";
        sqlx::query("INSERT INTO machines (machine_id, lab_id, hostname, operating_system, architecture, logical_cpu_count, total_memory_bytes, first_seen_unix_seconds, last_seen_unix_seconds) VALUES (?, ?, 'ARCHIVE-PC', 'windows', 'x86_64', 4, 8192, 1, 1)")
            .bind(machine_id)
            .bind(&lab.lab_id)
            .execute(&database.pool)
            .await
            .unwrap();
        let profile = Profile {
            id: "archive-profile".to_string(),
            name: "Archive profile".to_string(),
            version: 1,
            checks: vec![CheckDefinition {
                id: "python".to_string(),
                name: "Python".to_string(),
                required: true,
                kind: CheckKind::PythonAvailable,
            }],
        };
        register_report_profile(&database.pool, &profile).await;
        sqlx::query("INSERT INTO scan_jobs (job_id, machine_id, profile_id, profile_version, status, created_at_unix_seconds) VALUES ('archived-lab-job', ?, ?, 1, 'queued', 10)")
            .bind(machine_id)
            .bind(&profile.id)
            .execute(&database.pool)
            .await
            .unwrap();
        assert_eq!(
            archive_lab(State(database.state()), Path(lab.lab_id.clone()))
                .await
                .unwrap(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            archive_lab(State(database.state()), Path(lab.lab_id.clone()))
                .await
                .unwrap(),
            StatusCode::NO_CONTENT
        );
        let archived_at: Option<i64> =
            sqlx::query_scalar("SELECT archived_at_unix_seconds FROM labs WHERE lab_id = ?")
                .bind(&lab.lab_id)
                .fetch_one(&database.pool)
                .await
                .unwrap();
        let retained_machine: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM machines WHERE machine_id = ? AND lab_id = ?")
                .bind(machine_id)
                .bind(&lab.lab_id)
                .fetch_one(&database.pool)
                .await
                .unwrap();
        let job_status: String =
            sqlx::query_scalar("SELECT status FROM scan_jobs WHERE job_id = 'archived-lab-job'")
                .fetch_one(&database.pool)
                .await
                .unwrap();
        let audit_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE action = 'lab.archived'")
                .fetch_one(&database.pool)
                .await
                .unwrap();
        assert!(archived_at.is_some());
        assert_eq!(retained_machine, 1);
        assert_eq!(job_status, "cancelled");
        assert_eq!(audit_count, 1);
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

        sqlx::query("DROP TRIGGER reject_audit")
            .execute(&database.pool)
            .await
            .unwrap();
        sqlx::query("CREATE TRIGGER reject_enrollment_audit BEFORE INSERT ON audit_events WHEN NEW.action = 'enrollment_code.created' BEGIN SELECT RAISE(ABORT, 'audit rejected'); END")
            .execute(&database.pool)
            .await
            .unwrap();
        let enrollment = create_enrollment_code(
            State(database.state()),
            Json(CreateEnrollmentCodeRequest {
                expires_in_seconds: 3600,
            }),
        )
        .await;
        assert!(enrollment.is_err());
        let code_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM enrollment_codes")
            .fetch_one(&database.pool)
            .await
            .unwrap();
        assert_eq!(code_count, 0);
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
    async fn credential_revocation_is_immediate_idempotent_and_audited() {
        let database = TestDatabase::new().await;
        let machine_id = "revocation-test-machine";
        sqlx::query("INSERT INTO machines (machine_id, hostname, operating_system, architecture, logical_cpu_count, total_memory_bytes, first_seen_unix_seconds, last_seen_unix_seconds) VALUES (?, 'REVOCATION-PC', 'windows', 'x86_64', 4, 8192, 1, 1)")
            .bind(machine_id)
            .execute(&database.pool)
            .await
            .unwrap();
        let (_, Json(issued)) =
            issue_credential(State(database.state()), Path(machine_id.to_string()))
                .await
                .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            format!("Bearer {}", issued.token).parse().unwrap(),
        );
        assert_eq!(
            authenticate_agent(&database.pool, &headers).await.unwrap(),
            machine_id
        );

        assert_eq!(
            revoke_machine_credentials(State(database.state()), Path(machine_id.to_string()),)
                .await
                .unwrap(),
            StatusCode::NO_CONTENT
        );
        assert!(authenticate_agent(&database.pool, &headers).await.is_err());
        revoke_machine_credentials(State(database.state()), Path(machine_id.to_string()))
            .await
            .unwrap();
        let revocation_events: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_events WHERE action = 'agent_credential.revoked'",
        )
        .fetch_one(&database.pool)
        .await
        .unwrap();
        assert_eq!(revocation_events, 1);
        database.cleanup().await;
    }

    #[tokio::test]
    async fn concurrent_credential_revocation_is_idempotent() {
        let database = TestDatabase::new().await;
        let machine_id = "concurrent-revocation-machine";
        sqlx::query("INSERT INTO machines (machine_id, hostname, operating_system, architecture, logical_cpu_count, total_memory_bytes, first_seen_unix_seconds, last_seen_unix_seconds) VALUES (?, 'REVOCATION-PC', 'windows', 'x86_64', 4, 8192, 1, 1)")
            .bind(machine_id)
            .execute(&database.pool)
            .await
            .unwrap();
        let _ = issue_credential(State(database.state()), Path(machine_id.to_string()))
            .await
            .unwrap();
        let (first, second) = tokio::join!(
            revoke_machine_credentials(State(database.state()), Path(machine_id.to_string())),
            revoke_machine_credentials(State(database.state()), Path(machine_id.to_string())),
        );
        assert_eq!(first.unwrap(), StatusCode::NO_CONTENT);
        assert_eq!(second.unwrap(), StatusCode::NO_CONTENT);
        let events: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_events WHERE action = 'agent_credential.revoked'",
        )
        .fetch_one(&database.pool)
        .await
        .unwrap();
        assert_eq!(events, 1);
        database.cleanup().await;
    }

    #[tokio::test]
    async fn decommission_revokes_agent_cancels_work_and_preserves_history() {
        let database = TestDatabase::new().await;
        let machine_id = "decommission-test-machine";
        sqlx::query("INSERT INTO machines (machine_id, hostname, operating_system, architecture, logical_cpu_count, total_memory_bytes, first_seen_unix_seconds, last_seen_unix_seconds) VALUES (?, 'DECOMMISSION-PC', 'windows', 'x86_64', 4, 8192, 1, 1)")
            .bind(machine_id)
            .execute(&database.pool)
            .await
            .unwrap();
        let profile = Profile {
            id: "decommission-profile".to_string(),
            name: "Decommission profile".to_string(),
            version: 1,
            checks: vec![CheckDefinition {
                id: "python".to_string(),
                name: "Python".to_string(),
                required: true,
                kind: CheckKind::PythonAvailable,
            }],
        };
        register_report_profile(&database.pool, &profile).await;
        let (_, Json(issued)) =
            issue_credential(State(database.state()), Path(machine_id.to_string()))
                .await
                .unwrap();
        sqlx::query("INSERT INTO check_runs (run_id, machine_id, profile_id, profile_version, readiness, generated_at_unix_seconds, received_at_unix_seconds) VALUES ('preserved-run', ?, ?, 1, 'ready', 100, 100)")
            .bind(machine_id)
            .bind(&profile.id)
            .execute(&database.pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO scan_jobs (job_id, machine_id, profile_id, profile_version, status, created_at_unix_seconds) VALUES ('cancelled-job', ?, ?, 1, 'queued', 101)")
            .bind(machine_id)
            .bind(&profile.id)
            .execute(&database.pool)
            .await
            .unwrap();

        assert_eq!(
            decommission_machine(State(database.state()), Path(machine_id.to_string()))
                .await
                .unwrap(),
            StatusCode::NO_CONTENT
        );
        assert!(
            decommission_machine(State(database.state()), Path(machine_id.to_string()))
                .await
                .is_ok()
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            format!("Bearer {}", issued.token).parse().unwrap(),
        );
        assert!(authenticate_agent(&database.pool, &headers).await.is_err());
        let job_status: String =
            sqlx::query_scalar("SELECT status FROM scan_jobs WHERE job_id = 'cancelled-job'")
                .fetch_one(&database.pool)
                .await
                .unwrap();
        let run_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM check_runs WHERE machine_id = ?")
                .bind(machine_id)
                .fetch_one(&database.pool)
                .await
                .unwrap();
        let audit_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_events WHERE action = 'machine.decommissioned'",
        )
        .fetch_one(&database.pool)
        .await
        .unwrap();
        assert_eq!(job_status, "cancelled");
        assert_eq!(run_count, 1);
        assert_eq!(audit_count, 1);
        database.cleanup().await;
    }

    #[tokio::test]
    async fn enrollment_approval_profile_heartbeat_and_report_work_end_to_end() {
        let database = TestDatabase::new().await;
        let state = database.state();
        let (_, Json(lab)) = create_lab(
            State(state.clone()),
            Json(CreateLabRequest {
                name: "Enrollment Lab".to_string(),
            }),
        )
        .await
        .unwrap();
        let (_, Json(code)) = create_enrollment_code(
            State(state.clone()),
            Json(CreateEnrollmentCodeRequest {
                expires_in_seconds: 3600,
            }),
        )
        .await
        .unwrap();
        assert_eq!(code.code.len(), 32);
        let stored_hash: Vec<u8> =
            sqlx::query_scalar("SELECT code_hash FROM enrollment_codes WHERE code_id = ?")
                .bind(&code.code_id)
                .fetch_one(&database.pool)
                .await
                .unwrap();
        assert_eq!(stored_hash, Sha256::digest(code.code.as_bytes()).to_vec());
        assert!(!String::from_utf8_lossy(&stored_hash).contains(&code.code));

        let request = AgentEnrollmentRequest {
            code: code.code.clone(),
            hostname: "ENROLLED-PC".to_string(),
            operating_system: "windows".to_string(),
            architecture: "x86_64".to_string(),
            logical_cpu_count: 8,
            total_memory_bytes: 16 * 1024 * 1024 * 1024,
        };
        let (_, Json(enrollment)) = submit_enrollment(State(state.clone()), Json(request.clone()))
            .await
            .unwrap();
        assert_eq!(enrollment.polling_token.len(), 64);
        let polling_hash: Vec<u8> = sqlx::query_scalar(
            "SELECT request_token_hash FROM pending_machines WHERE pending_machine_id = ?",
        )
        .bind(&enrollment.pending_machine_id)
        .fetch_one(&database.pool)
        .await
        .unwrap();
        assert_eq!(
            polling_hash,
            Sha256::digest(enrollment.polling_token.as_bytes()).to_vec()
        );
        assert!(submit_enrollment(State(state.clone()), Json(request))
            .await
            .is_err());

        let mut polling_headers = HeaderMap::new();
        polling_headers.insert(
            AUTHORIZATION,
            format!("Bearer {}", enrollment.polling_token)
                .parse()
                .unwrap(),
        );
        let pending = poll_enrollment(
            State(state.clone()),
            Path(enrollment.pending_machine_id.clone()),
            polling_headers.clone(),
        )
        .await
        .unwrap();
        assert_eq!(pending.0.status, "pending");
        assert!(pending.0.agent_token.is_none());

        let mut invalid_polling_headers = HeaderMap::new();
        invalid_polling_headers.insert(
            AUTHORIZATION,
            "Bearer 0000000000000000000000000000000000000000000000000000000000000000"
                .parse()
                .unwrap(),
        );
        assert!(poll_enrollment(
            State(state.clone()),
            Path(enrollment.pending_machine_id.clone()),
            invalid_polling_headers,
        )
        .await
        .is_err());

        let timestamp = now_unix_seconds().unwrap();
        sqlx::query("UPDATE pending_machines SET requested_at_unix_seconds = ?, expires_at_unix_seconds = ?, last_polled_at_unix_seconds = NULL WHERE pending_machine_id = ?")
            .bind(timestamp.saturating_sub(2))
            .bind(timestamp.saturating_sub(1))
            .bind(&enrollment.pending_machine_id)
            .execute(&database.pool)
            .await
            .unwrap();
        let expired = poll_enrollment(
            State(state.clone()),
            Path(enrollment.pending_machine_id.clone()),
            polling_headers.clone(),
        )
        .await
        .unwrap();
        assert_eq!(expired.0.status, "expired");
        sqlx::query("UPDATE pending_machines SET requested_at_unix_seconds = ?, expires_at_unix_seconds = ?, last_polled_at_unix_seconds = NULL WHERE pending_machine_id = ?")
            .bind(timestamp)
            .bind(timestamp.saturating_add(3600))
            .bind(&enrollment.pending_machine_id)
            .execute(&database.pool)
            .await
            .unwrap();

        let (_, Json(decision)) = approve_pending_machine(
            State(state.clone()),
            Path(enrollment.pending_machine_id.clone()),
            Json(ApproveEnrollmentRequest {
                assigned_lab_id: lab.lab_id.clone(),
            }),
        )
        .await
        .unwrap();
        let machine_id = decision.machine_id.unwrap();
        assert!(approve_pending_machine(
            State(state.clone()),
            Path(enrollment.pending_machine_id.clone()),
            Json(ApproveEnrollmentRequest {
                assigned_lab_id: lab.lab_id.clone(),
            }),
        )
        .await
        .is_err());
        let approved = poll_enrollment(
            State(state.clone()),
            Path(enrollment.pending_machine_id.clone()),
            polling_headers,
        )
        .await
        .unwrap();
        assert_eq!(approved.0.status, "approved");
        let agent_token = approved.0.agent_token.unwrap();
        assert_eq!(agent_token.len(), 64);
        let encrypted_delivery: Vec<u8> = sqlx::query_scalar(
            "SELECT agent_token_delivery_ciphertext FROM pending_machines WHERE pending_machine_id = ?",
        )
        .bind(&enrollment.pending_machine_id)
        .fetch_one(&database.pool)
        .await
        .unwrap();
        assert!(!encrypted_delivery
            .windows(agent_token.len())
            .any(|window| window == agent_token.as_bytes()));

        let profile = python_profile();
        register_report_profile(&database.pool, &profile).await;
        assign_lab_profile(
            State(state.clone()),
            Path(lab.lab_id.clone()),
            Json(AssignProfileRequest {
                profile_id: profile.id.clone(),
                version: profile.version,
            }),
        )
        .await
        .unwrap();
        let mut agent_headers = HeaderMap::new();
        agent_headers.insert(
            AUTHORIZATION,
            format!("Bearer {agent_token}").parse().unwrap(),
        );
        let assigned = assigned_agent_profile(State(state.clone()), agent_headers.clone())
            .await
            .unwrap();
        assert_eq!(assigned.0.profile.id, profile.id);

        let (_, Json(queued_job)) = queue_scan_job(
            State(state.clone()),
            Path(machine_id.clone()),
            Json(QueueScanRequest {
                profile_id: profile.id.clone(),
                profile_version: profile.version,
            }),
        )
        .await
        .unwrap();
        assert_eq!(queued_job.status, "queued");
        let claimed = claim_scan_job(State(state.clone()), agent_headers.clone())
            .await
            .unwrap();
        assert_eq!(claimed.status(), StatusCode::OK);
        let first_lease: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(claimed.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let second_claim = claim_scan_job(State(state.clone()), agent_headers.clone())
            .await
            .unwrap();
        assert_eq!(second_claim.status(), StatusCode::NO_CONTENT);
        sqlx::query("UPDATE scan_jobs SET lease_expires_at_unix_seconds = 0 WHERE job_id = ?")
            .bind(first_lease["job_id"].as_str().unwrap())
            .execute(&database.pool)
            .await
            .unwrap();
        let reclaimed = claim_scan_job(State(state.clone()), agent_headers.clone())
            .await
            .unwrap();
        assert_eq!(reclaimed.status(), StatusCode::OK);
        let leased_job: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(reclaimed.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(leased_job["job_id"], queued_job.job_id);
        let attempts: i64 =
            sqlx::query_scalar("SELECT attempt_count FROM scan_jobs WHERE job_id = ?")
                .bind(leased_job["job_id"].as_str().unwrap())
                .fetch_one(&database.pool)
                .await
                .unwrap();
        assert_eq!(attempts, 2);

        let _ = agent_heartbeat(
            State(state.clone()),
            agent_headers.clone(),
            Json(AgentHeartbeatRequest {
                agent_version: "test-agent".to_string(),
                capabilities: vec!["typed-checks-v1".to_string()],
            }),
        )
        .await
        .unwrap();
        let encrypted_after_heartbeat: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT agent_token_delivery_ciphertext FROM pending_machines WHERE pending_machine_id = ?",
        )
        .bind(&enrollment.pending_machine_id)
        .fetch_one(&database.pool)
        .await
        .unwrap();
        assert!(encrypted_after_heartbeat.is_none());
        let (_, Json(report_response)) = submit_scan_job_report(
            State(state.clone()),
            Path(leased_job["job_id"].as_str().unwrap().to_string()),
            agent_headers,
            Json(report(&profile, test_now() as u64)),
        )
        .await
        .unwrap();
        assert_eq!(report_response.machine_id, machine_id);
        let run_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM check_runs WHERE machine_id = ?")
                .bind(&machine_id)
                .fetch_one(&database.pool)
                .await
                .unwrap();
        assert_eq!(run_count, 1);
        let job_status: String =
            sqlx::query_scalar("SELECT status FROM scan_jobs WHERE job_id = ?")
                .bind(leased_job["job_id"].as_str().unwrap())
                .fetch_one(&database.pool)
                .await
                .unwrap();
        assert_eq!(job_status, "completed");
        let latest = get_machine_latest(State(state.clone()), Path(machine_id.clone()))
            .await
            .unwrap();
        assert_eq!(latest.0.readiness, "ready");
        assert_eq!(latest.0.agent_version.as_deref(), Some("test-agent"));
        assert_eq!(latest.0.agent_capabilities, vec!["typed-checks-v1"]);
        let (_, Json(lab_jobs)) = queue_lab_scan_jobs(
            State(state.clone()),
            Path(lab.lab_id.clone()),
            Json(QueueScanRequest {
                profile_id: profile.id.clone(),
                profile_version: profile.version,
            }),
        )
        .await
        .unwrap();
        assert_eq!(lab_jobs.len(), 1);
        assert_eq!(lab_jobs[0].status, "queued");
        let event_actions: Vec<String> =
            sqlx::query_scalar("SELECT action FROM audit_events ORDER BY event_id")
                .fetch_all(&database.pool)
                .await
                .unwrap();
        assert!(event_actions.contains(&"enrollment_code.created".to_string()));
        assert!(event_actions.contains(&"agent_enrollment.requested".to_string()));
        assert!(event_actions.contains(&"agent_enrollment.approved".to_string()));
        let audit_details: Vec<String> =
            sqlx::query_scalar("SELECT details_json FROM audit_events")
                .fetch_all(&database.pool)
                .await
                .unwrap();
        let audit_text = audit_details.join(" ");
        for secret in [&code.code, &enrollment.polling_token, &agent_token] {
            assert!(!audit_text.contains(secret));
        }
        let code_list = list_enrollment_codes(State(state.clone())).await.unwrap();
        let pending_list = list_pending_machines(State(state.clone())).await.unwrap();
        assert!(!serde_json::to_string(&code_list.0)
            .unwrap()
            .contains(&code.code));
        assert!(!serde_json::to_string(&pending_list.0)
            .unwrap()
            .contains(&enrollment.polling_token));

        database.cleanup().await;
    }

    #[tokio::test]
    async fn revoked_and_expired_pairing_codes_cannot_be_consumed() {
        let database = TestDatabase::new().await;
        let state = database.state();
        let (_, Json(revocable)) = create_enrollment_code(
            State(state.clone()),
            Json(CreateEnrollmentCodeRequest {
                expires_in_seconds: 3600,
            }),
        )
        .await
        .unwrap();
        revoke_enrollment_code(State(state.clone()), Path(revocable.code_id.clone()))
            .await
            .unwrap();
        let inventory = |code: String| AgentEnrollmentRequest {
            code,
            hostname: "REJECTED-PC".to_string(),
            operating_system: "windows".to_string(),
            architecture: "x86_64".to_string(),
            logical_cpu_count: 4,
            total_memory_bytes: 8 * 1024 * 1024 * 1024,
        };
        assert!(
            submit_enrollment(State(state.clone()), Json(inventory(revocable.code)))
                .await
                .is_err()
        );

        let expired_code = "ab".repeat(16);
        sqlx::query("INSERT INTO enrollment_codes (code_id, code_hash, created_by, created_at_unix_seconds, expires_at_unix_seconds) VALUES ('expired', ?, 'admin', 1, 2)")
            .bind(Sha256::digest(expired_code.as_bytes()).to_vec())
            .execute(&database.pool)
            .await
            .unwrap();
        assert!(
            submit_enrollment(State(state), Json(inventory(expired_code)))
                .await
                .is_err()
        );
        let consumed: Option<i64> = sqlx::query_scalar(
            "SELECT consumed_at_unix_seconds FROM enrollment_codes WHERE code_id = 'expired'",
        )
        .fetch_one(&database.pool)
        .await
        .unwrap();
        assert!(consumed.is_none());

        database.cleanup().await;
    }

    #[tokio::test]
    async fn concurrent_enrollment_requests_consume_a_pairing_code_once() {
        let database = TestDatabase::new().await;
        let state = database.state();
        let (_, Json(code)) = create_enrollment_code(
            State(state.clone()),
            Json(CreateEnrollmentCodeRequest {
                expires_in_seconds: 3600,
            }),
        )
        .await
        .unwrap();
        let make_request = || AgentEnrollmentRequest {
            code: code.code.clone(),
            hostname: "CONCURRENT-PC".to_string(),
            operating_system: "windows".to_string(),
            architecture: "x86_64".to_string(),
            logical_cpu_count: 8,
            total_memory_bytes: 16 * 1024 * 1024 * 1024,
        };
        let (first, second) = tokio::join!(
            submit_enrollment(State(state.clone()), Json(make_request())),
            submit_enrollment(State(state.clone()), Json(make_request())),
        );
        assert_ne!(first.is_ok(), second.is_ok());
        let pending_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pending_machines")
            .fetch_one(&database.pool)
            .await
            .unwrap();
        assert_eq!(pending_count, 1);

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

static ENROLLMENT_ATTEMPTS: OnceLock<Mutex<HashMap<std::net::IpAddr, (i64, u32)>>> =
    OnceLock::new();

async fn limit_enrollment_attempts(request: Request, next: Next) -> Response {
    let remote = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(address)| address.ip());
    let Some(remote) = remote else {
        return (StatusCode::TOO_MANY_REQUESTS, "Enrollment unavailable.").into_response();
    };
    let now = now_unix_seconds().unwrap_or_default();
    let allowed = {
        let attempts = ENROLLMENT_ATTEMPTS.get_or_init(|| Mutex::new(HashMap::new()));
        let mut attempts = attempts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        attempts.retain(|_, (window, _)| now.saturating_sub(*window) < 60);
        let entry = attempts.entry(remote).or_insert((now, 0));
        if now.saturating_sub(entry.0) >= 60 {
            *entry = (now, 0);
        }
        if entry.1 >= 10 {
            false
        } else {
            entry.1 += 1;
            true
        }
    };
    if !allowed {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "Enrollment temporarily unavailable.",
        )
            .into_response();
    }
    next.run(request).await
}

async fn agent_request_timeout(request: Request, next: Next) -> Response {
    match tokio::time::timeout(std::time::Duration::from_secs(30), next.run(request)).await {
        Ok(response) => response,
        Err(_) => (StatusCode::REQUEST_TIMEOUT, "Agent request timed out.").into_response(),
    }
}

// ==================================================
// API ERROR
// ==================================================

#[derive(Debug)]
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
    agent_version: Option<String>,
    agent_capabilities_json: Option<String>,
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
        agent_version: record.agent_version,
        agent_capabilities: record
            .agent_capabilities_json
            .as_deref()
            .and_then(|json| serde_json::from_str(json).ok())
            .unwrap_or_default(),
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
            agent_version: None,
            agent_capabilities_json: None,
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

#[cfg(test)]
mod listener_boundary_tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use tower::ServiceExt;

    #[tokio::test]
    async fn agent_and_admin_routers_do_not_mount_each_others_routes() {
        let path =
            std::env::temp_dir().join(format!("benchcheck-router-boundary-{}.db", Uuid::new_v4()));
        let pool = db::connect_and_initialize(&path).await.unwrap();
        let state = AppState { pool };
        let admin = build_admin_app(state.clone());
        let agent = build_agent_app(state.clone());

        let agent_to_admin = agent
            .oneshot(
                Request::builder()
                    .uri("/api/v1/overview")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(agent_to_admin.status(), StatusCode::NOT_FOUND);

        let mut request = Request::builder()
            .uri("/api/v1/agents/profile")
            .header("host", "localhost")
            .header("x-benchcheck-request", "1")
            .body(Body::empty())
            .unwrap();
        request.extensions_mut().insert(ConnectInfo(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            50_000,
        )));
        let admin_to_agent = admin.oneshot(request).await.unwrap();
        assert_eq!(admin_to_agent.status(), StatusCode::NOT_FOUND);

        state.pool.close().await;
        let _ = std::fs::remove_file(path);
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
            archived_at_unix_seconds: None,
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
        SELECT lab_id, name, created_at_unix_seconds, archived_at_unix_seconds
        FROM labs
        ORDER BY name
        "#,
    )
    .fetch_all(&state.pool)
    .await
    .map_err(database_error)?;

    Ok(Json(labs))
}

async fn update_lab(
    State(state): State<AppState>,
    Path(lab_id): Path<String>,
    Json(request): Json<UpdateLabRequest>,
) -> Result<Json<LabResponse>, ApiError> {
    let name = validate_lab_name(&request.name)
        .map_err(|message| ApiError(StatusCode::BAD_REQUEST, message.to_string()))?;
    let mut transaction = state.pool.begin().await.map_err(database_error)?;
    let current = sqlx::query_as::<_, LabResponse>("SELECT lab_id, name, created_at_unix_seconds, archived_at_unix_seconds FROM labs WHERE lab_id = ?")
        .bind(&lab_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(database_error)?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "Laboratory not found.".to_string()))?;
    if current.archived_at_unix_seconds.is_some() {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "Archived laboratories cannot be edited.".to_string(),
        ));
    }
    let updated = sqlx::query("UPDATE labs SET name = ? WHERE lab_id = ? AND archived_at_unix_seconds IS NULL")
        .bind(&name)
        .bind(&lab_id)
        .execute(&mut *transaction)
        .await
        .map_err(|error| {
            if matches!(&error, sqlx::Error::Database(database_error) if database_error.is_unique_violation()) {
                ApiError(StatusCode::CONFLICT, "A laboratory with this name already exists.".to_string())
            } else {
                database_error(error)
            }
        })?;
    if updated.rows_affected() == 1 && current.name != name {
        audit::record_event(
            &mut transaction,
            audit::LOCAL_ADMIN_ACTOR,
            "lab.renamed",
            &serde_json::json!({ "lab_id": &lab_id, "previous_name": current.name, "name": &name }),
        )
        .await
        .map_err(audit_error)?;
    }
    transaction.commit().await.map_err(database_error)?;
    Ok(Json(LabResponse {
        lab_id,
        name,
        created_at_unix_seconds: current.created_at_unix_seconds,
        archived_at_unix_seconds: None,
    }))
}

async fn archive_lab(
    State(state): State<AppState>,
    Path(lab_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let timestamp = now_unix_seconds()?;
    let mut transaction = state.pool.begin().await.map_err(database_error)?;
    let changed = sqlx::query("UPDATE labs SET archived_at_unix_seconds = ? WHERE lab_id = ? AND archived_at_unix_seconds IS NULL")
        .bind(timestamp)
        .bind(&lab_id)
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?
        .rows_affected();
    if changed == 0 {
        let exists: i64 = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM labs WHERE lab_id = ?)")
            .bind(&lab_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(database_error)?;
        if exists == 0 {
            return Err(ApiError(
                StatusCode::NOT_FOUND,
                "Laboratory not found.".to_string(),
            ));
        }
        transaction.commit().await.map_err(database_error)?;
        return Ok(StatusCode::NO_CONTENT);
    }
    sqlx::query("UPDATE scan_jobs SET status = 'cancelled', lease_expires_at_unix_seconds = NULL, completed_at_unix_seconds = ? WHERE machine_id IN (SELECT machine_id FROM machines WHERE lab_id = ?) AND status IN ('queued', 'leased')")
        .bind(timestamp)
        .bind(&lab_id)
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?;
    audit::record_event(
        &mut transaction,
        audit::LOCAL_ADMIN_ACTOR,
        "lab.archived",
        &serde_json::json!({ "lab_id": &lab_id }),
    )
    .await
    .map_err(audit_error)?;
    transaction.commit().await.map_err(database_error)?;
    Ok(StatusCode::NO_CONTENT)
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
        let exists: i64 = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM labs WHERE lab_id = ? AND archived_at_unix_seconds IS NULL)")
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
            decommissioned_at_unix_seconds: None,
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
            first_seen_unix_seconds, last_seen_unix_seconds,
            decommissioned_at_unix_seconds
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
            first_seen_unix_seconds, last_seen_unix_seconds,
            decommissioned_at_unix_seconds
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
        if profile.version == 1 {
            "profile.created"
        } else {
            "profile.version_created"
        },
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

async fn get_profile_version(
    State(state): State<AppState>,
    Path((profile_id, version)): Path<(String, u32)>,
) -> Result<Json<Profile>, ApiError> {
    let definition: Option<String> = sqlx::query_scalar(
        "SELECT definition_json FROM profiles WHERE profile_id = ? AND version = ?",
    )
    .bind(profile_id)
    .bind(i64::from(version))
    .fetch_optional(&state.pool)
    .await
    .map_err(database_error)?;
    let definition = definition.ok_or_else(|| {
        ApiError(
            StatusCode::NOT_FOUND,
            "Profile version not found.".to_string(),
        )
    })?;
    serde_json::from_str(&definition).map(Json).map_err(|_| {
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Profile definition could not be read.".to_string(),
        )
    })
}

async fn create_profile_version(
    State(state): State<AppState>,
    Path(profile_id): Path<String>,
    Json(profile): Json<Profile>,
) -> Result<(StatusCode, Json<ProfileSummary>), ApiError> {
    if profile.id != profile_id {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "Profile ID does not match the requested profile.".to_string(),
        ));
    }
    let latest: Option<i64> =
        sqlx::query_scalar("SELECT MAX(version) FROM profiles WHERE profile_id = ?")
            .bind(&profile_id)
            .fetch_one(&state.pool)
            .await
            .map_err(database_error)?;
    let expected = latest
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "Profile not found.".to_string()))?
        .checked_add(1)
        .ok_or_else(|| {
            ApiError(
                StatusCode::CONFLICT,
                "Profile version limit reached.".to_string(),
            )
        })?;
    if i64::from(profile.version) != expected {
        return Err(ApiError(
            StatusCode::CONFLICT,
            format!("The next profile version must be {expected}."),
        ));
    }
    create_profile(State(state), Json(profile)).await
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
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM machines WHERE machine_id = ? AND decommissioned_at_unix_seconds IS NULL)")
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

async fn revoke_machine_credentials(
    State(state): State<AppState>,
    Path(machine_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let timestamp = now_unix_seconds()?;
    let mut transaction = state.pool.begin().await.map_err(database_error)?;
    let exists: i64 =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM machines WHERE machine_id = ?)")
            .bind(&machine_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(database_error)?;
    if exists == 0 {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "Machine not found.".to_string(),
        ));
    }
    let revoked = sqlx::query("UPDATE agent_credentials SET revoked_at_unix_seconds = ? WHERE machine_id = ? AND revoked_at_unix_seconds IS NULL")
        .bind(timestamp)
        .bind(&machine_id)
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?
        .rows_affected();
    if revoked > 0 {
        audit::record_event(
            &mut transaction,
            audit::LOCAL_ADMIN_ACTOR,
            "agent_credential.revoked",
            &serde_json::json!({ "machine_id": &machine_id, "credential_count": revoked }),
        )
        .await
        .map_err(audit_error)?;
    }
    transaction.commit().await.map_err(database_error)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn decommission_machine(
    State(state): State<AppState>,
    Path(machine_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let timestamp = now_unix_seconds()?;
    let mut transaction = state.pool.begin().await.map_err(database_error)?;
    let updated = sqlx::query("UPDATE machines SET decommissioned_at_unix_seconds = ? WHERE machine_id = ? AND decommissioned_at_unix_seconds IS NULL")
        .bind(timestamp)
        .bind(&machine_id)
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?
        .rows_affected();
    if updated == 0 {
        let exists: i64 =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM machines WHERE machine_id = ?)")
                .bind(&machine_id)
                .fetch_one(&mut *transaction)
                .await
                .map_err(database_error)?;
        if exists == 0 {
            return Err(ApiError(
                StatusCode::NOT_FOUND,
                "Machine not found.".to_string(),
            ));
        }
        transaction.commit().await.map_err(database_error)?;
        return Ok(StatusCode::NO_CONTENT);
    }
    sqlx::query("UPDATE agent_credentials SET revoked_at_unix_seconds = ? WHERE machine_id = ? AND revoked_at_unix_seconds IS NULL")
        .bind(timestamp)
        .bind(&machine_id)
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?;
    sqlx::query("UPDATE scan_jobs SET status = 'cancelled', lease_expires_at_unix_seconds = NULL, completed_at_unix_seconds = ? WHERE machine_id = ? AND status IN ('queued', 'leased')")
        .bind(timestamp)
        .bind(&machine_id)
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?;
    audit::record_event(
        &mut transaction,
        audit::LOCAL_ADMIN_ACTOR,
        "machine.decommissioned",
        &serde_json::json!({ "machine_id": &machine_id }),
    )
    .await
    .map_err(audit_error)?;
    transaction.commit().await.map_err(database_error)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn create_enrollment_code(
    State(state): State<AppState>,
    Json(request): Json<CreateEnrollmentCodeRequest>,
) -> Result<(StatusCode, Json<EnrollmentCodeCreatedResponse>), ApiError> {
    if !(60..=86_400).contains(&request.expires_in_seconds) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "Enrollment code expiry must be between 60 seconds and 24 hours.".to_string(),
        ));
    }
    let created_at = now_unix_seconds()?;
    let expires_at = created_at
        .checked_add(i64::from(request.expires_in_seconds))
        .ok_or_else(|| ApiError(StatusCode::BAD_REQUEST, "Invalid expiry.".to_string()))?;
    let code = generate_enrollment_code().map_err(|_| {
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Enrollment code generation failed.".to_string(),
        )
    })?;
    let code_id = Uuid::new_v4().to_string();
    let code_hash = Sha256::digest(code.as_bytes()).to_vec();
    let mut transaction = state.pool.begin().await.map_err(database_error)?;
    sqlx::query(
        "INSERT INTO enrollment_codes (code_id, code_hash, created_by, created_at_unix_seconds, expires_at_unix_seconds) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&code_id)
    .bind(code_hash)
    .bind(audit::LOCAL_ADMIN_ACTOR)
    .bind(created_at)
    .bind(expires_at)
    .execute(&mut *transaction)
    .await
    .map_err(database_error)?;
    audit::record_event(
        &mut transaction,
        audit::LOCAL_ADMIN_ACTOR,
        "enrollment_code.created",
        &serde_json::json!({ "code_id": &code_id, "expires_at_unix_seconds": expires_at }),
    )
    .await
    .map_err(audit_error)?;
    transaction.commit().await.map_err(database_error)?;

    Ok((
        StatusCode::CREATED,
        Json(EnrollmentCodeCreatedResponse {
            code_id,
            code,
            created_at_unix_seconds: created_at,
            expires_at_unix_seconds: expires_at,
            message: "Copy this code now. It is shown only once.".to_string(),
        }),
    ))
}

async fn list_enrollment_codes(
    State(state): State<AppState>,
) -> Result<Json<Vec<EnrollmentCodeSummary>>, ApiError> {
    let codes = sqlx::query_as::<_, EnrollmentCodeSummary>(
        "SELECT code_id, created_by, created_at_unix_seconds, expires_at_unix_seconds, consumed_at_unix_seconds, revoked_at_unix_seconds FROM enrollment_codes ORDER BY created_at_unix_seconds DESC",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(database_error)?;
    Ok(Json(codes))
}

async fn revoke_enrollment_code(
    State(state): State<AppState>,
    Path(code_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let timestamp = now_unix_seconds()?;
    let mut transaction = state.pool.begin().await.map_err(database_error)?;
    let result = sqlx::query(
        "UPDATE enrollment_codes SET revoked_at_unix_seconds = ? WHERE code_id = ? AND revoked_at_unix_seconds IS NULL AND consumed_at_unix_seconds IS NULL",
    )
    .bind(timestamp)
    .bind(&code_id)
    .execute(&mut *transaction)
    .await
    .map_err(database_error)?;
    if result.rows_affected() != 1 {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "Enrollment code is unavailable for revocation.".to_string(),
        ));
    }
    audit::record_event(
        &mut transaction,
        audit::LOCAL_ADMIN_ACTOR,
        "enrollment_code.revoked",
        &serde_json::json!({ "code_id": &code_id }),
    )
    .await
    .map_err(audit_error)?;
    transaction.commit().await.map_err(database_error)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn submit_enrollment(
    State(state): State<AppState>,
    Json(request): Json<AgentEnrollmentRequest>,
) -> Result<(StatusCode, Json<AgentEnrollmentCreatedResponse>), ApiError> {
    let invalid_code = || {
        ApiError(
            StatusCode::UNAUTHORIZED,
            "Enrollment request could not be accepted.".to_string(),
        )
    };
    if request.code.len() != 32 || !request.code.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid_code());
    }
    let inventory = RegisterMachineRequest {
        lab_id: None,
        hostname: request.hostname.clone(),
        operating_system: request.operating_system.clone(),
        architecture: request.architecture.clone(),
        logical_cpu_count: request.logical_cpu_count,
        total_memory_bytes: request.total_memory_bytes,
    };
    validate_machine_request(&inventory).map_err(|_| {
        ApiError(
            StatusCode::BAD_REQUEST,
            "Invalid machine inventory.".to_string(),
        )
    })?;

    let timestamp = now_unix_seconds()?;
    let normalized_code = request.code.to_ascii_lowercase();
    let code_hash = Sha256::digest(normalized_code.as_bytes()).to_vec();
    let pending_machine_id = Uuid::new_v4().to_string();
    let polling_token = generate_polling_token().map_err(|_| {
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Enrollment request could not be accepted.".to_string(),
        )
    })?;
    let polling_hash = Sha256::digest(polling_token.as_bytes()).to_vec();

    let mut transaction = state.pool.begin().await.map_err(database_error)?;
    let consumed = sqlx::query(
        "UPDATE enrollment_codes SET consumed_at_unix_seconds = ? WHERE code_hash = ? AND consumed_at_unix_seconds IS NULL AND revoked_at_unix_seconds IS NULL AND expires_at_unix_seconds > ?",
    )
    .bind(timestamp)
    .bind(&code_hash)
    .bind(timestamp)
    .execute(&mut *transaction)
    .await
    .map_err(database_error)?;
    if consumed.rows_affected() != 1 {
        return Err(invalid_code());
    }
    let (code_id, code_expires_at): (String, i64) = sqlx::query_as(
        "SELECT code_id, expires_at_unix_seconds FROM enrollment_codes WHERE code_hash = ?",
    )
    .bind(&code_hash)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database_error)?;
    let pending_expiry = code_expires_at.min(timestamp.saturating_add(3600));
    sqlx::query(
        "INSERT INTO pending_machines (pending_machine_id, enrollment_code_id, request_token_hash, hostname, operating_system, architecture, logical_cpu_count, total_memory_bytes, status, requested_at_unix_seconds, expires_at_unix_seconds) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)",
    )
    .bind(&pending_machine_id)
    .bind(&code_id)
    .bind(polling_hash)
    .bind(&request.hostname)
    .bind(&request.operating_system)
    .bind(&request.architecture)
    .bind(i64::from(request.logical_cpu_count))
    .bind(i64::try_from(request.total_memory_bytes).map_err(|_| invalid_code())?)
    .bind(timestamp)
    .bind(pending_expiry)
    .execute(&mut *transaction)
    .await
    .map_err(database_error)?;
    audit::record_event(
        &mut transaction,
        "agent-enrollment",
        "agent_enrollment.requested",
        &serde_json::json!({
            "pending_machine_id": &pending_machine_id,
            "hostname": &request.hostname,
            "operating_system": &request.operating_system,
            "architecture": &request.architecture,
        }),
    )
    .await
    .map_err(audit_error)?;
    transaction.commit().await.map_err(database_error)?;

    Ok((
        StatusCode::CREATED,
        Json(AgentEnrollmentCreatedResponse {
            pending_machine_id,
            polling_token,
            expires_at_unix_seconds: pending_expiry,
        }),
    ))
}

async fn list_pending_machines(
    State(state): State<AppState>,
) -> Result<Json<Vec<PendingMachineResponse>>, ApiError> {
    let now = now_unix_seconds()?;
    let records = sqlx::query_as::<_, PendingMachineResponse>(
        "SELECT pending_machine_id, hostname, operating_system, architecture, logical_cpu_count, total_memory_bytes, CASE WHEN status = 'pending' AND expires_at_unix_seconds <= ? THEN 'expired' ELSE status END AS status, requested_at_unix_seconds, expires_at_unix_seconds, reviewed_at_unix_seconds, reviewed_by, assigned_lab_id, machine_id FROM pending_machines ORDER BY requested_at_unix_seconds DESC",
    )
    .bind(now)
    .fetch_all(&state.pool)
    .await
    .map_err(database_error)?;
    Ok(Json(records))
}

async fn approve_pending_machine(
    State(state): State<AppState>,
    Path(pending_id): Path<String>,
    Json(request): Json<ApproveEnrollmentRequest>,
) -> Result<(StatusCode, Json<EnrollmentDecisionResponse>), ApiError> {
    let timestamp = now_unix_seconds()?;
    let machine_id = Uuid::new_v4().to_string();
    let credential_id = Uuid::new_v4().to_string();
    let token = generate_agent_token().map_err(|_| {
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Credential generation failed.".to_string(),
        )
    })?;
    let token_hash = Sha256::digest(token.as_bytes()).to_vec();
    let token_ciphertext = local_secret::protect(token.as_bytes()).map_err(|_| {
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Credential protection failed; approval was not completed.".to_string(),
        )
    })?;
    let mut transaction = state.pool.begin().await.map_err(database_error)?;
    let pending: Option<(String, String, String, i64, i64, i64)> = sqlx::query_as(
        "SELECT hostname, operating_system, architecture, logical_cpu_count, total_memory_bytes, requested_at_unix_seconds FROM pending_machines WHERE pending_machine_id = ? AND status = 'pending' AND expires_at_unix_seconds > ?",
    )
    .bind(&pending_id)
    .bind(timestamp)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database_error)?;
    let Some((hostname, operating_system, architecture, cpus, memory, requested_at)) = pending
    else {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "Enrollment request is unavailable.".to_string(),
        ));
    };
    let lab_exists: i64 = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM labs WHERE lab_id = ? AND archived_at_unix_seconds IS NULL)",
    )
    .bind(&request.assigned_lab_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database_error)?;
    if lab_exists == 0 {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "Laboratory not found.".to_string(),
        ));
    }
    sqlx::query(
        "INSERT INTO machines (machine_id, lab_id, hostname, operating_system, architecture, logical_cpu_count, total_memory_bytes, first_seen_unix_seconds, last_seen_unix_seconds, last_agent_seen_unix_seconds) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&machine_id)
    .bind(&request.assigned_lab_id)
    .bind(hostname)
    .bind(operating_system)
    .bind(architecture)
    .bind(cpus)
    .bind(memory)
    .bind(timestamp)
    .bind(timestamp)
    .bind(requested_at)
    .execute(&mut *transaction)
    .await
    .map_err(database_error)?;
    sqlx::query(
        "INSERT INTO agent_credentials (credential_id, machine_id, token_hash, created_at_unix_seconds) VALUES (?, ?, ?, ?)",
    )
    .bind(&credential_id)
    .bind(&machine_id)
    .bind(token_hash)
    .bind(timestamp)
    .execute(&mut *transaction)
    .await
    .map_err(database_error)?;
    let updated = sqlx::query(
        "UPDATE pending_machines SET status = 'approved', reviewed_at_unix_seconds = ?, reviewed_by = ?, assigned_lab_id = ?, machine_id = ?, agent_token_delivery_ciphertext = ? WHERE pending_machine_id = ? AND status = 'pending' AND expires_at_unix_seconds > ?",
    )
    .bind(timestamp)
    .bind(audit::LOCAL_ADMIN_ACTOR)
    .bind(&request.assigned_lab_id)
    .bind(&machine_id)
    .bind(token_ciphertext)
    .bind(&pending_id)
    .bind(timestamp)
    .execute(&mut *transaction)
    .await
    .map_err(database_error)?;
    if updated.rows_affected() != 1 {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "Enrollment request is unavailable.".to_string(),
        ));
    }
    audit::record_event(
        &mut transaction,
        audit::LOCAL_ADMIN_ACTOR,
        "agent_enrollment.approved",
        &serde_json::json!({ "pending_machine_id": &pending_id, "machine_id": &machine_id, "lab_id": &request.assigned_lab_id }),
    )
    .await
    .map_err(audit_error)?;
    audit::record_event(
        &mut transaction,
        audit::LOCAL_ADMIN_ACTOR,
        "agent_credential.issued",
        &serde_json::json!({ "credential_id": &credential_id, "machine_id": &machine_id, "source": "enrollment" }),
    )
    .await
    .map_err(audit_error)?;
    transaction.commit().await.map_err(database_error)?;
    Ok((
        StatusCode::OK,
        Json(EnrollmentDecisionResponse {
            pending_machine_id: pending_id,
            status: "approved".to_string(),
            machine_id: Some(machine_id),
            message: "Approval recorded. The Agent will receive its credential when it polls."
                .to_string(),
        }),
    ))
}

async fn reject_pending_machine(
    State(state): State<AppState>,
    Path(pending_id): Path<String>,
) -> Result<Json<EnrollmentDecisionResponse>, ApiError> {
    let timestamp = now_unix_seconds()?;
    let mut transaction = state.pool.begin().await.map_err(database_error)?;
    let result = sqlx::query(
        "UPDATE pending_machines SET status = 'rejected', reviewed_at_unix_seconds = ?, reviewed_by = ? WHERE pending_machine_id = ? AND status = 'pending' AND expires_at_unix_seconds > ?",
    )
    .bind(timestamp)
    .bind(audit::LOCAL_ADMIN_ACTOR)
    .bind(&pending_id)
    .bind(timestamp)
    .execute(&mut *transaction)
    .await
    .map_err(database_error)?;
    if result.rows_affected() != 1 {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "Enrollment request is unavailable.".to_string(),
        ));
    }
    audit::record_event(
        &mut transaction,
        audit::LOCAL_ADMIN_ACTOR,
        "agent_enrollment.rejected",
        &serde_json::json!({ "pending_machine_id": &pending_id }),
    )
    .await
    .map_err(audit_error)?;
    transaction.commit().await.map_err(database_error)?;
    Ok(Json(EnrollmentDecisionResponse {
        pending_machine_id: pending_id,
        status: "rejected".to_string(),
        machine_id: None,
        message: "Enrollment rejected.".to_string(),
    }))
}

type EnrollmentPollState = (String, i64, Option<String>, Option<Vec<u8>>);

async fn poll_enrollment(
    State(state): State<AppState>,
    Path(pending_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<EnrollmentPollResponse>, ApiError> {
    let token = bearer_token(&headers).ok_or_else(|| {
        ApiError(
            StatusCode::UNAUTHORIZED,
            "Invalid enrollment token.".to_string(),
        )
    })?;
    if token.len() != 64 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "Invalid enrollment token.".to_string(),
        ));
    }
    let request_hash = Sha256::digest(token.as_bytes()).to_vec();
    let timestamp = now_unix_seconds()?;
    let pending: Option<EnrollmentPollState> = sqlx::query_as(
        "SELECT status, expires_at_unix_seconds, machine_id, agent_token_delivery_ciphertext FROM pending_machines WHERE pending_machine_id = ? AND request_token_hash = ?",
    )
    .bind(&pending_id)
    .bind(request_hash)
    .fetch_optional(&state.pool)
    .await
    .map_err(database_error)?;
    let Some((mut status, expires_at, machine_id, token_ciphertext)) = pending else {
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "Invalid enrollment token.".to_string(),
        ));
    };
    if status == "pending" && expires_at <= timestamp {
        status = "expired".to_string();
    } else if status == "pending" {
        sqlx::query("UPDATE pending_machines SET last_polled_at_unix_seconds = ? WHERE pending_machine_id = ? AND status = 'pending' AND expires_at_unix_seconds > ?")
            .bind(timestamp)
            .bind(&pending_id)
            .bind(timestamp)
            .execute(&state.pool)
            .await
            .map_err(database_error)?;
    }
    let agent_token = if status == "approved" {
        token_ciphertext
            .as_deref()
            .and_then(|ciphertext| local_secret::unprotect(ciphertext).ok())
            .and_then(|token| String::from_utf8(token).ok())
    } else {
        None
    };
    if status == "approved" && agent_token.is_none() {
        return Err(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "Credential delivery is temporarily unavailable; contact the administrator."
                .to_string(),
        ));
    }
    Ok(Json(EnrollmentPollResponse {
        status: status.clone(),
        machine_id,
        agent_token,
        message: if status == "pending" {
            "Approval is pending."
        } else if status == "approved" {
            "Enrollment approved."
        } else {
            "Enrollment is no longer active."
        }
        .to_string(),
    }))
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
}

async fn agent_heartbeat(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<AgentHeartbeatRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let machine_id = authenticate_agent(&state.pool, &headers).await?;
    if request.agent_version.is_empty()
        || request.agent_version.len() > 64
        || request.capabilities.len() > 64
        || request
            .capabilities
            .iter()
            .any(|value| value.is_empty() || value.len() > 64)
    {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "Invalid Agent metadata.".to_string(),
        ));
    }
    let timestamp = now_unix_seconds()?;
    let capabilities = serde_json::to_string(&request.capabilities).map_err(|_| {
        ApiError(
            StatusCode::BAD_REQUEST,
            "Invalid Agent metadata.".to_string(),
        )
    })?;
    let mut transaction = state.pool.begin().await.map_err(database_error)?;
    sqlx::query("UPDATE machines SET last_seen_unix_seconds = MAX(last_seen_unix_seconds, ?), last_agent_seen_unix_seconds = ?, agent_version = ?, agent_capabilities_json = ? WHERE machine_id = ?")
        .bind(timestamp)
        .bind(timestamp)
        .bind(request.agent_version)
        .bind(capabilities)
        .bind(&machine_id)
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?;
    sqlx::query("UPDATE pending_machines SET agent_token_delivery_ciphertext = NULL WHERE machine_id = ? AND status = 'approved'")
        .bind(&machine_id)
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?;
    transaction.commit().await.map_err(database_error)?;
    Ok(Json(
        serde_json::json!({ "machine_id": machine_id, "last_agent_seen_unix_seconds": timestamp }),
    ))
}

async fn assigned_agent_profile(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AssignedProfileResponse>, ApiError> {
    let machine_id = authenticate_agent(&state.pool, &headers).await?;
    let definition: Option<String> = sqlx::query_scalar(
        "SELECT p.definition_json FROM machines m JOIN lab_profiles lp ON lp.lab_id = m.lab_id JOIN profiles p ON p.profile_id = lp.profile_id AND p.version = lp.profile_version WHERE m.machine_id = ? AND m.decommissioned_at_unix_seconds IS NULL",
    )
    .bind(machine_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(database_error)?;
    let definition = definition.ok_or_else(|| {
        ApiError(
            StatusCode::NOT_FOUND,
            "No diagnostic profile is assigned.".to_string(),
        )
    })?;
    let profile = serde_json::from_str(&definition).map_err(|_| {
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Assigned profile could not be read.".to_string(),
        )
    })?;
    Ok(Json(AssignedProfileResponse { profile }))
}

async fn assign_lab_profile(
    State(state): State<AppState>,
    Path(lab_id): Path<String>,
    Json(request): Json<AssignProfileRequest>,
) -> Result<StatusCode, ApiError> {
    let timestamp = now_unix_seconds()?;
    let mut transaction = state.pool.begin().await.map_err(database_error)?;
    let exists: i64 = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM profiles WHERE profile_id = ? AND version = ?) AND EXISTS(SELECT 1 FROM labs WHERE lab_id = ? AND archived_at_unix_seconds IS NULL)",
    )
    .bind(&request.profile_id)
    .bind(i64::from(request.version))
    .bind(&lab_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database_error)?;
    if exists == 0 {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "Profile version not found.".to_string(),
        ));
    }
    let result = sqlx::query("INSERT INTO lab_profiles (lab_id, profile_id, profile_version, assigned_at_unix_seconds) VALUES (?, ?, ?, ?) ON CONFLICT(lab_id) DO UPDATE SET profile_id = excluded.profile_id, profile_version = excluded.profile_version, assigned_at_unix_seconds = excluded.assigned_at_unix_seconds")
        .bind(&lab_id)
        .bind(&request.profile_id)
        .bind(i64::from(request.version))
        .bind(timestamp)
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?;
    if result.rows_affected() == 0 {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "Laboratory not found.".to_string(),
        ));
    }
    audit::record_event(&mut transaction, audit::LOCAL_ADMIN_ACTOR, "lab.profile_assigned", &serde_json::json!({ "lab_id": &lab_id, "profile_id": &request.profile_id, "version": request.version })).await.map_err(audit_error)?;
    transaction.commit().await.map_err(database_error)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn queue_scan_job(
    State(state): State<AppState>,
    Path(machine_id): Path<String>,
    Json(request): Json<QueueScanRequest>,
) -> Result<(StatusCode, Json<ScanJobSummary>), ApiError> {
    let timestamp = now_unix_seconds()?;
    let mut transaction = state.pool.begin().await.map_err(database_error)?;
    let valid: i64 = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM machines m WHERE m.machine_id = ? AND m.decommissioned_at_unix_seconds IS NULL AND (m.lab_id IS NULL OR EXISTS(SELECT 1 FROM labs l WHERE l.lab_id = m.lab_id AND l.archived_at_unix_seconds IS NULL))) AND EXISTS(SELECT 1 FROM profiles WHERE profile_id = ? AND version = ?)",
    )
    .bind(&machine_id)
    .bind(&request.profile_id)
    .bind(i64::from(request.profile_version))
    .fetch_one(&mut *transaction)
    .await
    .map_err(database_error)?;
    if valid == 0 {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "Machine or profile version not found.".to_string(),
        ));
    }
    let job_id = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO scan_jobs (job_id, machine_id, profile_id, profile_version, status, created_at_unix_seconds) VALUES (?, ?, ?, ?, 'queued', ?)")
        .bind(&job_id)
        .bind(&machine_id)
        .bind(&request.profile_id)
        .bind(i64::from(request.profile_version))
        .bind(timestamp)
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?;
    audit::record_event(&mut transaction, audit::LOCAL_ADMIN_ACTOR, "scan_job.queued", &serde_json::json!({ "job_id": &job_id, "machine_id": &machine_id, "profile_id": &request.profile_id, "profile_version": request.profile_version })).await.map_err(audit_error)?;
    transaction.commit().await.map_err(database_error)?;
    let summary = sqlx::query_as::<_, ScanJobSummary>("SELECT job_id, machine_id, profile_id, profile_version, status, attempt_count, max_attempts, created_at_unix_seconds, lease_expires_at_unix_seconds, completed_at_unix_seconds, last_error FROM scan_jobs WHERE job_id = ?")
        .bind(job_id)
        .fetch_one(&state.pool)
        .await
        .map_err(database_error)?;
    Ok((StatusCode::CREATED, Json(summary)))
}

async fn queue_lab_scan_jobs(
    State(state): State<AppState>,
    Path(lab_id): Path<String>,
    Json(request): Json<QueueScanRequest>,
) -> Result<(StatusCode, Json<Vec<ScanJobSummary>>), ApiError> {
    let timestamp = now_unix_seconds()?;
    let mut transaction = state.pool.begin().await.map_err(database_error)?;
    let lab_exists: i64 = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM labs WHERE lab_id = ? AND archived_at_unix_seconds IS NULL)",
    )
    .bind(&lab_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database_error)?;
    let profile_exists: i64 = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM profiles WHERE profile_id = ? AND version = ?)",
    )
    .bind(&request.profile_id)
    .bind(i64::from(request.profile_version))
    .fetch_one(&mut *transaction)
    .await
    .map_err(database_error)?;
    if lab_exists == 0 || profile_exists == 0 {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "Laboratory or profile version not found.".to_string(),
        ));
    }
    let jobs = sqlx::query_as::<_, ScanJobSummary>("INSERT INTO scan_jobs (job_id, machine_id, profile_id, profile_version, status, created_at_unix_seconds) SELECT lower(hex(randomblob(16))), machine_id, ?, ?, 'queued', ? FROM machines WHERE lab_id = ? AND decommissioned_at_unix_seconds IS NULL RETURNING job_id, machine_id, profile_id, profile_version, status, attempt_count, max_attempts, created_at_unix_seconds, lease_expires_at_unix_seconds, completed_at_unix_seconds, last_error")
        .bind(&request.profile_id)
        .bind(i64::from(request.profile_version))
        .bind(timestamp)
        .bind(&lab_id)
        .fetch_all(&mut *transaction)
        .await
        .map_err(database_error)?;
    audit::record_event(&mut transaction, audit::LOCAL_ADMIN_ACTOR, "scan_jobs.lab_queued", &serde_json::json!({ "lab_id": &lab_id, "profile_id": &request.profile_id, "profile_version": request.profile_version, "machine_count": jobs.len() })).await.map_err(audit_error)?;
    transaction.commit().await.map_err(database_error)?;
    Ok((StatusCode::CREATED, Json(jobs)))
}

async fn list_scan_jobs(
    State(state): State<AppState>,
    Path(machine_id): Path<String>,
) -> Result<Json<Vec<ScanJobSummary>>, ApiError> {
    let jobs = sqlx::query_as::<_, ScanJobSummary>("SELECT job_id, machine_id, profile_id, profile_version, status, attempt_count, max_attempts, created_at_unix_seconds, lease_expires_at_unix_seconds, completed_at_unix_seconds, last_error FROM scan_jobs WHERE machine_id = ? ORDER BY created_at_unix_seconds DESC")
        .bind(machine_id)
        .fetch_all(&state.pool)
        .await
        .map_err(database_error)?;
    Ok(Json(jobs))
}

async fn cancel_scan_job(
    State(state): State<AppState>,
    Path(job_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let timestamp = now_unix_seconds()?;
    let mut transaction = state.pool.begin().await.map_err(database_error)?;
    let updated = sqlx::query("UPDATE scan_jobs SET status = 'cancelled', lease_expires_at_unix_seconds = NULL, completed_at_unix_seconds = ? WHERE job_id = ? AND status IN ('queued', 'leased')")
        .bind(timestamp)
        .bind(&job_id)
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?
        .rows_affected();
    if updated == 0 {
        let exists: i64 =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM scan_jobs WHERE job_id = ?)")
                .bind(&job_id)
                .fetch_one(&mut *transaction)
                .await
                .map_err(database_error)?;
        if exists == 0 {
            return Err(ApiError(
                StatusCode::NOT_FOUND,
                "Scan job not found.".to_string(),
            ));
        }
        let status: String = sqlx::query_scalar("SELECT status FROM scan_jobs WHERE job_id = ?")
            .bind(&job_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(database_error)?;
        if status == "cancelled" {
            transaction.commit().await.map_err(database_error)?;
            return Ok(StatusCode::NO_CONTENT);
        }
        return Err(ApiError(
            StatusCode::CONFLICT,
            "Only queued or leased scan jobs can be cancelled.".to_string(),
        ));
    }
    audit::record_event(
        &mut transaction,
        audit::LOCAL_ADMIN_ACTOR,
        "scan_job.cancelled",
        &serde_json::json!({ "job_id": &job_id }),
    )
    .await
    .map_err(audit_error)?;
    transaction.commit().await.map_err(database_error)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn claim_scan_job(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<axum::response::Response, ApiError> {
    let machine_id = authenticate_agent(&state.pool, &headers).await?;
    let timestamp = now_unix_seconds()?;
    let lease_expiry = timestamp.saturating_add(5 * 60);
    let mut transaction = state.pool.begin().await.map_err(database_error)?;
    sqlx::query("UPDATE scan_jobs SET status = 'failed', lease_expires_at_unix_seconds = NULL WHERE machine_id = ? AND status = 'leased' AND lease_expires_at_unix_seconds <= ? AND attempt_count >= max_attempts")
        .bind(&machine_id)
        .bind(timestamp)
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?;
    let job: Option<(String, String, i64)> = sqlx::query_as(
        "SELECT job_id, profile_id, profile_version FROM scan_jobs WHERE machine_id = ? AND attempt_count < max_attempts AND (status = 'queued' OR (status = 'leased' AND lease_expires_at_unix_seconds <= ?)) ORDER BY created_at_unix_seconds LIMIT 1",
    )
    .bind(&machine_id)
    .bind(timestamp)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(database_error)?;
    let Some((job_id, profile_id, profile_version)) = job else {
        transaction.commit().await.map_err(database_error)?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    };
    let claimed = sqlx::query("UPDATE scan_jobs SET status = 'leased', attempt_count = attempt_count + 1, lease_expires_at_unix_seconds = ? WHERE job_id = ? AND machine_id = ? AND attempt_count < max_attempts AND (status = 'queued' OR (status = 'leased' AND lease_expires_at_unix_seconds <= ?))")
        .bind(lease_expiry)
        .bind(&job_id)
        .bind(&machine_id)
        .bind(timestamp)
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?;
    if claimed.rows_affected() != 1 {
        transaction.rollback().await.map_err(database_error)?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let definition: String = sqlx::query_scalar(
        "SELECT definition_json FROM profiles WHERE profile_id = ? AND version = ?",
    )
    .bind(&profile_id)
    .bind(profile_version)
    .fetch_one(&mut *transaction)
    .await
    .map_err(database_error)?;
    let profile: Profile = serde_json::from_str(&definition).map_err(|_| {
        ApiError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Assigned profile could not be read.".to_string(),
        )
    })?;
    transaction.commit().await.map_err(database_error)?;
    Ok(Json(AgentScanJobResponse {
        job_id,
        lease_expires_at_unix_seconds: lease_expiry,
        profile,
    })
    .into_response())
}

async fn fail_scan_job(
    State(state): State<AppState>,
    Path(job_id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let machine_id = authenticate_agent(&state.pool, &headers).await?;
    let error = "Agent reported diagnostic job failure";
    let timestamp = now_unix_seconds()?;
    let updated = sqlx::query("UPDATE scan_jobs SET status = CASE WHEN attempt_count >= max_attempts THEN 'failed' ELSE 'queued' END, lease_expires_at_unix_seconds = NULL, last_error = ? WHERE job_id = ? AND machine_id = ? AND status = 'leased' AND lease_expires_at_unix_seconds > ?")
        .bind(error)
        .bind(job_id)
        .bind(machine_id)
        .bind(timestamp)
        .execute(&state.pool)
        .await
        .map_err(database_error)?;
    if updated.rows_affected() != 1 {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "Scan job lease is unavailable.".to_string(),
        ));
    }
    Ok(StatusCode::NO_CONTENT)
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
        SELECT c.machine_id
        FROM agent_credentials c
        JOIN machines m ON m.machine_id = c.machine_id
        WHERE c.token_hash = ?
          AND c.revoked_at_unix_seconds IS NULL
          AND m.decommissioned_at_unix_seconds IS NULL
          AND (
              c.expires_at_unix_seconds IS NULL
              OR c.expires_at_unix_seconds > ?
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
    submit_report_inner(state, headers, report, None).await
}

async fn submit_scan_job_report(
    State(state): State<AppState>,
    Path(job_id): Path<String>,
    headers: HeaderMap,
    Json(report): Json<MachineReport>,
) -> Result<(StatusCode, Json<ReportAcceptedResponse>), ApiError> {
    submit_report_inner(state, headers, report, Some(job_id)).await
}

async fn submit_report_inner(
    state: AppState,
    headers: HeaderMap,
    report: MachineReport,
    job_id: Option<String>,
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

    if let Some(job_id) = job_id {
        let completed = sqlx::query(
            "UPDATE scan_jobs SET status = 'completed', completed_at_unix_seconds = ?, lease_expires_at_unix_seconds = NULL WHERE job_id = ? AND machine_id = ? AND profile_id = ? AND profile_version = ? AND status = 'leased' AND lease_expires_at_unix_seconds > ?",
        )
        .bind(timestamp)
        .bind(job_id)
        .bind(&machine_id)
        .bind(&report.profile_id)
        .bind(i64::from(report.profile_version))
        .bind(timestamp)
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?;
        if completed.rows_affected() != 1 {
            return Err(ApiError(
                StatusCode::CONFLICT,
                "Scan job lease is unavailable or does not match the report.".to_string(),
            ));
        }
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

fn csv_field(value: &str) -> String {
    let formula_sensitive = value
        .trim_start_matches([' ', '\t', '\r', '\n'])
        .starts_with(['=', '+', '-', '@']);
    let safe = if formula_sensitive {
        format!("'{}", value)
    } else {
        value.to_string()
    };
    format!("\"{}\"", safe.replace('"', "\"\""))
}

async fn export_reports_csv(
    State(state): State<AppState>,
    axum::extract::Query(query): axum::extract::Query<ReportExportQuery>,
) -> Result<Response, ApiError> {
    if query
        .from_unix_seconds
        .zip(query.to_unix_seconds)
        .is_some_and(|(from, to)| from > to)
    {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "Invalid report date range.".to_string(),
        ));
    }
    if query
        .readiness
        .as_deref()
        .is_some_and(|value| !matches!(value, "ready" | "needs_attention" | "blocked" | "unknown"))
    {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "Invalid readiness filter.".to_string(),
        ));
    }
    let records = sqlx::query_as::<_, ReportExportRecord>(
        r#"
        SELECT cr.run_id, cr.machine_id, m.hostname, l.name AS lab_name,
               cr.profile_id, cr.profile_version, p.name AS profile_name,
               cr.readiness, cr.generated_at_unix_seconds, cr.received_at_unix_seconds,
               c.check_id, c.check_name, c.required, c.status, c.expected, c.observed, c.message
        FROM check_runs cr
        JOIN machines m ON m.machine_id = cr.machine_id
        LEFT JOIN labs l ON l.lab_id = m.lab_id
        LEFT JOIN profiles p ON p.profile_id = cr.profile_id AND p.version = cr.profile_version
        LEFT JOIN check_results c ON c.run_id = cr.run_id
        WHERE (? IS NULL OR cr.generated_at_unix_seconds >= ?)
          AND (? IS NULL OR cr.generated_at_unix_seconds <= ?)
          AND (? IS NULL OR m.lab_id = ?)
          AND (? IS NULL OR cr.machine_id = ?)
          AND (? IS NULL OR cr.profile_id = ?)
          AND (? IS NULL OR cr.readiness = ?)
        ORDER BY cr.generated_at_unix_seconds DESC, cr.run_id, c.result_id
        LIMIT 50000
        "#,
    )
    .bind(query.from_unix_seconds)
    .bind(query.from_unix_seconds)
    .bind(query.to_unix_seconds)
    .bind(query.to_unix_seconds)
    .bind(&query.lab_id)
    .bind(&query.lab_id)
    .bind(&query.machine_id)
    .bind(&query.machine_id)
    .bind(&query.profile_id)
    .bind(&query.profile_id)
    .bind(&query.readiness)
    .bind(&query.readiness)
    .fetch_all(&state.pool)
    .await
    .map_err(database_error)?;

    let mut csv = String::from("run_id,machine_id,hostname,lab,profile_id,profile_version,profile_name,readiness,generated_at_unix_seconds,received_at_unix_seconds,check_id,check_name,required,status,expected,observed,message\r\n");
    for record in records {
        let values = [
            record.run_id,
            record.machine_id,
            record.hostname,
            record.lab_name.unwrap_or_default(),
            record.profile_id,
            record.profile_version.to_string(),
            record.profile_name.unwrap_or_default(),
            record.readiness,
            record.generated_at_unix_seconds.to_string(),
            record.received_at_unix_seconds.to_string(),
            record.check_id.unwrap_or_default(),
            record.check_name.unwrap_or_default(),
            record
                .required
                .map(|value| (value != 0).to_string())
                .unwrap_or_default(),
            record.status.unwrap_or_default(),
            record.expected.unwrap_or_default(),
            record.observed.unwrap_or_default(),
            record.message.unwrap_or_default(),
        ];
        csv.push_str(
            &values
                .iter()
                .map(|value| csv_field(value))
                .collect::<Vec<_>>()
                .join(","),
        );
        csv.push_str("\r\n");
    }
    let mut response = Response::new(axum::body::Body::from(csv));
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    response.headers_mut().insert(
        CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=benchcheck-reports.csv"),
    );
    Ok(response)
}

async fn report_trends(
    State(state): State<AppState>,
    axum::extract::Query(query): axum::extract::Query<ReportTrendQuery>,
) -> Result<Json<Vec<ReportTrendPoint>>, ApiError> {
    if query
        .from_unix_seconds
        .zip(query.to_unix_seconds)
        .is_some_and(|(from, to)| from > to)
    {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "Invalid report date range.".to_string(),
        ));
    }
    let rows = sqlx::query_as::<_, (String, String, i64)>(
        r#"
        SELECT strftime('%Y-%m-%d', cr.generated_at_unix_seconds, 'unixepoch') AS utc_day,
               cr.readiness, COUNT(*) AS report_count
        FROM check_runs cr
        JOIN machines m ON m.machine_id = cr.machine_id
        WHERE (? IS NULL OR cr.generated_at_unix_seconds >= ?)
          AND (? IS NULL OR cr.generated_at_unix_seconds <= ?)
          AND (? IS NULL OR m.lab_id = ?)
        GROUP BY utc_day, cr.readiness
        ORDER BY utc_day
        LIMIT 3660
        "#,
    )
    .bind(query.from_unix_seconds)
    .bind(query.from_unix_seconds)
    .bind(query.to_unix_seconds)
    .bind(query.to_unix_seconds)
    .bind(&query.lab_id)
    .bind(&query.lab_id)
    .fetch_all(&state.pool)
    .await
    .map_err(database_error)?;
    let mut points = BTreeMap::<String, ReportTrendPoint>::new();
    for (utc_day, readiness, report_count) in rows {
        let point = points
            .entry(utc_day.clone())
            .or_insert_with(|| ReportTrendPoint {
                utc_day,
                ready: 0,
                needs_attention: 0,
                blocked: 0,
                unknown: 0,
                total_reports: 0,
            });
        point.total_reports += report_count;
        match readiness.as_str() {
            "ready" => point.ready += report_count,
            "needs_attention" => point.needs_attention += report_count,
            "blocked" => point.blocked += report_count,
            "unknown" => point.unknown += report_count,
            _ => {}
        }
    }
    Ok(Json(points.into_values().collect()))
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
            m.agent_version,
            m.agent_capabilities_json,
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
            m.agent_version,
            m.agent_capabilities_json,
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

fn build_admin_app(state: AppState) -> Router {
    let admin_routes = Router::new()
        .route("/api/v1/overview", get(overview))
        .route("/api/v1/labs", get(list_labs).post(create_lab))
        .route("/api/v1/labs/{lab_id}", axum::routing::put(update_lab))
        .route(
            "/api/v1/labs/{lab_id}/archive",
            axum::routing::post(archive_lab),
        )
        .route(
            "/api/v1/machines",
            get(list_machines).post(register_machine),
        )
        .route("/api/v1/machines/{machine_id}", get(get_machine))
        .route(
            "/api/v1/machines/{machine_id}/credentials",
            axum::routing::post(issue_credential),
        )
        .route(
            "/api/v1/machines/{machine_id}/credentials/revoke",
            axum::routing::post(revoke_machine_credentials),
        )
        .route(
            "/api/v1/machines/{machine_id}/decommission",
            axum::routing::post(decommission_machine),
        )
        .route("/api/v1/profiles", get(list_profiles).post(create_profile))
        .route(
            "/api/v1/profiles/{profile_id}/{version}",
            get(get_profile_version),
        )
        .route(
            "/api/v1/profiles/{profile_id}/versions",
            axum::routing::post(create_profile_version),
        )
        .route("/api/v1/machines/{machine_id}/runs", get(list_machine_runs))
        .route(
            "/api/v1/machines/{machine_id}/latest",
            get(get_machine_latest),
        )
        .route("/api/v1/runs/{run_id}", get(get_run_detail))
        .route(
            "/api/v1/scan-jobs/{job_id}/cancel",
            axum::routing::post(cancel_scan_job),
        )
        .route("/api/v1/reports/export.csv", get(export_reports_csv))
        .route("/api/v1/reports/trends", get(report_trends))
        .route("/api/v1/labs/{lab_id}/readiness", get(lab_readiness))
        .route(
            "/api/v1/enrollment-codes",
            get(list_enrollment_codes).post(create_enrollment_code),
        )
        .route(
            "/api/v1/enrollment-codes/{code_id}",
            axum::routing::delete(revoke_enrollment_code),
        )
        .route("/api/v1/enrollments/pending", get(list_pending_machines))
        .route(
            "/api/v1/enrollments/pending/{pending_id}/approve",
            axum::routing::post(approve_pending_machine),
        )
        .route(
            "/api/v1/enrollments/pending/{pending_id}/reject",
            axum::routing::post(reject_pending_machine),
        )
        .route(
            "/api/v1/labs/{lab_id}/profile",
            axum::routing::put(assign_lab_profile),
        )
        .route(
            "/api/v1/labs/{lab_id}/scan-jobs",
            axum::routing::post(queue_lab_scan_jobs),
        )
        .route(
            "/api/v1/machines/{machine_id}/scan-jobs",
            get(list_scan_jobs).post(queue_scan_job),
        )
        .route_layer(axum::middleware::from_fn(local_access::require_local_admin));
    Router::new()
        .route("/health", get(health))
        .merge(admin_routes)
        .layer(axum::extract::DefaultBodyLimit::max(256 * 1024))
        .with_state(state)
        .fallback(dashboard_fallback)
}

async fn dashboard_fallback(uri: axum::http::Uri) -> Response {
    if uri.path().starts_with("/api/") {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(root) = std::env::var_os("BENCHCHECK_WEB_ROOT").map(PathBuf::from) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let requested = uri.path().trim_start_matches('/');
    let relative = if requested.is_empty() {
        PathBuf::from("index.html")
    } else {
        PathBuf::from(requested)
    };
    if relative
        .components()
        .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    let path = root.join(&relative);
    let (path, contents) = match tokio::fs::read(&path).await {
        Ok(contents) => (path, contents),
        Err(error)
            if error.kind() == std::io::ErrorKind::NotFound && relative.extension().is_none() =>
        {
            let index = root.join("index.html");
            match tokio::fs::read(&index).await {
                Ok(contents) => (index, contents),
                Err(_) => return StatusCode::NOT_FOUND.into_response(),
            }
        }
        Err(_) => return StatusCode::NOT_FOUND.into_response(),
    };
    let content_type = match path.extension().and_then(|extension| extension.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        _ => "application/octet-stream",
    };
    ([(CONTENT_TYPE, content_type)], contents).into_response()
}

fn build_agent_app(state: AppState) -> Router {
    let enrollment_route = Router::new()
        .route(
            "/api/v1/agents/enroll",
            axum::routing::post(submit_enrollment),
        )
        .route_layer(axum::middleware::from_fn(limit_enrollment_attempts));
    Router::new()
        .route("/health", get(health))
        .route(
            "/api/v1/agents/enrollments/{pending_id}",
            get(poll_enrollment),
        )
        .route(
            "/api/v1/agents/heartbeat",
            axum::routing::post(agent_heartbeat),
        )
        .route("/api/v1/agents/profile", get(assigned_agent_profile))
        .route("/api/v1/agents/jobs/next", get(claim_scan_job))
        .route(
            "/api/v1/agents/jobs/{job_id}/failed",
            axum::routing::post(fail_scan_job),
        )
        .route(
            "/api/v1/agents/jobs/{job_id}/report",
            axum::routing::post(submit_scan_job_report),
        )
        .route("/api/v1/agents/reports", axum::routing::post(submit_report))
        .merge(enrollment_route)
        .layer(axum::extract::DefaultBodyLimit::max(256 * 1024))
        .layer(axum::middleware::from_fn(agent_request_timeout))
        .with_state(state)
}

fn database_path_from(value: Option<std::ffi::OsString>) -> Result<PathBuf> {
    if let Some(path) = value {
        let path = PathBuf::from(path);
        if !path.is_absolute() {
            anyhow::bail!("BENCHCHECK_DATABASE_PATH must be an absolute path");
        }
        return Ok(path);
    }
    Ok(PathBuf::from("data").join("benchcheck.db"))
}

fn configured_database_path() -> Result<PathBuf> {
    database_path_from(std::env::var_os("BENCHCHECK_DATABASE_PATH"))
}

fn pem_blocks(input: &[u8], label: &str) -> Result<Vec<Vec<u8>>> {
    let text = std::str::from_utf8(input).context("TLS PEM file must be UTF-8")?;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut blocks = Vec::new();
    let mut inside = false;
    let mut encoded = String::new();
    for line in text.lines() {
        let line = line.trim();
        if line == begin {
            if inside {
                anyhow::bail!("TLS PEM file has a nested block");
            }
            inside = true;
            encoded.clear();
        } else if line == end && inside {
            let der = base64::engine::general_purpose::STANDARD
                .decode(&encoded)
                .context("TLS PEM block is not valid Base64")?;
            if der.is_empty() {
                anyhow::bail!("TLS PEM block is empty");
            }
            blocks.push(der);
            inside = false;
        } else if inside {
            encoded.push_str(line);
        }
    }
    if inside || blocks.is_empty() {
        anyhow::bail!("TLS PEM file is missing a complete {label} block");
    }
    Ok(blocks)
}

fn load_agent_tls_config(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) -> Result<std::sync::Arc<rustls::ServerConfig>> {
    let cert_pem =
        std::fs::read(cert_path).context("Could not read Agent TLS certificate chain")?;
    let key_pem = std::fs::read(key_path).context("Could not read Agent TLS private key")?;
    let certificates = pem_blocks(&cert_pem, "CERTIFICATE")?
        .into_iter()
        .map(rustls::pki_types::CertificateDer::from)
        .collect();
    let key_der = pem_blocks(&key_pem, "PRIVATE KEY")?
        .into_iter()
        .next()
        .context("TLS private key is missing")?;
    let private_key = rustls::pki_types::PrivateKeyDer::try_from(key_der)
        .map_err(|_| anyhow::anyhow!("TLS private key must use PKCS#8 PEM format"))?;
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certificates, private_key)
        .context("TLS certificate chain and private key do not match or are invalid")?;
    Ok(std::sync::Arc::new(config))
}

fn tls_paths_for_bind(
    address: SocketAddr,
    cert_path: Option<std::ffi::OsString>,
    key_path: Option<std::ffi::OsString>,
) -> Result<Option<(PathBuf, PathBuf)>> {
    match (cert_path, key_path) {
        (Some(cert), Some(key)) => Ok(Some((PathBuf::from(cert), PathBuf::from(key)))),
        (None, None) if address.ip().is_loopback() => Ok(None),
        (None, None) => anyhow::bail!("Non-loopback Agent binding requires BENCHCHECK_AGENT_TLS_CERT_PATH and BENCHCHECK_AGENT_TLS_KEY_PATH"),
        _ => anyhow::bail!("Both Agent TLS certificate and private-key paths must be configured together"),
    }
}

async fn serve_tls_agent(
    listener: tokio::net::TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    app: Router,
) -> std::io::Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let Ok(stream) = acceptor.accept(stream).await else {
                return;
            };
            let service = hyper::service::service_fn(move |mut request| {
                let app = app.clone();
                async move {
                    request.extensions_mut().insert(ConnectInfo(peer));
                    tower::ServiceExt::oneshot(app, request).await
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                .await;
        });
    }
}

#[cfg(test)]
mod database_path_tests {
    use super::{csv_field, database_path_from};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn database_path_requires_absolute_environment_override() {
        assert!(database_path_from(Some("relative\u{005c}db.sqlite".into())).is_err());
    }

    #[test]
    fn database_path_defaults_to_legacy_relative_location() {
        assert_eq!(
            database_path_from(None).unwrap(),
            std::path::PathBuf::from("data").join("benchcheck.db")
        );
    }

    #[test]
    fn csv_export_quotes_values_and_neutralizes_spreadsheet_formulas() {
        assert_eq!(
            csv_field("comma, quote \" and\nline"),
            "\"comma, quote \"\" and\nline\""
        );
        assert_eq!(csv_field("  =1+1"), "\"'  =1+1\"");
        assert_eq!(csv_field("@SUM(A1:A2)"), "\"'@SUM(A1:A2)\"");
        assert_eq!(csv_field("ordinary"), "\"ordinary\"");
    }

    #[tokio::test]
    async fn absolute_database_path_initializes_only_the_disposable_database() {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "benchcheck-database-path-{}-{id}.sqlite",
            std::process::id()
        ));
        let configured = database_path_from(Some(path.clone().into())).unwrap();
        assert_eq!(configured, path);
        let pool = crate::db::connect_and_initialize(&configured)
            .await
            .unwrap();
        let version: i64 = sqlx::query_scalar("SELECT MAX(version) FROM _sqlx_migrations")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(version, 8);
        pool.close().await;
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn invalid_absolute_database_path_fails_without_creating_outside_test_root() {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let parent = std::env::temp_dir().join(format!(
            "benchcheck-database-path-blocker-{}-{id}",
            std::process::id()
        ));
        std::fs::write(&parent, b"test-only blocker").unwrap();
        let invalid_path = parent.join("benchcheck.sqlite");
        let configured = database_path_from(Some(invalid_path.clone().into())).unwrap();
        assert!(crate::db::connect_and_initialize(&configured)
            .await
            .is_err());
        std::fs::remove_file(parent).unwrap();
    }
}

#[cfg(test)]
mod tls_configuration_tests {
    use super::tls_paths_for_bind;
    use std::net::SocketAddr;

    #[test]
    fn loopback_agent_listener_allows_local_http_development() {
        assert!(
            tls_paths_for_bind("127.0.0.1:8081".parse().unwrap(), None, None)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn non_loopback_agent_listener_requires_both_tls_files() {
        let address: SocketAddr = "0.0.0.0:8081".parse().unwrap();
        assert!(tls_paths_for_bind(address, None, None).is_err());
        assert!(tls_paths_for_bind(address, Some("cert.pem".into()), None).is_err());
        assert!(tls_paths_for_bind(address, None, Some("key.pem".into())).is_err());
        assert!(
            tls_paths_for_bind(address, Some("cert.pem".into()), Some("key.pem".into()))
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn tls_pem_parser_rejects_malformed_certificate() {
        assert!(super::pem_blocks(
            b"-----BEGIN CERTIFICATE-----\nnot base64!\n-----END CERTIFICATE-----",
            "CERTIFICATE"
        )
        .is_err());
    }
}

#[cfg(test)]
mod report_export_tests {
    use super::*;
    use benchcheck_core::{CheckDefinition, CheckKind};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    #[tokio::test]
    async fn csv_export_filters_runs_and_preserves_safe_evidence() {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "benchcheck-report-export-{}-{id}.sqlite",
            std::process::id()
        ));
        let pool = db::connect_and_initialize(&path).await.unwrap();
        sqlx::query("INSERT INTO labs (lab_id, name, created_at_unix_seconds) VALUES ('csv-lab', 'CSV Lab', 1)")
            .execute(&pool)
            .await
            .unwrap();
        let profile = Profile {
            id: "csv-profile".to_string(),
            name: "CSV Profile".to_string(),
            version: 1,
            checks: vec![CheckDefinition {
                id: "check".to_string(),
                name: "Check".to_string(),
                required: true,
                kind: CheckKind::PythonAvailable,
            }],
        };
        sqlx::query("INSERT INTO profiles (profile_id, version, name, definition_json, created_at_unix_seconds) VALUES (?, 1, ?, ?, 1)")
            .bind(&profile.id)
            .bind(&profile.name)
            .bind(serde_json::to_string(&profile).unwrap())
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO machines (machine_id, lab_id, hostname, operating_system, architecture, logical_cpu_count, total_memory_bytes, first_seen_unix_seconds, last_seen_unix_seconds) VALUES ('csv-machine', 'csv-lab', 'CSV-PC', 'windows', 'x86_64', 4, 8192, 1, 1)")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO check_runs (run_id, machine_id, profile_id, profile_version, readiness, generated_at_unix_seconds, received_at_unix_seconds) VALUES ('csv-run', 'csv-machine', 'csv-profile', 1, 'ready', 100, 110)")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO check_runs (run_id, machine_id, profile_id, profile_version, readiness, generated_at_unix_seconds, received_at_unix_seconds) VALUES ('csv-run-blocked', 'csv-machine', 'csv-profile', 1, 'blocked', 101, 111)")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO check_results (run_id, check_id, check_name, required, status, expected, observed, message) VALUES ('csv-run', 'check', 'Check', 1, 'pass', 'available', '=HYPERLINK(\"https://example.invalid\")', 'comma, quote \"')")
            .execute(&pool)
            .await
            .unwrap();

        let response = export_reports_csv(
            State(AppState { pool: pool.clone() }),
            axum::extract::Query(ReportExportQuery {
                from_unix_seconds: Some(100),
                to_unix_seconds: Some(100),
                lab_id: Some("csv-lab".to_string()),
                machine_id: None,
                profile_id: None,
                readiness: Some("ready".to_string()),
            }),
        )
        .await
        .unwrap();
        assert_eq!(response.headers()[CONTENT_TYPE], "text/csv; charset=utf-8");
        assert_eq!(
            response.headers()[CONTENT_DISPOSITION],
            "attachment; filename=benchcheck-reports.csv"
        );
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let csv = String::from_utf8(body.to_vec()).unwrap();
        assert!(csv.contains("\"CSV-PC\""));
        assert!(csv.contains("\"'=HYPERLINK("));
        assert!(csv.contains("https://example.invalid"));
        assert!(csv.contains("\"comma, quote \"\"\""));

        let empty = export_reports_csv(
            State(AppState { pool: pool.clone() }),
            axum::extract::Query(ReportExportQuery {
                from_unix_seconds: Some(102),
                to_unix_seconds: None,
                lab_id: None,
                machine_id: None,
                profile_id: None,
                readiness: None,
            }),
        )
        .await
        .unwrap();
        let body = axum::body::to_bytes(empty.into_body(), 64 * 1024)
            .await
            .unwrap();
        assert_eq!(String::from_utf8(body.to_vec()).unwrap().lines().count(), 1);
        let Json(trends) = report_trends(
            State(AppState { pool: pool.clone() }),
            axum::extract::Query(ReportTrendQuery {
                from_unix_seconds: Some(100),
                to_unix_seconds: Some(101),
                lab_id: Some("csv-lab".to_string()),
            }),
        )
        .await
        .unwrap();
        assert_eq!(trends.len(), 1);
        assert_eq!(trends[0].ready, 1);
        assert_eq!(trends[0].blocked, 1);
        assert_eq!(trends[0].total_reports, 2);
        pool.close().await;
        std::fs::remove_file(path).unwrap();
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let arguments = std::env::args_os().skip(1).collect::<Vec<_>>();
    if !arguments.is_empty() {
        let command = arguments[0].to_string_lossy();
        match command.as_ref() {
            "db-backup" if arguments.len() == 3 => {
                let source = PathBuf::from(&arguments[1]);
                let destination = PathBuf::from(&arguments[2]);
                db_lifecycle::backup_database(&source, &destination).await?;
                println!("Database backup created and verified: {}", destination.display());
                return Ok(());
            }
            "db-verify" if arguments.len() == 2 => {
                let path = PathBuf::from(&arguments[1]);
                db_lifecycle::verify_database(&path).await?;
                println!("Database integrity and foreign-key checks passed.");
                return Ok(());
            }
            "db-restore" if arguments.len() == 3 => {
                let source = PathBuf::from(&arguments[1]);
                let destination = PathBuf::from(&arguments[2]);
                db_lifecycle::restore_to_new_path(&source, &destination).await?;
                println!("Verified database restored to new path: {}", destination.display());
                return Ok(());
            }
            _ => anyhow::bail!("Usage: benchcheck-server [db-backup <source> <new-destination> | db-verify <database> | db-restore <backup> <new-destination>]"),
        }
    }

    println!();
    println!("========================================");
    println!("       BENCHCHECK CENTRAL SERVER");
    println!("========================================");

    let admin_address = "127.0.0.1:8080";
    let agent_address: SocketAddr = std::env::var("BENCHCHECK_AGENT_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8081".to_string())
        .parse()
        .context("BENCHCHECK_AGENT_BIND must be a socket address")?;
    let tls_paths = tls_paths_for_bind(
        agent_address,
        std::env::var_os("BENCHCHECK_AGENT_TLS_CERT_PATH"),
        std::env::var_os("BENCHCHECK_AGENT_TLS_KEY_PATH"),
    )?;
    let agent_tls = tls_paths
        .map(|(cert, key)| load_agent_tls_config(&cert, &key))
        .transpose()?;

    let database_path = configured_database_path()?;
    if let Some(root) = std::env::var_os("BENCHCHECK_WEB_ROOT").map(PathBuf::from) {
        if !root.join("index.html").is_file() {
            anyhow::bail!(
                "BENCHCHECK_WEB_ROOT must point to a built dashboard containing index.html"
            );
        }
    }
    if let Some(root) = std::env::var_os("BENCHCHECK_WEB_ROOT").map(PathBuf::from) {
        if !root.join("index.html").is_file() {
            anyhow::bail!(
                "BENCHCHECK_WEB_ROOT must point to a built dashboard containing index.html"
            );
        }
    }
    println!("\n[1/4] Initializing SQLite database...");
    let pool = db::connect_and_initialize(&database_path).await?;
    println!("      Database: {}", database_path.display());

    let state = AppState { pool };
    println!("\n[2/4] Registering API routes...");
    let admin_app = build_admin_app(state.clone());
    let agent_app = build_agent_app(state);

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

    println!("\n[3/4] Starting isolated Admin HTTP and Agent listeners...");

    let admin_listener = tokio::net::TcpListener::bind(admin_address).await?;
    let agent_listener = tokio::net::TcpListener::bind(agent_address).await?;

    println!(
        "      Administrator API: http://{} (loopback only)",
        admin_address
    );
    println!(
        "      Agent API: {}://{}{}",
        if agent_tls.is_some() { "https" } else { "http" },
        agent_address,
        if agent_tls.is_some() {
            " (TLS required; CA trust required on Agents)"
        } else {
            " (loopback development only)"
        }
    );

    println!("\n[4/4] Server ready.");
    println!("      Press CTRL+C to stop.");
    println!("========================================\n");

    let admin_server = axum::serve(
        admin_listener,
        admin_app.into_make_service_with_connect_info::<SocketAddr>(),
    );
    if let Some(config) = agent_tls {
        let agent_server = serve_tls_agent(
            agent_listener,
            tokio_rustls::TlsAcceptor::from(config),
            agent_app,
        );
        tokio::try_join!(admin_server, agent_server)?;
    } else {
        let agent_server = axum::serve(
            agent_listener,
            agent_app.into_make_service_with_connect_info::<SocketAddr>(),
        );
        tokio::try_join!(admin_server, agent_server)?;
    }

    Ok(())
}
