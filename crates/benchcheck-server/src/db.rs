use std::collections::HashMap;
use std::path::Path;

use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{Connection, SqliteConnection, SqlitePool};

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");
const INITIAL_SCHEMA_SQL: &str = include_str!("../migrations/0001_initial.sql");
const APPLICATION_OBJECTS: &[(&str, &str)] = &[
    ("table", "labs"),
    ("table", "machines"),
    ("table", "profiles"),
    ("table", "check_runs"),
    ("table", "check_results"),
    ("table", "agent_credentials"),
    ("table", "audit_events"),
    ("index", "idx_machines_lab_id"),
    ("index", "idx_machines_hostname"),
    ("index", "idx_check_runs_machine"),
    ("index", "idx_check_runs_generated"),
];

// --------------------------------------------------
// CONNECT TO SQLITE
// --------------------------------------------------

pub async fn connect_and_initialize(database_path: &Path) -> anyhow::Result<SqlitePool> {
    // Ensure the database directory exists.
    if let Some(parent) = database_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let options = SqliteConnectOptions::new()
        .filename(database_path)
        .create_if_missing(true)
        .foreign_keys(true);

    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect_with(options)
        .await?;

    // The previous initializer left no migration history. Validate any such
    // existing application schema before the idempotent baseline migration.
    if !initial_migration_succeeded(&pool).await? && has_application_schema(&pool).await? {
        validate_legacy_schema(&pool).await?;
    }

    MIGRATOR.run(&pool).await?;

    println!("[database] SQLite initialized successfully.");

    Ok(pool)
}

async fn initial_migration_succeeded(pool: &SqlitePool) -> anyhow::Result<bool> {
    let history_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = '_sqlx_migrations')",
    )
    .fetch_one(pool)
    .await?;

    if !history_exists {
        return Ok(false);
    }

    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM _sqlx_migrations WHERE version = 1 AND success = 1)",
    )
    .fetch_one(pool)
    .await?)
}

async fn has_application_schema(pool: &SqlitePool) -> anyhow::Result<bool> {
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type IN ('table', 'index') AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' AND name != '_sqlx_migrations'",
    )
    .fetch_all(pool)
    .await?;

    Ok(names.iter().any(|name| {
        APPLICATION_OBJECTS
            .iter()
            .any(|(_, expected_name)| name == expected_name)
    }))
}

async fn schema_definitions(pool: &SqlitePool) -> anyhow::Result<HashMap<String, String>> {
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT type, name, sql FROM sqlite_master WHERE type IN ('table', 'index') AND sql IS NOT NULL",
    )
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|(kind, name, definition)| (format!("{kind}:{name}"), definition))
        .collect())
}

async fn validate_legacy_schema(pool: &SqlitePool) -> anyhow::Result<()> {
    let reference_options = SqliteConnectOptions::new()
        .filename(":memory:")
        .create_if_missing(true)
        .foreign_keys(true);
    let mut reference = SqliteConnection::connect_with(&reference_options).await?;

    // The initial migration SQL is executed only in this isolated reference DB.
    sqlx::raw_sql(INITIAL_SCHEMA_SQL)
        .execute(&mut reference)
        .await?;

    let actual = schema_definitions(pool).await?;
    let expected = sqlx::query_as::<_, (String, String, String)>(
        "SELECT type, name, sql FROM sqlite_master WHERE type IN ('table', 'index') AND sql IS NOT NULL",
    )
    .fetch_all(&mut reference)
    .await?
    .into_iter()
    .map(|(kind, name, definition)| (format!("{kind}:{name}"), definition))
    .collect::<HashMap<_, _>>();

    for (kind, name) in APPLICATION_OBJECTS {
        let key = format!("{kind}:{name}");
        let Some(expected_definition) = expected.get(&key) else {
            anyhow::bail!("Reference schema is missing expected object '{key}'.");
        };
        let Some(actual_definition) = actual.get(&key) else {
            anyhow::bail!(
                "Legacy BENCHCHECK database schema is incompatible: missing {kind} '{name}'. Inspect the database or recover it manually before startup."
            );
        };
        if normalize_schema_sql(actual_definition) != normalize_schema_sql(expected_definition) {
            anyhow::bail!(
                "Legacy BENCHCHECK database schema is incompatible: {kind} '{name}' has a different definition. Inspect the database or recover it manually before startup."
            );
        }
    }

    Ok(())
}

fn normalize_schema_sql(sql: &str) -> String {
    let mut normalized = String::with_capacity(sql.len());
    let mut quote = None;
    let mut pending_space = false;
    let mut chars = sql.chars().peekable();

    while let Some(character) = chars.next() {
        if let Some(delimiter) = quote {
            normalized.push(character);
            if character == delimiter {
                if chars.peek() == Some(&delimiter) {
                    normalized.push(chars.next().unwrap());
                } else {
                    quote = None;
                }
            }
        } else if matches!(character, '\'' | '"' | '`') {
            if pending_space && !normalized.is_empty() {
                normalized.push(' ');
            }
            pending_space = false;
            quote = Some(character);
            normalized.push(character);
        } else if character == '[' {
            if pending_space && !normalized.is_empty() {
                normalized.push(' ');
            }
            pending_space = false;
            quote = Some(']');
            normalized.push(character);
        } else if character.is_whitespace() {
            pending_space = true;
        } else {
            if pending_space && !normalized.is_empty() {
                normalized.push(' ');
            }
            pending_space = false;
            normalized.extend(character.to_lowercase());
        }
    }

    normalized
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static NEXT_TEST_DATABASE_ID: AtomicU64 = AtomicU64::new(0);

    struct TestDatabase {
        path: std::path::PathBuf,
    }

    impl TestDatabase {
        fn new() -> Self {
            let unique = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let sequence = NEXT_TEST_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
            Self {
                path: std::env::temp_dir().join(format!(
                    "benchcheck-migrations-{}-{unique}-{sequence}.db",
                    std::process::id(),
                )),
            }
        }

        async fn remove(self) {
            let _ = std::fs::remove_file(self.path);
        }
    }

    async fn migration_count(pool: &SqlitePool) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations")
            .fetch_one(pool)
            .await
            .unwrap()
    }

    async fn create_legacy_schema(path: &Path) -> SqlitePool {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .unwrap();
        sqlx::raw_sql(INITIAL_SCHEMA_SQL)
            .execute(&pool)
            .await
            .unwrap();
        pool
    }

    async fn migration_history_exists(pool: &SqlitePool) -> bool {
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = '_sqlx_migrations')",
        )
        .fetch_one(pool)
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn fresh_database_runs_and_records_initial_migration() {
        let database = TestDatabase::new();
        let pool = connect_and_initialize(&database.path).await.unwrap();

        for table in [
            "labs",
            "machines",
            "profiles",
            "check_runs",
            "check_results",
            "agent_credentials",
            "audit_events",
            "_sqlx_migrations",
        ] {
            let exists: i64 = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?)",
            )
            .bind(table)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(exists, 1, "missing table {table}");
        }
        assert_eq!(migration_count(&pool).await, 2);

        pool.close().await;
        database.remove().await;
    }

    #[tokio::test]
    async fn repeated_initialization_preserves_existing_data() {
        let database = TestDatabase::new();
        let pool = connect_and_initialize(&database.path).await.unwrap();
        sqlx::query("INSERT INTO labs (lab_id, name, created_at_unix_seconds) VALUES (?, ?, ?)")
            .bind("lab-existing")
            .bind("Existing Lab")
            .bind(123_i64)
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;

        let pool = connect_and_initialize(&database.path).await.unwrap();
        let (name, created_at): (String, i64) =
            sqlx::query_as("SELECT name, created_at_unix_seconds FROM labs WHERE lab_id = ?")
                .bind("lab-existing")
                .fetch_one(&pool)
                .await
                .unwrap();

        assert_eq!(name, "Existing Lab");
        assert_eq!(created_at, 123);
        assert_eq!(migration_count(&pool).await, 2);

        pool.close().await;
        database.remove().await;
    }

    #[tokio::test]
    async fn adopts_legacy_schema_and_preserves_existing_records() {
        let database = TestDatabase::new();
        let options = SqliteConnectOptions::new()
            .filename(&database.path)
            .create_if_missing(true)
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .unwrap();

        sqlx::raw_sql(include_str!("../migrations/0001_initial.sql"))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO labs (lab_id, name, created_at_unix_seconds) VALUES (?, ?, ?)")
            .bind("legacy-lab")
            .bind("Legacy Lab")
            .bind(456_i64)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            r#"INSERT INTO machines (
                machine_id, lab_id, hostname, operating_system, architecture,
                logical_cpu_count, total_memory_bytes,
                first_seen_unix_seconds, last_seen_unix_seconds
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
        )
        .bind("legacy-machine")
        .bind("legacy-lab")
        .bind("LEGACY-PC")
        .bind("windows")
        .bind("x86_64")
        .bind(8_i64)
        .bind(16_i64 * 1024 * 1024 * 1024)
        .bind(456_i64)
        .bind(789_i64)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO profiles (profile_id, version, name, definition_json, created_at_unix_seconds) VALUES (?, ?, ?, ?, ?)",
        )
        .bind("legacy-profile")
        .bind(1_i64)
        .bind("Legacy Profile")
        .bind("{}")
        .bind(456_i64)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"INSERT INTO check_runs (
                run_id, machine_id, profile_id, profile_version, readiness,
                generated_at_unix_seconds, received_at_unix_seconds
            ) VALUES (?, ?, ?, ?, ?, ?, ?)"#,
        )
        .bind("legacy-run")
        .bind("legacy-machine")
        .bind("legacy-profile")
        .bind(1_i64)
        .bind("ready")
        .bind(456_i64)
        .bind(789_i64)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"INSERT INTO check_results (
                run_id, check_id, check_name, required, status,
                expected, observed, message
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"#,
        )
        .bind("legacy-run")
        .bind("legacy-check")
        .bind("Legacy check")
        .bind(1_i64)
        .bind("pass")
        .bind("ready")
        .bind("ready")
        .bind("Legacy result")
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO agent_credentials (credential_id, machine_id, token_hash, created_at_unix_seconds) VALUES (?, ?, ?, ?)",
        )
        .bind("legacy-credential")
        .bind("legacy-machine")
        .bind(vec![7_u8; 32])
        .bind(456_i64)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO audit_events (actor, action, details_json, created_at_unix_seconds) VALUES (?, ?, ?, ?)",
        )
        .bind("admin")
        .bind("legacy-test")
        .bind("{}")
        .bind(456_i64)
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;

        let pool = connect_and_initialize(&database.path).await.unwrap();
        let preserved: i64 =
            sqlx::query_scalar("SELECT created_at_unix_seconds FROM labs WHERE lab_id = ?")
                .bind("legacy-lab")
                .fetch_one(&pool)
                .await
                .unwrap();

        assert_eq!(preserved, 456);
        assert_eq!(migration_count(&pool).await, 2);
        let agent_seen: Option<i64> = sqlx::query_scalar(
            "SELECT last_agent_seen_unix_seconds FROM machines WHERE machine_id = ?",
        )
        .bind("legacy-machine")
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(agent_seen, None);
        for (table, query) in [
            ("machines", "SELECT COUNT(*) FROM machines"),
            ("profiles", "SELECT COUNT(*) FROM profiles"),
            ("check_runs", "SELECT COUNT(*) FROM check_runs"),
            ("check_results", "SELECT COUNT(*) FROM check_results"),
            (
                "agent_credentials",
                "SELECT COUNT(*) FROM agent_credentials",
            ),
            ("audit_events", "SELECT COUNT(*) FROM audit_events"),
        ] {
            let count: i64 = sqlx::query_scalar(query).fetch_one(&pool).await.unwrap();
            assert_eq!(count, 1, "legacy data missing from {table}");
        }

        pool.close().await;
        database.remove().await;
    }

    #[tokio::test]
    async fn migration_history_error_is_returned() {
        let database = TestDatabase::new();
        let pool = connect_and_initialize(&database.path).await.unwrap();
        sqlx::query("UPDATE _sqlx_migrations SET checksum = X'00'")
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;

        assert!(connect_and_initialize(&database.path).await.is_err());
        database.remove().await;
    }

    #[tokio::test]
    async fn upgrades_previously_migrated_database_and_preserves_credentials() {
        let database = TestDatabase::new();
        let pool = create_legacy_schema(&database.path).await;
        sqlx::query(
            r#"INSERT INTO machines (
                machine_id, lab_id, hostname, operating_system, architecture,
                logical_cpu_count, total_memory_bytes,
                first_seen_unix_seconds, last_seen_unix_seconds
            ) VALUES (?, NULL, ?, ?, ?, ?, ?, ?, ?)"#,
        )
        .bind("migrated-machine")
        .bind("MIGRATED-PC")
        .bind("windows")
        .bind("x86_64")
        .bind(8_i64)
        .bind(16_i64 * 1024 * 1024 * 1024)
        .bind(100_i64)
        .bind(100_i64)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO agent_credentials (credential_id, machine_id, token_hash, created_at_unix_seconds) VALUES (?, ?, ?, ?)",
        )
        .bind("preserved-credential")
        .bind("migrated-machine")
        .bind(vec![9_u8; 32])
        .bind(100_i64)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::raw_sql(
            r#"CREATE TABLE _sqlx_migrations (
                version BIGINT PRIMARY KEY,
                description TEXT NOT NULL,
                installed_on TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                success BOOLEAN NOT NULL,
                checksum BLOB NOT NULL,
                execution_time BIGINT NOT NULL
            )"#,
        )
        .execute(&pool)
        .await
        .unwrap();
        let migration = MIGRATOR
            .iter()
            .find(|migration| migration.version == 1)
            .unwrap();
        sqlx::query(
            "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(migration.version)
        .bind(migration.description.as_ref())
        .bind(true)
        .bind(migration.checksum.as_ref())
        .bind(1_i64)
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;

        let pool = connect_and_initialize(&database.path).await.unwrap();
        let machine_id: String =
            sqlx::query_scalar("SELECT machine_id FROM machines WHERE machine_id = ?")
                .bind("migrated-machine")
                .fetch_one(&pool)
                .await
                .unwrap();
        let credential_id: String = sqlx::query_scalar(
            "SELECT credential_id FROM agent_credentials WHERE credential_id = ?",
        )
        .bind("preserved-credential")
        .fetch_one(&pool)
        .await
        .unwrap();
        let column_exists: i64 = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('machines') WHERE name = 'last_agent_seen_unix_seconds')",
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        assert_eq!(machine_id, "migrated-machine");
        assert_eq!(credential_id, "preserved-credential");
        assert_eq!(column_exists, 1);
        assert_eq!(migration_count(&pool).await, 2);

        pool.close().await;
        database.remove().await;
    }

    #[tokio::test]
    async fn rejects_legacy_database_with_missing_table_before_migrating() {
        let database = TestDatabase::new();
        let pool = create_legacy_schema(&database.path).await;
        sqlx::query("INSERT INTO labs (lab_id, name, created_at_unix_seconds) VALUES (?, ?, ?)")
            .bind("preserved-lab")
            .bind("Preserved Lab")
            .bind(999_i64)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DROP TABLE audit_events")
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;

        let error = connect_and_initialize(&database.path)
            .await
            .expect_err("incomplete legacy schema must be rejected");
        assert!(error.to_string().contains("audit_events"));

        let pool = create_legacy_schema_connection(&database.path).await;
        let exists: i64 = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?)",
        )
        .bind("audit_events")
        .fetch_one(&pool)
        .await
        .unwrap();
        let preserved: i64 =
            sqlx::query_scalar("SELECT created_at_unix_seconds FROM labs WHERE lab_id = ?")
                .bind("preserved-lab")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(exists, 0);
        assert_eq!(preserved, 999);
        assert!(!migration_history_exists(&pool).await);

        pool.close().await;
        database.remove().await;
    }

    #[tokio::test]
    async fn rejects_incompatible_legacy_table_without_repairing_it() {
        let database = TestDatabase::new();
        let pool = create_legacy_schema(&database.path).await;
        sqlx::query("DROP TABLE labs").execute(&pool).await.unwrap();
        sqlx::query("CREATE TABLE labs (lab_id TEXT PRIMARY KEY, name TEXT NOT NULL)")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO labs (lab_id, name) VALUES (?, ?)")
            .bind("incompatible-lab")
            .bind("Keep me")
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;

        let error = connect_and_initialize(&database.path)
            .await
            .expect_err("incompatible legacy schema must be rejected");
        assert!(error.to_string().contains("labs"));

        let pool = create_legacy_schema_connection(&database.path).await;
        let columns: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_table_info('labs') ORDER BY cid")
                .fetch_all(&pool)
                .await
                .unwrap();
        let preserved: String = sqlx::query_scalar("SELECT name FROM labs WHERE lab_id = ?")
            .bind("incompatible-lab")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(columns, ["lab_id", "name"]);
        assert_eq!(preserved, "Keep me");
        assert!(!migration_history_exists(&pool).await);

        pool.close().await;
        database.remove().await;
    }

    #[tokio::test]
    async fn rejects_legacy_database_with_changed_check_constraint() {
        let database = TestDatabase::new();
        let pool = create_legacy_schema(&database.path).await;
        sqlx::query("DROP TABLE labs").execute(&pool).await.unwrap();
        sqlx::query(
            "CREATE TABLE labs (lab_id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE CHECK (length(name) > 0), created_at_unix_seconds INTEGER NOT NULL)",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO labs (lab_id, name, created_at_unix_seconds) VALUES (?, ?, ?)")
            .bind("check-lab")
            .bind("Keep me")
            .bind(987_i64)
            .execute(&pool)
            .await
            .unwrap();
        let original_definition: String = sqlx::query_scalar(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'labs'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        pool.close().await;

        let error = connect_and_initialize(&database.path)
            .await
            .expect_err("changed CHECK constraint must be rejected");
        assert!(error.to_string().contains("labs"));

        let pool = create_legacy_schema_connection(&database.path).await;
        let current_definition: String = sqlx::query_scalar(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'labs'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let preserved: i64 =
            sqlx::query_scalar("SELECT created_at_unix_seconds FROM labs WHERE lab_id = ?")
                .bind("check-lab")
                .fetch_one(&pool)
                .await
                .unwrap();

        assert!(current_definition.contains("CHECK (length(name) > 0)"));
        assert_eq!(current_definition, original_definition);
        assert_eq!(preserved, 987);
        assert!(!migration_history_exists(&pool).await);

        pool.close().await;
        database.remove().await;
    }

    #[tokio::test]
    async fn rejects_legacy_database_with_missing_explicit_index() {
        let database = TestDatabase::new();
        let pool = create_legacy_schema(&database.path).await;
        sqlx::query("DROP INDEX idx_machines_hostname")
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;

        let error = connect_and_initialize(&database.path)
            .await
            .expect_err("legacy schema with a missing index must be rejected");
        assert!(error.to_string().contains("idx_machines_hostname"));

        let pool = create_legacy_schema_connection(&database.path).await;
        let index_exists: i64 = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = ?)",
        )
        .bind("idx_machines_hostname")
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(index_exists, 0);
        assert!(!migration_history_exists(&pool).await);

        pool.close().await;
        database.remove().await;
    }

    async fn create_legacy_schema_connection(path: &Path) -> SqlitePool {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(false)
            .foreign_keys(true);
        SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .unwrap()
    }
}
