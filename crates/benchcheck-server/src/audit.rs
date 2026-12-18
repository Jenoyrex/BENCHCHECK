use serde::Serialize;
use sqlx::{Sqlite, Transaction};
use std::time::{SystemTime, UNIX_EPOCH};

/// Administrator access is currently local-only, not tied to a user account.
/// Replace this actor with an authenticated identity when administrator auth exists.
pub(crate) const LOCAL_ADMIN_ACTOR: &str = "local-admin";

pub(crate) async fn record_event<T: Serialize>(
    transaction: &mut Transaction<'_, Sqlite>,
    actor: &str,
    action: &str,
    details: &T,
) -> anyhow::Result<()> {
    let details_json = serde_json::to_string(details)?;
    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let timestamp = i64::try_from(timestamp)?;

    sqlx::query(
        r#"
        INSERT INTO audit_events (actor, action, details_json, created_at_unix_seconds)
        VALUES (?, ?, ?, ?)
        "#,
    )
    .bind(actor)
    .bind(action)
    .bind(details_json)
    .bind(timestamp)
    .execute(&mut **transaction)
    .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DATABASE_ID: AtomicU64 = AtomicU64::new(0);

    fn temporary_database_path() -> PathBuf {
        let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "benchcheck-audit-{}-{timestamp}-{id}.db",
            std::process::id()
        ))
    }

    #[tokio::test]
    async fn writes_and_reads_audit_event() {
        let path = temporary_database_path();
        let pool = crate::db::connect_and_initialize(&path).await.unwrap();
        let details = serde_json::json!({"lab_id": "lab-123", "name": "Lab A"});
        let mut transaction = pool.begin().await.unwrap();

        record_event(&mut transaction, LOCAL_ADMIN_ACTOR, "lab.created", &details)
            .await
            .unwrap();
        transaction.commit().await.unwrap();

        let (actor, action, details_json, timestamp): (String, String, String, i64) =
            sqlx::query_as(
                "SELECT actor, action, details_json, created_at_unix_seconds FROM audit_events",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
        let stored_details: serde_json::Value = serde_json::from_str(&details_json).unwrap();

        assert_eq!(actor, "local-admin");
        assert_eq!(action, "lab.created");
        assert_eq!(stored_details, details);
        assert!(timestamp > 0);

        pool.close().await;
        let _ = std::fs::remove_file(path);
    }
}
