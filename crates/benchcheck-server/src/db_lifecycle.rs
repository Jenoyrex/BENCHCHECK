use anyhow::{bail, Context, Result};
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};
use sqlx::Connection;
use std::path::Path;

fn validate_paths(source: &Path, destination: Option<&Path>) -> Result<()> {
    if !source.is_absolute() || destination.is_some_and(|path| !path.is_absolute()) {
        bail!("Database paths must be absolute");
    }
    if !source.is_file() {
        bail!("Source database does not exist");
    }
    if let Some(destination) = destination {
        if source.canonicalize()?
            == destination
                .canonicalize()
                .unwrap_or_else(|_| destination.to_path_buf())
        {
            bail!("Source and destination database paths must differ");
        }
        if destination.exists() {
            bail!("Destination already exists; refusing to overwrite data");
        }
        if !destination.parent().is_some_and(Path::is_dir) {
            bail!("Destination directory must already exist");
        }
    }
    Ok(())
}

pub async fn verify_database(path: &Path) -> Result<()> {
    if !path.is_absolute() || !path.is_file() {
        bail!("Database path must be an existing absolute file path");
    }
    let options = SqliteConnectOptions::new()
        .filename(path)
        .read_only(true)
        .create_if_missing(false)
        .foreign_keys(true);
    let mut connection = SqliteConnection::connect_with(&options)
        .await
        .context("Could not open database for read-only verification")?;
    let integrity: String = sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_one(&mut connection)
        .await
        .context("SQLite integrity check could not run")?;
    if integrity != "ok" {
        bail!("SQLite integrity check failed");
    }
    let foreign_key_errors = sqlx::query("PRAGMA foreign_key_check")
        .fetch_all(&mut connection)
        .await
        .context("SQLite foreign-key check could not run")?;
    if !foreign_key_errors.is_empty() {
        bail!("SQLite foreign-key check found violations");
    }
    connection.close().await?;
    Ok(())
}

pub async fn backup_database(source: &Path, destination: &Path) -> Result<()> {
    validate_paths(source, Some(destination))?;
    let options = SqliteConnectOptions::new()
        .filename(source)
        .create_if_missing(false)
        .foreign_keys(true);
    let mut connection = SqliteConnection::connect_with(&options)
        .await
        .context("Could not open source database for backup")?;
    let destination_string = destination
        .to_str()
        .context("Backup destination path is not valid Unicode")?;
    sqlx::query("VACUUM INTO ?")
        .bind(destination_string)
        .execute(&mut connection)
        .await
        .context("SQLite could not create the backup")?;
    connection.close().await?;
    if let Err(error) = verify_database(destination).await {
        let _ = std::fs::remove_file(destination);
        return Err(error).context("New backup failed integrity preflight and was removed");
    }
    Ok(())
}

pub async fn restore_to_new_path(backup: &Path, destination: &Path) -> Result<()> {
    validate_paths(backup, Some(destination))?;
    verify_database(backup).await?;
    std::fs::copy(backup, destination).context("Could not copy verified backup to new path")?;
    if let Err(error) = verify_database(destination).await {
        let _ = std::fs::remove_file(destination);
        return Err(error).context("Restored copy failed integrity preflight and was removed");
    }
    Ok(())
}

pub(crate) fn automatic_pre_migration_path(
    database: &Path,
    target_version: i64,
) -> Result<std::path::PathBuf> {
    let parent = database
        .parent()
        .context("Database has no parent directory")?;
    let name = database
        .file_name()
        .context("Database path has no file name")?
        .to_string_lossy();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    Ok(parent.join(format!(
        "{name}.pre-migration-{target_version}-{now}-{}.sqlite",
        std::process::id()
    )))
}

#[cfg(test)]
mod tests {
    use super::{backup_database, restore_to_new_path, verify_database};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT_ID: AtomicUsize = AtomicUsize::new(0);

    fn test_root() -> std::path::PathBuf {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "benchcheck-db-lifecycle-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir(&path).unwrap();
        path
    }

    #[tokio::test]
    async fn backup_verify_restore_and_no_overwrite_use_disposable_paths() {
        let root = test_root();
        let source = root.join("source.sqlite");
        let backup = root.join("backup.sqlite");
        let restored = root.join("restored.sqlite");
        let pool = crate::db::connect_and_initialize(&source).await.unwrap();
        sqlx::query("INSERT INTO labs (lab_id, name, created_at_unix_seconds) VALUES ('backup-lab', 'Backup Lab', 9)")
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;

        backup_database(&source, &backup).await.unwrap();
        verify_database(&backup).await.unwrap();
        restore_to_new_path(&backup, &restored).await.unwrap();
        verify_database(&restored).await.unwrap();
        let pool = crate::db::connect_and_initialize(&restored).await.unwrap();
        let name: String = sqlx::query_scalar("SELECT name FROM labs WHERE lab_id = 'backup-lab'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(name, "Backup Lab");
        pool.close().await;
        assert!(restore_to_new_path(&backup, &restored).await.is_err());

        let corrupt = root.join("corrupt.sqlite");
        std::fs::write(&corrupt, b"not a sqlite database").unwrap();
        assert!(verify_database(&corrupt).await.is_err());
        for path in [source, backup, restored, corrupt] {
            let _ = std::fs::remove_file(path);
        }
        std::fs::remove_dir(root).unwrap();
    }
}
