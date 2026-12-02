use std::path::Path;

use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

use sqlx::SqlitePool;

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

    // Run the initial idempotent schema.
    let mut connection = pool.acquire().await?;

    sqlx::raw_sql(include_str!("../migrations/0001_initial.sql"))
        .execute(&mut *connection)
        .await?;

    println!("[database] SQLite initialized successfully.");

    Ok(pool)
}
