mod db;

use anyhow::Result;

use axum::{extract::State, http::StatusCode, routing::get, Json, Router};

use serde::Serialize;

use sqlx::SqlitePool;

use std::path::PathBuf;

// --------------------------------------------------
// APPLICATION STATE
// --------------------------------------------------

#[derive(Clone)]
struct AppState {
    pool: SqlitePool,
}

// --------------------------------------------------
// API RESPONSE MODELS
// --------------------------------------------------

#[derive(Serialize)]
struct HealthResponse {
    service: &'static str,
    status: &'static str,
    database: &'static str,
}

#[derive(Serialize)]
struct OverviewResponse {
    labs: i64,
    machines: i64,
    profiles: i64,
    check_runs: i64,
}

#[derive(Serialize, sqlx::FromRow)]
struct MachineResponse {
    machine_id: String,
    lab_id: Option<String>,
    hostname: String,
    operating_system: String,
    architecture: String,
    logical_cpu_count: i64,
    total_memory_bytes: i64,
    first_seen_unix_seconds: i64,
    last_seen_unix_seconds: i64,
}

// --------------------------------------------------
// DATABASE ERROR HANDLER
// --------------------------------------------------

fn database_error(error: sqlx::Error) -> (StatusCode, String) {
    eprintln!("[database] {}", error);

    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "Database operation failed.".to_string(),
    )
}

// --------------------------------------------------
// HEALTH ENDPOINT
// GET /health
// --------------------------------------------------

async fn health(
    State(state): State<AppState>,
) -> Result<Json<HealthResponse>, (StatusCode, String)> {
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

// --------------------------------------------------
// OVERVIEW ENDPOINT
// GET /api/v1/overview
// --------------------------------------------------

async fn overview(
    State(state): State<AppState>,
) -> Result<Json<OverviewResponse>, (StatusCode, String)> {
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

// --------------------------------------------------
// MACHINE INVENTORY ENDPOINT
// GET /api/v1/machines
// --------------------------------------------------

async fn list_machines(
    State(state): State<AppState>,
) -> Result<Json<Vec<MachineResponse>>, (StatusCode, String)> {
    let machines = sqlx::query_as::<_, MachineResponse>(
        r#"
        SELECT
            machine_id,
            lab_id,
            hostname,
            operating_system,
            architecture,
            logical_cpu_count,
            total_memory_bytes,
            first_seen_unix_seconds,
            last_seen_unix_seconds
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

// --------------------------------------------------
// SERVER ENTRY POINT
// --------------------------------------------------

#[tokio::main]
async fn main() -> Result<()> {
    println!();
    println!("========================================");
    println!("       BENCHCHECK CENTRAL SERVER");
    println!("========================================");
    println!();

    // Database location.
    let database_path = PathBuf::from("data").join("benchcheck.db");

    println!("[1/4] Initializing database...");

    let pool = db::connect_and_initialize(&database_path).await?;

    println!("      Database: {}", database_path.display());

    // Shared application state.
    let state = AppState { pool };

    println!();
    println!("[2/4] Registering API routes...");

    let app = Router::new()
        .route("/health", get(health))
        .route("/api/v1/overview", get(overview))
        .route("/api/v1/machines", get(list_machines))
        .with_state(state);

    println!("      GET /health");
    println!("      GET /api/v1/overview");
    println!("      GET /api/v1/machines");

    // Development server intentionally listens only
    // on localhost until authentication and TLS exist.
    let address = "127.0.0.1:8080";

    println!();
    println!("[3/4] Starting HTTP listener...");

    let listener = tokio::net::TcpListener::bind(address).await?;

    println!("      Listening on http://{}", address);

    println!();
    println!("[4/4] Server is ready.");
    println!("      Press CTRL+C to stop.");
    println!();

    println!("========================================");

    axum::serve(listener, app).await?;

    Ok(())
}
