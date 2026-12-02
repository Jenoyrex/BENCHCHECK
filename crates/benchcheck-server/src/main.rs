mod db;
mod models;

use anyhow::Result;

use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::get,
    Json, Router,
};

use sqlx::SqlitePool;

use std::path::PathBuf;

use std::time::{SystemTime, UNIX_EPOCH};

use uuid::Uuid;

use models::{
    validate_lab_name, validate_machine_request, CreateLabRequest, ErrorResponse, HealthResponse,
    LabResponse, MachineResponse, OverviewResponse, RegisterMachineRequest,
};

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

// ==================================================
// CURRENT UTC TIMESTAMP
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
            "System timestamp is out of range.".to_string(),
        )
    })
}

// ==================================================
// HEALTH ENDPOINT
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
// OVERVIEW ENDPOINT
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
// CREATE LABORATORY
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
    .execute(&state.pool)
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
// LIST LABORATORIES
// GET /api/v1/labs
// ==================================================

async fn list_labs(State(state): State<AppState>) -> Result<Json<Vec<LabResponse>>, ApiError> {
    let labs = sqlx::query_as::<_, LabResponse>(
        r#"
        SELECT
            lab_id,
            name,
            created_at_unix_seconds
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

    // Confirm that the requested laboratory exists.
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
                "The specified laboratory does not exist.".to_string(),
            ));
        }
    }

    let machine_id = Uuid::new_v4().to_string();

    let timestamp = now_unix_seconds()?;

    let logical_cpu_count = i64::from(request.logical_cpu_count);

    let total_memory_bytes = i64::try_from(request.total_memory_bytes).map_err(|_| {
        ApiError(
            StatusCode::BAD_REQUEST,
            "Memory value is outside the supported range.".to_string(),
        )
    })?;

    let hostname = request.hostname.trim().to_string();

    let operating_system = request.operating_system.trim().to_string();

    let architecture = request.architecture.trim().to_string();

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
    .execute(&state.pool)
    .await
    .map_err(database_error)?;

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
// GET /api/v1/machines
// ==================================================

async fn list_machines(
    State(state): State<AppState>,
) -> Result<Json<Vec<MachineResponse>>, ApiError> {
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

// ==================================================
// GET INDIVIDUAL MACHINE
// GET /api/v1/machines/{machine_id}
// ==================================================

async fn get_machine(
    State(state): State<AppState>,
    Path(machine_id): Path<String>,
) -> Result<Json<MachineResponse>, ApiError> {
    let machine = sqlx::query_as::<_, MachineResponse>(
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
        WHERE machine_id = ?
        "#,
    )
    .bind(&machine_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(database_error)?;

    match machine {
        Some(machine) => Ok(Json(machine)),

        None => Err(ApiError(
            StatusCode::NOT_FOUND,
            "Machine not found.".to_string(),
        )),
    }
}

// ==================================================
// SERVER ENTRY POINT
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

    let app = Router::new()
        .route("/health", get(health))
        .route("/api/v1/overview", get(overview))
        .route("/api/v1/labs", get(list_labs).post(create_lab))
        .route(
            "/api/v1/machines",
            get(list_machines).post(register_machine),
        )
        .route("/api/v1/machines/{machine_id}", get(get_machine))
        .with_state(state);

    println!("      GET  /health");
    println!("      GET  /api/v1/overview");
    println!("      GET  /api/v1/labs");
    println!("      POST /api/v1/labs");
    println!("      GET  /api/v1/machines");
    println!("      POST /api/v1/machines");
    println!("      GET  /api/v1/machines/{{machine_id}}");

    // Keep development server bound to localhost.
    let address = "127.0.0.1:8080";

    println!("\n[3/4] Starting HTTP listener...");

    let listener = tokio::net::TcpListener::bind(address).await?;

    println!("      Listening on http://{}", address);

    println!("\n[4/4] Server ready.");
    println!("      Press CTRL+C to stop.");
    println!("========================================\n");

    axum::serve(listener, app).await?;

    Ok(())
}
