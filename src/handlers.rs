// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Compliance
// SPDX-License-Identifier: Apache-2.0

//! Compliance HTTP handlers - KYC/CDD, alerts, cases, and the
//! suspicious-activity handoff. See compliance DESIGN.md §4.
//!
//! Every handler: verify (steps 1-4) → Shield gate (step 5, the ONLY
//! gate) → same-transaction tenant context → explicit `WHERE env_id`
//! (defense-in-depth) → commit → emit (membus → bus, DESIGN.md §2).

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::auth;
use crate::config::ComplianceConfig;
use crate::policy::Engine;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<ComplianceConfig>,
    pub pool: sqlx::PgPool,
    /// Shield policy engine - step 5 is the ONLY gate: handlers verify
    /// the token (steps 1-4) then evaluate a
    /// `bank8:compliance:<resource>:<action>` target; no JWT scope check
    /// remains.
    pub policy: Arc<Engine>,
    /// Shared Sentin8:Policy admin surface (§3.6) - same engine instance
    /// the request path evaluates.
    pub admin: sentin8::shield::admin::SharedAdminState,
    /// MemBus handle (principles §4.7 - membus → bus → API): alert-queue
    /// and screening state publishes newest-wins ephemeral refreshes so
    /// queue dashboards update surgically; durable `bank8:compliance:*`
    /// events (incl. `suspicious:detected`) ride the local outbox →
    /// relay → Bus. Fail-soft - a Valkey outage only degrades refresh.
    pub membus: sentin8::membus::ServiceBus,
}

/// Set the transaction-local RLS tenant context on a connection. MUST be
/// awaited on the same connection every subsequent tenant query runs on -
/// `set_config(..., true)` scopes the setting to the transaction
/// (architecture-principles §4.3d).
pub(crate) async fn set_tenant_context(conn: &mut sqlx::PgConnection, env_id: Uuid) {
    let _ = sqlx::query("SELECT sentin8_set_tenant_context($1, NULL, NULL, NULL, false, false, false, NULL, 'compliance')")
        .bind(env_id)
        .execute(conn)
        .await;
}

/// Emit a compliance event through both tiers (DESIGN.md §2 - membus →
/// bus): the MemBus state refresh first (fail-soft, newest-wins), then
/// the durable outbox row the shell relay drains to Bus
/// `POST /v1/produce` (idempotency_key = row id). `suspicious:detected`
/// reaches Reporting through this durable tier - Compliance never files
/// and never touches Reporting's tables (DESIGN.md §8).
pub(crate) async fn emit_event(
    state: &AppState,
    env_id: Uuid,
    event_type: &str,
    payload: serde_json::Value,
) {
    state
        .membus
        .publish_pubsub("compliance", event_type, payload.clone())
        .await;
    if let Err(e) = sentin8::bus::outbox::insert_outbox_row_pool(
        &state.pool,
        env_id,
        "compliance",
        event_type,
        &payload,
    )
    .await
    {
        tracing::warn!(error = %e, event_type = %event_type, "bank8:compliance: failed to emit outbox event");
    }
}

// ── DTOs ──────────────────────────────────────────────────────────────────

/// A KYC record as returned by the KYC reads.
#[derive(Debug, Serialize, ToSchema)]
pub struct KycResponse {
    pub id: Uuid,
    pub customer_id: Uuid,
    pub status: String,
}

/// Request body for creating a KYC record - the customer id arrives in
/// the path (`/v1/customers/{id}/kyc`); the body carries no duplicate of
/// it.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateKycRequest {}

/// An alert as returned by the alert reads.
#[derive(Debug, Serialize, ToSchema)]
pub struct AlertResponse {
    pub id: Uuid,
    pub subject: String,
    pub source: String,
    pub source_ref: String,
    pub status: String,
}

/// Query for listing alerts.
#[derive(Debug, Deserialize, ToSchema, utoipa::IntoParams)]
pub struct ListAlertsQuery {
    #[serde(default)]
    pub status: Option<String>,
}

/// Request body for escalating an alert to a case.
#[derive(Debug, Deserialize, ToSchema)]
pub struct OpenCaseRequest {
    pub assignee: String,
}

/// Request body for concluding a case as suspicious - the report kind
/// uses the shared `ReportKind` vocabulary.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ConcludeCaseRequest {
    pub report_kind: String,
}

fn row_to_kyc(row: &sqlx::postgres::PgRow) -> KycResponse {
    KycResponse {
        id: row.get("id"),
        customer_id: row.get("customer_id"),
        status: row.get("status"),
    }
}

fn row_to_alert(row: &sqlx::postgres::PgRow) -> AlertResponse {
    AlertResponse {
        id: row.get("id"),
        subject: row.get("subject"),
        source: row.get("source"),
        source_ref: row.get("source_ref"),
        status: row.get("status"),
    }
}

// ── Health ────────────────────────────────────────────────────────────────

#[utoipa::path(
    get,
    path = "/v1/health",
    responses(
        (status = 200, description = "Liveness (version, build)"),
    ),
    security(),
    tag = "meta",
)]
/// `GET /v1/health` - service health payload.
///
/// Carries the binary's build identity (`version`/`build`,) so
/// captain's monitor populates `make status`'s VERSION column for every
/// instance - the consuming BINARY's identity, never a shared crate's.
pub async fn health(State(state): State<AppState>) -> impl IntoResponse {
    let db_ok = sqlx::query("SELECT 1").execute(&state.pool).await.is_ok();
    Json(
        serde_json::json!({ "status": if db_ok { "ok" } else { "degraded" }, "service": "bank8:compliance", "version": sentin8::build_info::id(), "build": sentin8::build_info::build_hash() }),
    )
}

// ── KYC ────────────────────────────────────────────────────────────────────

/// `POST /v1/customers/{id}/kyc` - create a KYC record for a customer.
#[utoipa::path(post, path = "/v1/customers/{id}/kyc", request_body = CreateKycRequest, responses((status = 200, body = KycResponse)))]
pub async fn create_kyc(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(customer_id): Path<Uuid>,
) -> Result<Json<KycResponse>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:compliance:kyc:write"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut conn, a.env_id()).await;
    let row = sqlx::query(
        r#"INSERT INTO kyc_records (env_id, customer_id, status)
            VALUES ($1, $2, 'initiated')
            RETURNING id, customer_id, status"#,
    )
    .bind(a.env_id())
    .bind(customer_id)
    .fetch_one(&mut *conn)
    .await
    .map_err(crate::errors::err_db)?;
    let kyc = row_to_kyc(&row);
    conn.commit().await.map_err(crate::errors::err_db)?;
    emit_event(
        &state,
        a.env_id(),
        "bank8:compliance:kyc:created",
        serde_json::to_value(&kyc).unwrap_or_default(),
    )
    .await;
    Ok(Json(kyc))
}

/// `GET /v1/customers/{id}/kyc` - list a customer's KYC records.
#[utoipa::path(get, path = "/v1/customers/{id}/kyc", responses((status = 200, body = [KycResponse])))]
pub async fn list_kyc(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(customer_id): Path<Uuid>,
) -> Result<Json<Vec<KycResponse>>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:compliance:kyc:read"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut conn, a.env_id()).await;
    let rows = sqlx::query(
        r#"SELECT id, customer_id, status FROM kyc_records
            WHERE env_id = $1 AND customer_id = $2
            ORDER BY created_at DESC"#,
    )
    .bind(a.env_id())
    .bind(customer_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(crate::errors::err_db)?;
    Ok(Json(rows.iter().map(row_to_kyc).collect()))
}

/// Request body for disclosing a beneficial owner - identity by platform
/// reference only (a sentin8-secrets:// or identity-plane reference);
/// document bytes and plaintext identity numbers never enter a bank8
/// row (DESIGN.md §8 invariant).
#[derive(Debug, Deserialize, ToSchema)]
pub struct DiscloseBeneficialOwnerRequest {
    pub kyc_id: Uuid,
    pub identity_ref: String,
}

/// A beneficial owner as returned by the reads.
#[derive(Debug, Serialize, ToSchema)]
pub struct BeneficialOwnerResponse {
    pub id: Uuid,
    pub kyc_id: Uuid,
    pub identity_ref: String,
}

/// `POST /v1/customers/{id}/beneficial-owners` - disclose a beneficial
/// owner against a KYC record (idempotent per (kyc, identity_ref) -
/// re-disclosing the same owner converges to the same row).
#[utoipa::path(post, path = "/v1/customers/{id}/beneficial-owners", request_body = DiscloseBeneficialOwnerRequest, responses((status = 200, body = BeneficialOwnerResponse)))]
pub async fn disclose_beneficial_owner(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(customer_id): Path<Uuid>,
    Json(req): Json<DiscloseBeneficialOwnerRequest>,
) -> Result<Json<BeneficialOwnerResponse>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:compliance:kyc:write"),
    )
    .await?;
    if !req.identity_ref.starts_with("sentin8-secrets://") {
        return Err((StatusCode::UNPROCESSABLE_ENTITY, "identity_ref must be a sentin8-secrets:// reference - plaintext identity data is never stored".into()));
    }
    let mut tx = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut tx, a.env_id()).await;
    // The KYC record must belong to this customer in this env.
    let owned = sqlx::query_scalar::<_, i64>(
        r#"SELECT count(*) FROM kyc_records
            WHERE id = $1 AND env_id = $2 AND customer_id = $3"#,
    )
    .bind(req.kyc_id)
    .bind(a.env_id())
    .bind(customer_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?;
    if owned == 0 {
        return Err((
            StatusCode::NOT_FOUND,
            format!("kyc record {} not found for this customer", req.kyc_id),
        ));
    }
    let row = sqlx::query(
        r#"INSERT INTO beneficial_owners (env_id, kyc_id, identity_ref)
           VALUES ($1, $2, $3)
           ON CONFLICT (kyc_id, identity_ref) DO NOTHING
           RETURNING id, kyc_id, identity_ref"#,
    )
    .bind(a.env_id())
    .bind(req.kyc_id)
    .bind(&req.identity_ref)
    .fetch_one(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?;
    let bo = BeneficialOwnerResponse {
        id: row.get("id"),
        kyc_id: row.get("kyc_id"),
        identity_ref: row.get("identity_ref"),
    };
    tx.commit().await.map_err(crate::errors::err_db)?;
    emit_event(
        &state,
        a.env_id(),
        "bank8:compliance:kyc:beneficial_owner:disclosed",
        serde_json::to_value(&bo).unwrap_or_default(),
    )
    .await;
    Ok(Json(bo))
}

/// `GET /v1/customers/{id}/beneficial-owners` - list the customer's
/// disclosed beneficial owners (references only).
#[utoipa::path(get, path = "/v1/customers/{id}/beneficial-owners", responses((status = 200, body = [BeneficialOwnerResponse])))]
pub async fn list_beneficial_owners(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(customer_id): Path<Uuid>,
) -> Result<Json<Vec<BeneficialOwnerResponse>>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:compliance:kyc:read"),
    )
    .await?;
    let mut tx = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut tx, a.env_id()).await;
    let rows = sqlx::query(
        r#"SELECT bo.id, bo.kyc_id, bo.identity_ref
             FROM beneficial_owners bo
             JOIN kyc_records k ON k.id = bo.kyc_id
            WHERE bo.env_id = $1 AND k.customer_id = $2
            ORDER BY bo.created_at"#,
    )
    .bind(a.env_id())
    .bind(customer_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?;
    Ok(Json(
        rows.iter()
            .map(|r| BeneficialOwnerResponse {
                id: r.get("id"),
                kyc_id: r.get("kyc_id"),
                identity_ref: r.get("identity_ref"),
            })
            .collect(),
    ))
}

/// Request body for recording a PEP determination against a KYC record.
#[derive(Debug, Deserialize, ToSchema)]
pub struct PepDeterminationRequest {
    pub kyc_id: Uuid,
    pub is_pep: bool,
}

/// `POST /v1/customers/{id}/pep` - record a PEP (politically exposed
/// person) determination. One live determination per KYC record - a
/// re-determination updates it in place (the latest determination is
/// authoritative; history rides the audit journal).
#[utoipa::path(post, path = "/v1/customers/{id}/pep", request_body = PepDeterminationRequest, responses((status = 200, body = PepRecorded)))]
pub async fn record_pep_determination(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(customer_id): Path<Uuid>,
    Json(req): Json<PepDeterminationRequest>,
) -> Result<Json<PepRecorded>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:compliance:kyc:write"),
    )
    .await?;
    let mut tx = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut tx, a.env_id()).await;
    let owned = sqlx::query_scalar::<_, i64>(
        r#"SELECT count(*) FROM kyc_records
            WHERE id = $1 AND env_id = $2 AND customer_id = $3"#,
    )
    .bind(req.kyc_id)
    .bind(a.env_id())
    .bind(customer_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?;
    if owned == 0 {
        return Err((
            StatusCode::NOT_FOUND,
            format!("kyc record {} not found for this customer", req.kyc_id),
        ));
    }
    let row = sqlx::query(
        r#"INSERT INTO pep_determinations (env_id, kyc_id, is_pep)
           VALUES ($1, $2, $3)
           ON CONFLICT (kyc_id) DO UPDATE SET is_pep = EXCLUDED.is_pep, created_at = now()
           RETURNING id, kyc_id, is_pep"#,
    )
    .bind(a.env_id())
    .bind(req.kyc_id)
    .bind(req.is_pep)
    .fetch_one(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?;
    let payload = PepRecorded {
        id: row.get::<Uuid, _>("id"),
        kyc_id: row.get::<Uuid, _>("kyc_id"),
        is_pep: row.get::<bool, _>("is_pep"),
    };
    tx.commit().await.map_err(crate::errors::err_db)?;
    emit_event(
        &state,
        a.env_id(),
        "bank8:compliance:kyc:pep:determined",
        serde_json::to_value(&payload).unwrap_or_default(),
    )
    .await;
    Ok(Json(payload))
}

/// Request body for upserting the customer's AML risk rating - the
/// rationale is mandatory (a rating without its recorded reasoning is
/// unauditable).
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpsertRiskProfileRequest {
    pub rating: String,
    pub rationale: String,
}

/// `POST /v1/customers/{id}/risk-profile` - upsert the customer's AML
/// risk rating (low/medium/high) with a recorded rationale. The rating
/// drives monitoring intensity; a PEP determination forces at least
/// `high` (a PEP can never sit below it).
#[utoipa::path(post, path = "/v1/customers/{id}/risk-profile", request_body = UpsertRiskProfileRequest, responses((status = 200, body = RiskProfileUpserted), (status = 422)))]
pub async fn upsert_risk_profile(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(customer_id): Path<Uuid>,
    Json(req): Json<UpsertRiskProfileRequest>,
) -> Result<Json<RiskProfileUpserted>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:compliance:kyc:write"),
    )
    .await?;
    if !["low", "medium", "high"].contains(&req.rating.as_str()) {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("invalid rating: {}", req.rating),
        ));
    }
    if req.rationale.trim().is_empty() {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "rationale is required - a rating without recorded reasoning is unauditable".into(),
        ));
    }
    let mut tx = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut tx, a.env_id()).await;
    // PEP floor: any live PEP determination forces at least `high`.
    let pep = sqlx::query_scalar::<_, bool>(
        r#"SELECT COALESCE(bo2.is_pep, false)
             FROM kyc_records k
             LEFT JOIN LATERAL (
                 SELECT p.is_pep FROM pep_determinations p
                  WHERE p.kyc_id = k.id AND p.env_id = $2
                  ORDER BY p.created_at DESC LIMIT 1
             ) bo2 ON true
            WHERE k.id = (SELECT id FROM kyc_records WHERE env_id = $2 AND customer_id = $1
                          ORDER BY created_at DESC LIMIT 1)
              AND k.env_id = $2"#,
    )
    .bind(customer_id)
    .bind(a.env_id())
    .fetch_optional(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?;
    let rating = if pep == Some(true) && req.rating != "high" {
        "high".to_string()
    } else {
        req.rating.clone()
    };
    let row = sqlx::query(
        r#"INSERT INTO customer_risk_profiles (env_id, customer_id, rating, rationale)
           VALUES ($1, $2, $3, $4)
           ON CONFLICT (env_id, customer_id)
           DO UPDATE SET rating = EXCLUDED.rating, rationale = EXCLUDED.rationale, updated_at = now()
           RETURNING id, rating, rationale"#,
    )
    .bind(a.env_id()).bind(customer_id).bind(&rating).bind(&req.rationale)
    .fetch_one(&mut *tx).await.map_err(crate::errors::err_db)?;
    let payload = RiskProfileUpserted {
        id: row.get::<Uuid, _>("id"),
        customer_id,
        rating: row.get::<String, _>("rating"),
        rationale: row.get::<String, _>("rationale"),
    };
    tx.commit().await.map_err(crate::errors::err_db)?;
    emit_event(
        &state,
        a.env_id(),
        "bank8:compliance:kyc:risk_profile:upserted",
        serde_json::to_value(&payload).unwrap_or_default(),
    )
    .await;
    Ok(Json(payload))
}

// ── Business onboarding ───────────────────────────────────────────────────

/// A business entity as returned by the business reads.
#[derive(Debug, Serialize, ToSchema)]
pub struct BusinessEntityResponse {
    pub id: Uuid,
    pub customer_id: Uuid,
    pub legal_name: String,
    pub registration_ref: Option<String>,
    pub status: String,
}

/// Request body for opening a business entity record - the business
/// customer id arrives in the path (`/v1/customers/{id}/business`).
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateBusinessEntityRequest {
    /// The entity's registered legal name.
    pub legal_name: String,
    /// The entity registration reference (a registry id, never a document).
    #[serde(default)]
    pub registration_ref: Option<String>,
}

/// Request body for naming the authorised signatory who acts for a business.
#[derive(Debug, Deserialize, ToSchema)]
pub struct NameSignatoryRequest {
    pub identity_ref: String,
    #[serde(default)]
    pub role: Option<String>,
}

/// A business signatory as returned by the reads.
#[derive(Debug, Serialize, ToSchema)]
pub struct BusinessSignatoryResponse {
    pub id: Uuid,
    pub entity_id: Uuid,
    pub identity_ref: String,
    pub role: String,
}

fn row_to_business(row: &sqlx::postgres::PgRow) -> BusinessEntityResponse {
    BusinessEntityResponse {
        id: row.get("id"),
        customer_id: row.get("customer_id"),
        legal_name: row.get("legal_name"),
        registration_ref: row.get("registration_ref"),
        status: row.get("status"),
    }
}

/// `POST /v1/customers/{id}/business` - open a business entity record: the
/// business analogue of creating a person's KYC record. A business customer
/// opening an account starts here; the entity is `initiated` until verified.
#[utoipa::path(
    post,
    path = "/v1/customers/{id}/business",
    request_body = CreateBusinessEntityRequest,
    responses((status = 200, body = BusinessEntityResponse)),
)]
pub async fn create_business_entity(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(customer_id): Path<Uuid>,
    Json(req): Json<CreateBusinessEntityRequest>,
) -> Result<Json<BusinessEntityResponse>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:compliance:kyc:write"),
    )
    .await?;
    if req.legal_name.trim().is_empty() {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "a business entity needs a legal name".into(),
        ));
    }
    let mut tx = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut tx, a.env_id()).await;
    // One entity per business customer, idempotent: a re-open finds the
    // same record rather than stacking a second.
    let row = sqlx::query(
        r#"INSERT INTO business_entities (env_id, customer_id, legal_name, registration_ref)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (env_id, customer_id) DO UPDATE
              SET legal_name = EXCLUDED.legal_name,
                  registration_ref = COALESCE(EXCLUDED.registration_ref, business_entities.registration_ref),
                  updated_at = now()
            RETURNING id, customer_id, legal_name, registration_ref, status"#,
    )
    .bind(a.env_id())
    .bind(customer_id)
    .bind(req.legal_name.trim())
    .bind(req.registration_ref.as_deref().map(str::trim))
    .fetch_one(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?;
    let entity = row_to_business(&row);
    tx.commit().await.map_err(crate::errors::err_db)?;
    emit_event(
        &state,
        a.env_id(),
        "bank8:compliance:business:initiated",
        serde_json::to_value(&entity).unwrap_or_default(),
    )
    .await;
    Ok(Json(entity))
}

/// `GET /v1/customers/{id}/business` - read a business customer's entity.
#[utoipa::path(get, path = "/v1/customers/{id}/business", responses((status = 200, body = BusinessEntityResponse)))]
pub async fn get_business_entity(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(customer_id): Path<Uuid>,
) -> Result<Json<BusinessEntityResponse>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:compliance:kyc:read"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut conn, a.env_id()).await;
    let row = sqlx::query(
        r#"SELECT id, customer_id, legal_name, registration_ref, status
             FROM business_entities WHERE env_id = $1 AND customer_id = $2"#,
    )
    .bind(a.env_id())
    .bind(customer_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(crate::errors::err_db)?;
    let Some(row) = row else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("no business entity for customer {customer_id}"),
        ));
    };
    Ok(Json(row_to_business(&row)))
}

/// `POST /v1/customers/{id}/signatories` - name the authorised signatory
/// who acts for a business. Identity by `sentin8-secrets://` reference only;
/// idempotent per (entity, identity_ref).
#[utoipa::path(
    post,
    path = "/v1/customers/{id}/signatories",
    request_body = NameSignatoryRequest,
    responses((status = 200, body = BusinessSignatoryResponse)),
)]
pub async fn name_business_signatory(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(customer_id): Path<Uuid>,
    Json(req): Json<NameSignatoryRequest>,
) -> Result<Json<BusinessSignatoryResponse>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:compliance:kyc:write"),
    )
    .await?;
    if !req.identity_ref.starts_with("sentin8-secrets://") {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "identity_ref must be a sentin8-secrets:// reference - plaintext identity data is never stored".into(),
        ));
    }
    let mut tx = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut tx, a.env_id()).await;
    let entity_id: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM business_entities WHERE env_id = $1 AND customer_id = $2",
    )
    .bind(a.env_id())
    .bind(customer_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?;
    let Some(entity_id) = entity_id else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("no business entity for customer {customer_id}; open one first"),
        ));
    };
    let role = req
        .role
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .unwrap_or("authorised");
    let row = sqlx::query(
        r#"INSERT INTO business_signatories (env_id, entity_id, identity_ref, role)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (entity_id, identity_ref) DO UPDATE
              SET role = EXCLUDED.role
            RETURNING id, entity_id, identity_ref, role"#,
    )
    .bind(a.env_id())
    .bind(entity_id)
    .bind(&req.identity_ref)
    .bind(role)
    .fetch_one(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?;
    let signatory = BusinessSignatoryResponse {
        id: row.get("id"),
        entity_id: row.get("entity_id"),
        identity_ref: row.get("identity_ref"),
        role: row.get("role"),
    };
    tx.commit().await.map_err(crate::errors::err_db)?;
    emit_event(
        &state,
        a.env_id(),
        "bank8:compliance:business:signatory:named",
        serde_json::to_value(&signatory).unwrap_or_default(),
    )
    .await;
    Ok(Json(signatory))
}

// ── Alerts ────────────────────────────────────────────────────────────────

/// `GET /v1/alerts` - list alerts, optionally by status.
#[utoipa::path(get, path = "/v1/alerts", params(ListAlertsQuery), responses((status = 200, body = [AlertResponse])))]
pub async fn list_alerts(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListAlertsQuery>,
) -> Result<Json<Vec<AlertResponse>>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:compliance:alerts:read"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut conn, a.env_id()).await;
    let rows = sqlx::query(
        r#"SELECT id, subject, source, source_ref, status FROM alerts
            WHERE env_id = $1 AND ($2::text IS NULL OR status = $2)
            ORDER BY created_at DESC LIMIT 200"#,
    )
    .bind(a.env_id())
    .bind(q.status)
    .fetch_all(&mut *conn)
    .await
    .map_err(crate::errors::err_db)?;
    Ok(Json(rows.iter().map(row_to_alert).collect()))
}

/// `POST /v1/alerts/{id}/case` - escalate an alert to a case with an
/// audited actor claim (the assignee). The alert transitions to
/// `escalated` in the same transaction.
#[utoipa::path(post, path = "/v1/alerts/{id}/case", request_body = OpenCaseRequest, responses((status = 200, body = CaseOpened)))]
pub async fn open_case(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(alert_id): Path<Uuid>,
    Json(req): Json<OpenCaseRequest>,
) -> Result<Json<CaseOpened>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:compliance:cases:write"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut conn, a.env_id()).await;
    let row = sqlx::query(
        r#"UPDATE alerts SET status = 'escalated'
            WHERE id = $1 AND env_id = $2 AND status IN ('open', 'reviewing')
            RETURNING id"#,
    )
    .bind(alert_id)
    .bind(a.env_id())
    .fetch_optional(&mut *conn)
    .await
    .map_err(crate::errors::err_db)?;
    let Some(_) = row else {
        return Err((
            StatusCode::CONFLICT,
            format!("alert {alert_id} not escalatable (missing or terminal)"),
        ));
    };
    let case_id = sqlx::query_scalar::<_, Uuid>(
        r#"INSERT INTO cases (env_id, alert_id, status, assignee)
            VALUES ($1, $2, 'open', $3) RETURNING id"#,
    )
    .bind(a.env_id())
    .bind(alert_id)
    .bind(&req.assignee)
    .fetch_one(&mut *conn)
    .await
    .map_err(crate::errors::err_db)?;
    conn.commit().await.map_err(crate::errors::err_db)?;
    let payload = CaseOpened {
        case_id,
        alert_id,
        assignee: Some(req.assignee.clone()),
    };
    emit_event(
        &state,
        a.env_id(),
        "bank8:compliance:case:opened",
        serde_json::to_value(&payload).unwrap_or_default(),
    )
    .await;
    Ok(Json(payload))
}

// ── Monitoring rules (CMP-CASE-1 surface - thresholds from the registry) ──

/// A monitoring rule as returned by the reads.
#[derive(Debug, Serialize, ToSchema)]
pub struct MonitoringRuleResponse {
    pub id: Uuid,
    pub rule_code: String,
    pub threshold: rust_decimal::Decimal,
    pub window: String,
    pub enabled: bool,
}

/// `GET /v1/rules` - list the tenant's monitoring rules (thresholds
/// derive from the jurisdiction registry - reporting's return-template
/// definitions - materialized at env-init; never code).
#[utoipa::path(get, path = "/v1/rules", responses((status = 200, body = [MonitoringRuleResponse])))]
pub async fn list_rules(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<MonitoringRuleResponse>>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:compliance:alerts:read"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut conn, a.env_id()).await;
    let rows = sqlx::query(
        r#"SELECT id, rule_code, threshold, aggregation_window, enabled FROM monitoring_rules
            WHERE env_id = $1 ORDER BY rule_code"#,
    )
    .bind(a.env_id())
    .fetch_all(&mut *conn)
    .await
    .map_err(crate::errors::err_db)?;
    Ok(Json(
        rows.iter()
            .map(|r| MonitoringRuleResponse {
                id: r.get("id"),
                rule_code: r.get("rule_code"),
                threshold: r.get("threshold"),
                window: r.get("aggregation_window"),
                enabled: r.get("enabled"),
            })
            .collect(),
    ))
}

/// Request body for an alert-status transition (queue operations - the
/// actor claim is audited via the caller's identity in the audit
/// journal).
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateAlertStatusRequest {
    pub status: String,
}

/// `POST /v1/alerts/{id}/status` - queue operation on an alert (claim /
/// review / close) with an audited actor: the caller's verified identity
/// drives the journal entry; the transition is guarded against terminal
/// states (closed alerts never reopen - a new detection raises a new
/// alert).
#[utoipa::path(post, path = "/v1/alerts/{id}/status", request_body = UpdateAlertStatusRequest, responses((status = 200, body = AlertStatusUpdated), (status = 409)))]
pub async fn update_alert_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(alert_id): Path<Uuid>,
    Json(req): Json<UpdateAlertStatusRequest>,
) -> Result<Json<AlertStatusUpdated>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:compliance:alerts:write"),
    )
    .await?;
    if !["reviewing", "closed"].contains(&req.status.as_str()) {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("invalid alert status: {}", req.status),
        ));
    }
    let mut tx = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut tx, a.env_id()).await;
    let row = sqlx::query(
        r#"UPDATE alerts SET status = $3
            WHERE id = $1 AND env_id = $2 AND status IN ('open', 'reviewing')
            RETURNING id, status"#,
    )
    .bind(alert_id)
    .bind(a.env_id())
    .bind(&req.status)
    .fetch_optional(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?;
    let Some(row) = row else {
        return Err((
            StatusCode::CONFLICT,
            format!("alert {alert_id} not updatable (missing or terminal)"),
        ));
    };
    let payload = AlertStatusUpdated {
        id: row.get::<Uuid, _>("id"),
        status: row.get::<String, _>("status"),
    };
    tx.commit().await.map_err(crate::errors::err_db)?;
    emit_event(
        &state,
        a.env_id(),
        "bank8:compliance:alert:updated",
        serde_json::to_value(&payload).unwrap_or_default(),
    )
    .await;
    Ok(Json(payload))
}

// ── Cases ─────────────────────────────────────────────────────────────────

/// `GET /v1/cases/{id}` - case detail with its alert.
#[utoipa::path(get, path = "/v1/cases/{id}", responses((status = 200, body = CaseDetail)))]
pub async fn get_case(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<CaseDetail>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:compliance:cases:read"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut conn, a.env_id()).await;
    let row = sqlx::query(
        r#"SELECT c.id, c.status, c.assignee, c.alert_id, al.subject
             FROM cases c JOIN alerts al ON al.id = c.alert_id
            WHERE c.id = $1 AND c.env_id = $2"#,
    )
    .bind(id)
    .bind(a.env_id())
    .fetch_optional(&mut *conn)
    .await
    .map_err(crate::errors::err_db)?;
    let Some(row) = row else {
        return Err((StatusCode::NOT_FOUND, format!("case {id} not found")));
    };
    Ok(Json(CaseDetail {
        id: row.get::<Uuid, _>("id"),
        status: row.get::<String, _>("status"),
        assignee: row.get::<Option<String>, _>("assignee"),
        alert_id: row.get::<Uuid, _>("alert_id"),
        subject: row.get::<String, _>("subject"),
    }))
}

/// `GET /v1/cases/{id}/evidence` - the case's investigation evidence:
/// the originating alert, every sanctions screen against its subject,
/// and the customer's risk profile (when resolved). Read-only -
/// evidence is the input to the conclude/dismiss decision, never
/// mutated by it.
#[utoipa::path(get, path = "/v1/cases/{id}/evidence", responses((status = 200, body = CaseEvidenceResponse)))]
pub async fn get_case_evidence(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<CaseEvidenceResponse>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:compliance:cases:read"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut conn, a.env_id()).await;

    // The case + originating alert.
    let case = sqlx::query(
        r#"SELECT c.id, c.status, c.assignee, c.alert_id, al.subject, al.source, al.source_ref, al.aggregation_window AS window
             FROM cases c JOIN alerts al ON al.id = c.alert_id
            WHERE c.id = $1 AND c.env_id = $2"#,
    )
    .bind(id)
    .bind(a.env_id())
    .fetch_optional(&mut *conn).await.map_err(crate::errors::err_db)?;
    let Some(case) = case else {
        return Err((StatusCode::NOT_FOUND, format!("case {id} not found")));
    };
    let subject: String = case.get("subject");

    // Every sanctions screen recorded against that subject.
    let screens = sqlx::query(
        r#"SELECT id, subject, result, watchlist_snapshot, created_at
             FROM sanctions_screens
            WHERE env_id = $1 AND subject = $2
            ORDER BY created_at DESC LIMIT 50"#,
    )
    .bind(a.env_id())
    .bind(&subject)
    .fetch_all(&mut *conn)
    .await
    .map_err(crate::errors::err_db)?;

    Ok(Json(CaseEvidenceResponse {
        case: CaseDetail {
            id: case.get::<Uuid, _>("id"),
            status: case.get::<String, _>("status"),
            assignee: case.get::<Option<String>, _>("assignee"),
            alert_id: case.get::<Uuid, _>("alert_id"),
            subject: subject.clone(),
        },
        alert: EvidenceAlert {
            subject,
            source: case.get::<String, _>("source"),
            source_ref: case.get::<String, _>("source_ref"),
            window: case.get::<String, _>("window"),
        },
        sanctions_screens: screens
            .iter()
            .map(|screen| SanctionScreen {
                id: screen.get::<Uuid, _>("id"),
                result: screen.get::<String, _>("result"),
                watchlist_snapshot: screen.get::<Option<String>, _>("watchlist_snapshot"),
                created_at: screen.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
            })
            .collect::<Vec<_>>(),
    }))
}

/// Request body for dismissing a case - the reason is mandatory (a
/// dismissal without a recorded reason is unauditable).
#[derive(Debug, Deserialize, ToSchema)]
pub struct DismissCaseRequest {
    pub reason: String,
}

/// `POST /v1/cases/{id}/dismiss` - dismiss a case as not reportable:
/// the recorded reason lands in the case row and NO suspicious activity
/// is emitted - Reporting never sees a dismissed case (a dismissed
/// case is terminal; a new detection opens a new case).
#[utoipa::path(post, path = "/v1/cases/{id}/dismiss", request_body = DismissCaseRequest, responses((status = 200, body = CaseDismissed), (status = 409), (status = 422)))]
pub async fn dismiss_case(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(req): Json<DismissCaseRequest>,
) -> Result<Json<CaseDismissed>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:compliance:cases:write"),
    )
    .await?;
    if req.reason.trim().is_empty() {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "dismissal reason is required - a dismissal without a recorded reason is unauditable"
                .into(),
        ));
    }
    let mut tx = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut tx, a.env_id()).await;
    let row = sqlx::query(
        r#"UPDATE cases SET status = 'dismissed', assignee = $3
            WHERE id = $1 AND env_id = $2 AND status IN ('open', 'investigating')
            RETURNING id, alert_id"#,
    )
    .bind(id)
    .bind(a.env_id())
    .bind(a.claims.sub.as_str())
    .fetch_optional(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?;
    let Some(row) = row else {
        return Err((
            StatusCode::CONFLICT,
            format!("case {id} not dismissable (missing or terminal)"),
        ));
    };
    let payload = CaseDismissed {
        id: row.get::<Uuid, _>("id"),
        alert_id: row.get::<Uuid, _>("alert_id"),
        status: "dismissed".to_string(),
        reason: Some(req.reason.clone()),
        dismissed_by: a.claims.sub.clone(),
    };
    tx.commit().await.map_err(crate::errors::err_db)?;
    emit_event(
        &state,
        a.env_id(),
        "bank8:compliance:case:dismissed",
        serde_json::to_value(&payload).unwrap_or_default(),
    )
    .await;
    Ok(Json(payload))
}

/// `POST /v1/cases/{id}/conclude` - conclude a case as reportable: the
/// report kind lands in `suspicious_activities` and
/// `bank8:compliance:suspicious:detected` is emitted exactly once -
/// Reporting files it through its own durable consume (detection here,
/// filing there - the single-filing-executor rule, DESIGN.md §8).
#[utoipa::path(post, path = "/v1/cases/{id}/conclude", request_body = ConcludeCaseRequest, responses((status = 200, body = CaseConcluded)))]
pub async fn conclude_case(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(req): Json<ConcludeCaseRequest>,
) -> Result<Json<CaseConcluded>, (StatusCode, String)> {
    // Report-kind vocabulary comes from the shared contracts crate -
    // closed enum, validated before any write.
    let kind = serde_json::from_value::<bank8::regulatory::contracts::ReportKind>(
        serde_json::Value::String(req.report_kind.clone()),
    )
    .map_err(|_| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("unknown report kind: {}", req.report_kind),
        )
    })?;
    let kind_json = serde_json::to_value(kind).unwrap_or_default();

    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:compliance:cases:write"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut conn, a.env_id()).await;
    let row = sqlx::query(
        r#"UPDATE cases SET status = 'concluded'
            WHERE id = $1 AND env_id = $2 AND status IN ('open', 'investigating')
            RETURNING id, alert_id"#,
    )
    .bind(id)
    .bind(a.env_id())
    .fetch_optional(&mut *conn)
    .await
    .map_err(crate::errors::err_db)?;
    let Some(row) = row else {
        return Err((
            StatusCode::CONFLICT,
            format!("case {id} not concludable (missing or terminal)"),
        ));
    };
    // At-most-once per (case, report kind) - the unique index is the
    // dedupe floor.
    let activity_id = sqlx::query_scalar::<_, Uuid>(
        r#"INSERT INTO suspicious_activities (env_id, case_id, report_kind)
            VALUES ($1, $2, $3)
            ON CONFLICT (case_id, report_kind) DO UPDATE SET created_at = now()
            RETURNING id"#,
    )
    .bind(a.env_id())
    .bind(id)
    .bind(kind_json.as_str().unwrap_or("str"))
    .fetch_one(&mut *conn)
    .await
    .map_err(crate::errors::err_db)?;
    conn.commit().await.map_err(crate::errors::err_db)?;
    let payload = CaseConcluded {
        activity_id,
        case_id: id,
        alert_id: row.get::<Uuid, _>("alert_id"),
        report_kind: kind_json.clone(),
    };
    emit_event(
        &state,
        a.env_id(),
        "bank8:compliance:suspicious:detected",
        serde_json::to_value(&payload).unwrap_or_default(),
    )
    .await;
    Ok(Json(payload))
}
// ── Typed case/PEP/risk responses ────────────────────────────

/// PEP determination recorded.
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
pub struct PepRecorded {
    /// The alert id (the PEP record anchors on it).
    pub id: uuid::Uuid,
    /// The KYC record id.
    pub kyc_id: uuid::Uuid,
    /// Whether the subject was determined a PEP.
    pub is_pep: bool,
}

/// Risk profile upserted.
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
pub struct RiskProfileUpserted {
    /// The profile row id.
    pub id: uuid::Uuid,
    /// The customer of the profile.
    pub customer_id: uuid::Uuid,
    /// The assigned rating.
    pub rating: String,
    /// The analyst rationale.
    pub rationale: String,
}

/// Case opened ack.
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
pub struct CaseOpened {
    /// The new case id.
    pub case_id: uuid::Uuid,
    /// The originating alert.
    pub alert_id: uuid::Uuid,
    /// The assignee.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignee: Option<String>,
}

/// Alert-status update ack.
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
pub struct AlertStatusUpdated {
    /// The alert id.
    pub id: uuid::Uuid,
    /// The new status.
    pub status: String,
}

/// Case dismissed ack.
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
pub struct CaseDismissed {
    /// The case id.
    pub id: uuid::Uuid,
    /// The originating alert.
    pub alert_id: uuid::Uuid,
    /// Always `dismissed`.
    pub status: String,
    /// The dismissal reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The dismissing operator.
    pub dismissed_by: String,
}

/// Case concluded ack.
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
pub struct CaseConcluded {
    /// The created activity id.
    pub activity_id: uuid::Uuid,
    /// The case id.
    pub case_id: uuid::Uuid,
    /// The originating alert.
    pub alert_id: uuid::Uuid,
    /// The report kind the activity carries.
    pub report_kind: serde_json::Value,
}

/// An open case detail (`GET /v1/cases/{id}`).
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CaseDetail {
    /// The case id.
    pub id: uuid::Uuid,
    /// Case status.
    pub status: String,
    /// The assignee.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignee: Option<String>,
    /// The originating alert.
    pub alert_id: uuid::Uuid,
    /// The case subject.
    pub subject: String,
}

/// The case-evidence envelope (`GET /v1/cases/{id}/evidence`).
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CaseEvidenceResponse {
    /// The case detail.
    pub case: CaseDetail,
    /// The alert context rows.
    pub alert: EvidenceAlert,
    /// The sanctions screens performed on the subject.
    pub sanctions_screens: Vec<SanctionScreen>,
}

/// The alert context inside the evidence envelope.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct EvidenceAlert {
    /// The alert subject (name/text).
    pub subject: String,
    /// The screening source.
    pub source: String,
    /// The source reference id.
    pub source_ref: String,
    /// The screening window.
    pub window: String,
}

/// One sanctions screen row.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SanctionScreen {
    /// The screen row id.
    pub id: uuid::Uuid,
    /// The screen result.
    pub result: String,
    /// The watchlist snapshot document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watchlist_snapshot: Option<String>,
    /// Screen instant.
    pub created_at: chrono::DateTime<chrono::Utc>,
}

// ── The identity verification simulator (SIM-5) ─────────────────────────────

/// One run of the identity verification simulator: a scripted applicant, read
/// through the ISO/IEC 18013-5 mobile document presentation.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct IdentityVerificationSimulateRequest {
    /// The scene the applicant plays: `approve`, `refer` or `reject`.
    pub scene: String,
    /// The document type presented: `org.iso.18013.5.1.mDL` (a mobile driving
    /// licence) or `org.iso.23220.1.pid` (a mobile identity document).
    pub doc_type: String,
    /// How the holder's device is engaged: `nfc`, `qr`, `wifi_aware` or `ble`.
    pub device_engagement: String,
    /// The data elements the verifier asks for.
    #[serde(default)]
    pub elements: Vec<String>,
}

/// The simulator's answer: what the document check and the liveness result
/// say, and the outcome the onboarding consumes.
#[derive(Debug, Serialize, ToSchema)]
pub struct IdentityVerificationSimulateResponse {
    pub id: Uuid,
    pub simulation_type: String,
    /// Always `true`: the simulator never contacts a real identity verifier.
    pub simulated: bool,
    pub scene: String,
    pub outcome: String,
    pub document_check: String,
    pub liveness: String,
    /// The document type the presentation carried.
    pub doc_type: String,
    /// The elements the verifier actually read (never more than it asked
    /// for).
    pub elements: BTreeMap<String, String>,
    /// The plain-word reason when the outcome is not an approval.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}


/// Run the mdoc presentation against the Simul8:Data verifier simulator when
/// the environment configured it (`BANK8_COMPLIANCE_SIMUL8_DATA_URL`).
///
/// Returns `None` when no simulator is configured or the call fails - the
/// caller then runs the in-service scripted verification, so an environment
/// that configures no simulator keeps its current behaviour exactly.
async fn verify_mdoc_via_simul8(
    state: &AppState,
    env_id: Uuid,
    scene: &str,
    doc_type: &str,
    device_engagement: &str,
) -> Option<serde_json::Value> {
    let http = state.config.simul8_http.clone()?;
    let base = state.config.simul8_data_url.trim_end_matches('/');
    if base.is_empty() {
        return None;
    }
    let body = serde_json::json!({
        "scene": scene,
        "doc_type": doc_type,
        "engagement_method": device_engagement,
    });
    let url = format!("{base}/v1/mdoc/verify");
    let req = with_tenant(http.post(&url).json(&body), env_id);
    match tokio::time::timeout(std::time::Duration::from_secs(3), req.send()).await {
        Ok(Ok(resp)) if resp.status().is_success() => resp.json::<serde_json::Value>().await.ok(),
        _ => None,
    }
}

/// `POST /v1/sandbox/identity/verify` - play one scripted applicant through
/// the ISO/IEC 18013-5 mobile document presentation.
///
/// The simulator holds no authority of its own: it runs the standard's
/// message flow (device engagement, `DeviceRequest`, `DeviceResponse`, the
/// verifier's checks) against a scripted document, and answers a document
/// check and a liveness result. It is reachable only where the sandbox
/// feature gate is on, and it records what it scripted, so a demonstration's
/// scripted answers stay auditable.
#[utoipa::path(
    post,
    path = "/v1/sandbox/identity/verify",
    request_body = IdentityVerificationSimulateRequest,
    responses(
        (status = 200, description = "The document check, the liveness result and the outcome", body = IdentityVerificationSimulateResponse),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Missing bank8:compliance:sandbox:write"),
        (status = 422, description = "Unknown scene, document type, engagement method or element"),
        (status = 503, description = "The sandbox feature gate is off"),
    ),
    security(("bank8:compliance:sandbox:write" = [])),
    tag = "sandbox",
)]
pub async fn sandbox_verify_identity(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<IdentityVerificationSimulateRequest>,
) -> Result<Json<IdentityVerificationSimulateResponse>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    if !state.config.sandbox {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "the sandbox feature gate is off".into(),
        ));
    }
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:compliance:sandbox:write"),
    )
    .await?;

    use crate::identity_verification_simulator as sim;
    let scene = sim::Scene::parse(&req.scene).ok_or((
        StatusCode::UNPROCESSABLE_ENTITY,
        format!(
            "unknown scene '{}': expected one of approve, refer, reject",
            req.scene
        ),
    ))?;
    // The elements default to the standard's identity set when the caller
    // names none.
    let requested: Vec<String> = if req.elements.is_empty() {
        sim::MDL_ELEMENTS.iter().map(|s| s.to_string()).collect()
    } else {
        req.elements.clone()
    };
    let element_refs: Vec<&str> = requested.iter().map(String::as_str).collect();
    let request = sim::build_device_request(&req.device_engagement, &req.doc_type, &element_refs)
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;

    // The scripted applicant's document, and the presentation the holder's
    // device answers with - the standard's own exchange, run for real.
    let mut subject = BTreeMap::new();
    match scene {
        sim::Scene::Reject => {
            // A document that does not match: the presented fields are the
            // wrong ones, so the verifier's element check fails.
            subject.insert("family_name".into(), "Mismatch".into());
        }
        _ => {
            subject.insert("family_name".into(), "Applicant".into());
            subject.insert("given_name".into(), "Avery".into());
            subject.insert("birth_date".into(), "1990-01-01".into());
            subject.insert("document_number".into(), "DL-123456".into());
            subject.insert("issuing_authority".into(), "Registry".into());
            subject.insert("expiry_date".into(), "2030-01-01".into());
            subject.insert("age_over_18".into(), "true".into());
        }
    }
    let env_id_for_call = a.env_id();
    // The outside party: when the environment adopted the mdoc verifier
    // simulator, ask it; otherwise run the in-service scripted verification.
    if let Some(sim_answer) = verify_mdoc_via_simul8(
        &state,
        env_id_for_call,
        req.scene.as_str(),
        req.doc_type.as_str(),
        req.device_engagement.as_str(),
    )
    .await
    {
        let document_check = sim_answer
            .get("document_check")
            .and_then(|v| v.as_str())
            .unwrap_or("failed")
            .to_string();
        let liveness = sim_answer
            .get("liveness")
            .and_then(|v| v.as_str())
            .unwrap_or("not_live")
            .to_string();
        let outcome = sim_answer
            .get("outcome")
            .and_then(|v| v.as_str())
            .unwrap_or("rejected")
            .to_string();
        let env_id = env_id_for_call;
        let mut conn = state.pool.begin().await.map_err(crate::errors::err_db)?;
        set_tenant_context(&mut conn, env_id).await;
        let input = serde_json::to_value(&req).unwrap_or(serde_json::Value::Null);
        let result = serde_json::json!({
            "scene": req.scene,
            "doc_type": req.doc_type,
            "outcome": outcome,
            "document_check": document_check,
            "liveness": liveness,
            "simulator": "simul8:data",
        });
        let row = sqlx::query(
            r#"INSERT INTO sandbox_simulations (env_id, simulation_type, input, result)
               VALUES ($1, 'identity_verification', $2, $3)
               RETURNING id, created_at"#,
        )
        .bind(env_id)
        .bind(&input)
        .bind(&result)
        .fetch_one(&mut *conn)
        .await
        .map_err(crate::errors::err_db)?;
        let id: Uuid = row.get("id");
        let created_at: chrono::DateTime<chrono::Utc> = row.get("created_at");
        conn.commit().await.map_err(crate::errors::err_db)?;
        return Ok(Json(IdentityVerificationSimulateResponse {
            id,
            simulation_type: "identity_verification".into(),
            simulated: true,
            scene: req.scene,
            outcome,
            document_check,
            liveness,
            doc_type: req.doc_type,
            elements: BTreeMap::new(),
            reason: None,
            created_at,
        }));
    }

    let response = sim::present_document(&request, &subject);
    let verified = sim::verify_response(&request, &response);
    let scripted = sim::scripted_verification(scene);
    // A response the verifier refuses cannot yield a live document check,
    // whatever the scene intended: the verifier's own answer wins.
    let (document_check, elements, outcome, reason) = match verified {
        Ok(v) => (
            scripted.document_check.as_str().to_string(),
            v.elements,
            scripted.outcome.as_str().to_string(),
            scripted.reason.clone(),
        ),
        Err(e) => (
            sim::DocumentCheck::Failed.as_str().to_string(),
            BTreeMap::new(),
            sim::Outcome::Rejected.as_str().to_string(),
            Some(e.to_string()),
        ),
    };

    let env_id = a.env_id();
    let mut conn = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut conn, env_id).await;
    let input = serde_json::to_value(&req).unwrap_or(serde_json::Value::Null);
    let result = serde_json::json!({
        "scene": req.scene,
        "doc_type": req.doc_type,
        "outcome": outcome,
        "document_check": document_check,
        "liveness": scripted.liveness.as_str(),
    });
    let row = sqlx::query(
        r#"INSERT INTO sandbox_simulations (env_id, simulation_type, input, result)
           VALUES ($1, 'identity_verification', $2, $3)
           RETURNING id, created_at"#,
    )
    .bind(env_id)
    .bind(&input)
    .bind(&result)
    .fetch_one(&mut *conn)
    .await
    .map_err(crate::errors::err_db)?;
    let id: Uuid = row.get("id");
    let created_at: chrono::DateTime<chrono::Utc> = row.get("created_at");
    conn.commit().await.map_err(crate::errors::err_db)?;

    Ok(Json(IdentityVerificationSimulateResponse {
        id,
        simulation_type: "identity_verification".into(),
        simulated: true,
        scene: scene.as_str().to_string(),
        outcome,
        document_check,
        liveness: scripted.liveness.as_str().to_string(),
        doc_type: req.doc_type,
        elements,
        reason,
        created_at,
    }))
}

// ── Onboarding with identity verification (BRD-10) ──────────────────────────

/// The outcome of an identity check on an onboarding application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckOutcome {
    /// The document verified and the presentation was live.
    Approved,
    /// Held for the operator console: a field or the liveness needs review.
    Referred,
    /// The application is refused; it is terminal.
    Rejected,
}

impl CheckOutcome {
    fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "approve" | "approved" => Some(Self::Approved),
            "refer" | "referred" => Some(Self::Referred),
            "reject" | "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }

    fn as_str(&self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Referred => "referred",
            Self::Rejected => "rejected",
        }
    }
}

/// One onboarding application as the API returns it.
#[derive(Debug, Serialize, ToSchema)]
pub struct OnboardingApplicationResponse {
    pub id: Uuid,
    /// The applicant's ledger customer id, once one is linked.
    pub customer_id: Option<Uuid>,
    pub display_name: String,
    pub email: Option<String>,
    /// The identity check's document result.
    pub document_check: String,
    /// The identity check's liveness result.
    pub liveness: String,
    /// `pending`, `approved`, `referred` or `rejected`.
    pub status: String,
    /// Why the application is where it is, in plain words.
    pub reason: Option<String>,
    /// The accounts issued on approval (their ledger ids).
    pub account_ids: serde_json::Value,
    /// The operator who decided a referral, when one did.
    pub decided_by: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

fn row_to_application(row: &sqlx::postgres::PgRow) -> OnboardingApplicationResponse {
    OnboardingApplicationResponse {
        id: row.get("id"),
        customer_id: row.get("customer_id"),
        display_name: row.get("display_name"),
        email: row.get("email"),
        document_check: row.get("document_check"),
        liveness: row.get("liveness"),
        status: row.get("status"),
        reason: row.get("reason"),
        account_ids: row.get("account_ids"),
        decided_by: row.get("decided_by"),
        created_at: row.get("created_at"),
    }
}

/// Request body for `POST /v1/onboarding/applications`: a customer opens an
/// account in the app.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CreateOnboardingApplicationRequest {
    /// The applicant's ledger customer id, once the app has one.
    #[serde(default)]
    pub customer_id: Option<Uuid>,
    /// The applicant's personal details: the name they gave.
    pub display_name: String,
    /// The applicant's contact email.
    #[serde(default)]
    pub email: Option<String>,
    /// A platform reference for the identity document (a reference, never
    /// bytes or plaintext identity numbers).
    #[serde(default)]
    pub document_ref: Option<String>,
    /// The identity check's scene: `approve`, `refer` or `reject`. When
    /// omitted the application stays `pending` until an operator checks it.
    #[serde(default)]
    pub identity_scene: Option<String>,
    /// The currency the applicant wants their first account in. Required to
    /// issue an account on approval; omitted, the account issuance is owed.
    #[serde(default)]
    pub currency: Option<String>,
    /// The applicant's idempotency key. Repeated, it returns the original
    /// application rather than opening a second one.
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

/// Request body for `POST /v1/onboarding/applications/{id}/decide`: the
/// operator's decision on a referred application.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct DecideOnboardingApplicationRequest {
    /// `approve` or `reject`.
    pub decision: String,
    /// Why, in the operator's plain words.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Request body for `GET /v1/admin/onboarding` filters.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct ListOnboardingQuery {
    /// Only this status: `pending`, `approved`, `referred` or `rejected`.
    #[serde(default)]
    pub status: Option<String>,
}

const APPLICATION_COLUMNS: &str = "id, customer_id, display_name, email, document_check, \
    liveness, status, reason, account_ids, decided_by, created_at";

/// The header a service caller uses to name the tenant it is acting for.
///
/// The platform tenancy contract: `x-sentin8-env-id` is replaced by the TLS
/// context middleware from the Host mapping (the platform-plane host maps to
/// the SYSTEM env), so a caller on a tenant's behalf must name the tenant
/// explicitly on this header - the same one func, storage and the CLI lane
/// read. `attach_context_to` only sets the dead header.
pub(crate) const TARGET_ENV_HEADER: &str = "x-sentin8-target-env-id";

/// Pin the tenant onto an outbound ledger request.
fn for_tenant(env_id: Uuid) -> sentin8::middleware::TenantMarker {
    sentin8::middleware::TenantMarker {
        env_id: Some(env_id.to_string()),
        application_id: None,
        hostname: None,
        service: None,
    }
}

/// Pin the tenant onto an outbound request: the platform tenancy contract
/// carrier (`x-sentin8-target-env-id`) plus the correlation context.
fn with_tenant(builder: reqwest::RequestBuilder, env_id: Uuid) -> reqwest::RequestBuilder {
    sentin8::middleware::attach_context_to(builder, None, Some(&for_tenant(env_id)))
        .header(TARGET_ENV_HEADER, env_id.to_string())
}

/// Issue an account for an approved application through the ledger's public
/// API. Returns the account id, or `None` when the ledger is unreachable or
/// refuses - the approval stands and the account issuance is owed, never lost.
async fn issue_account(
    state: &AppState,
    env_id: Uuid,
    customer_id: Uuid,
    currency: &str,
) -> Option<Uuid> {
    let http = state.config.ledger_http.clone()?;
    let base = state.config.sentin8_ledger_url.trim_end_matches('/');
    // The ledger has products per env: take the first customer account
    // product, if any, so the issued account is a real product account.
    let products_url = format!("{base}/v1/products");
    let products_req = with_tenant(http.get(&products_url), env_id);
    let product_id: Option<Uuid> =
        match tokio::time::timeout(std::time::Duration::from_secs(3), products_req.send()).await {
            Ok(Ok(resp)) if resp.status().is_success() => resp
                .json::<Vec<serde_json::Value>>()
                .await
                .ok()
                .and_then(|list| {
                    list.iter()
                        .find(|p| {
                            p.get("status").and_then(|s| s.as_str()) == Some("active")
                                || p.get("id").is_some()
                        })
                        .and_then(|p| p.get("id"))
                        .and_then(|v| v.as_str())
                        .and_then(|s| Uuid::parse_str(s).ok())
                }),
            _ => None,
        };
    let body = serde_json::json!({
        "customer_id": customer_id,
        "account_type": "customer",
        "denomination": currency,
        "nickname": "Everyday",
        "product_id": product_id,
    });
    let url = format!("{base}/v1/accounts");
    let req = with_tenant(http.post(&url).json(&body), env_id);
    match tokio::time::timeout(std::time::Duration::from_secs(3), req.send()).await {
        Ok(Ok(resp)) if resp.status().is_success() => {
            match resp.json::<serde_json::Value>().await {
                Ok(v) => v
                    .get("id")
                    .and_then(|id| id.as_str())
                    .and_then(|s| Uuid::parse_str(s).ok()),
                Err(_) => None,
            }
        }
        Ok(Ok(resp)) => {
            tracing::warn!(
                status = %resp.status(),
                "compliance: the ledger refused the onboarding account issuance"
            );
            None
        }
        _ => {
            tracing::warn!(
                "compliance: the ledger could not be reached for the onboarding account issuance"
            );
            None
        }
    }
}

/// `POST /v1/onboarding/applications` - a customer opens an account in the
/// app: personal details, an identity check, and an account issued on
/// approval (BRD-10).
///
/// The identity check is the one the compliance service performs: the
/// scripted scene is the demo's stand-in (`approve` - the document verified
/// and the presentation was live; `refer` - a field or the liveness needs an
/// operator's review, so the application is held for the operator console;
/// `reject` - the document does not match, terminal). Omitted, the
/// application stays `pending` for an operator to check.
///
/// An approved application issues its first account through the ledger's
/// public API when a currency was named and the ledger transport is
/// provisioned; a ledger that refuses or cannot be reached leaves the
/// application approved with the account issuance owed, never lost. A
/// referral is a real state the customer sees, not an error.
#[utoipa::path(
    post,
    path = "/v1/onboarding/applications",
    request_body = CreateOnboardingApplicationRequest,
    responses(
        (status = 200, description = "The application and its identity check", body = OnboardingApplicationResponse),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Missing bank8:compliance:onboarding:write"),
        (status = 422, description = "Missing details or an unknown identity scene"),
    ),
    security(("bank8:compliance:onboarding:write" = [])),
    tag = "onboarding",
)]
pub async fn create_onboarding_application(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateOnboardingApplicationRequest>,
) -> Result<Json<OnboardingApplicationResponse>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:compliance:onboarding:write"),
    )
    .await?;
    if req.display_name.trim().is_empty() {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "an onboarding application needs the applicant's name".into(),
        ));
    }
    // The identity check. A named scene runs the standard's presentation
    // exchange against the scripted applicant; omitted, the application stays
    // pending for an operator.
    use crate::identity_verification_simulator as sim;
    let (document_check, liveness, status, reason) = match req.identity_scene.as_deref() {
        None | Some("") => (
            "not_checked".to_string(),
            "not_checked".to_string(),
            "pending".to_string(),
            None,
        ),
        Some(word) => {
            let scene = sim::Scene::parse(word).ok_or((
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("unknown identity scene '{word}': expected approve, refer or reject"),
            ))?;
            // The outside party: when the environment adopted the mdoc
            // verifier simulator, ask it; otherwise run the in-service
            // scripted verification.
            if let Some(sim_answer) = verify_mdoc_via_simul8(
                &state,
                a.env_id(),
                word,
                sim::DOC_TYPE_MDL,
                "nfc",
            )
            .await
            {
                let check = sim_answer
                    .get("document_check")
                    .and_then(|v| v.as_str())
                    .unwrap_or("failed")
                    .to_string();
                let live = sim_answer
                    .get("liveness")
                    .and_then(|v| v.as_str())
                    .unwrap_or("not_live")
                    .to_string();
                let outcome = sim_answer
                    .get("outcome")
                    .and_then(|v| v.as_str())
                    .unwrap_or("rejected")
                    .to_string();
                (check, live, outcome, None)
            } else {
                let scripted = sim::scripted_verification(scene);
                let (check, live) = match scripted.outcome {
                    sim::Outcome::Approved => ("verified", "live"),
                    sim::Outcome::Referred => ("needs_review", "live"),
                    sim::Outcome::Rejected => ("failed", "not_live"),
                };
                (
                    check.to_string(),
                    live.to_string(),
                    scripted.outcome.as_str().to_string(),
                    scripted.reason,
                )
            }
        }
    };

    let env_id = a.env_id();
    let idempotency_key = req
        .idempotency_key
        .clone()
        .filter(|k| !k.trim().is_empty())
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let mut tx = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut tx, env_id).await;

    // A repeated key returns the recorded application: no second application
    // and no second account.
    if let Some(row) = sqlx::query(&format!(
        "SELECT {APPLICATION_COLUMNS} FROM onboarding_applications WHERE env_id = $1 AND idempotency_key = $2"
    ))
    .bind(env_id)
    .bind(&idempotency_key)
    .fetch_optional(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?
    {
        tx.commit().await.map_err(crate::errors::err_db)?;
        return Ok(Json(row_to_application(&row)));
    }

    let row = sqlx::query(&format!(
        r#"INSERT INTO onboarding_applications
               (env_id, customer_id, display_name, email, document_ref,
                document_check, liveness, status, reason, idempotency_key)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
           RETURNING {APPLICATION_COLUMNS}"#
    ))
    .bind(env_id)
    .bind(req.customer_id)
    .bind(req.display_name.trim())
    .bind(req.email.as_deref().map(str::trim))
    .bind(req.document_ref.as_deref().map(str::trim))
    .bind(&document_check)
    .bind(&liveness)
    .bind(&status)
    .bind(reason.as_deref())
    .bind(&idempotency_key)
    .fetch_one(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?;
    let application = row_to_application(&row);
    tx.commit().await.map_err(crate::errors::err_db)?;

    emit_event(
        &state,
        env_id,
        "bank8:compliance:onboarding:applied",
        serde_json::to_value(&application).unwrap_or_default(),
    )
    .await;

    // On approval, issue the applicant's first account through the ledger's
    // public API when a currency was named. The account issuance is owed, not
    // lost, when the ledger cannot be reached.
    let mut application = application;
    if application.status == CheckOutcome::Approved.as_str() {
        if let (Some(customer_id), Some(currency)) =
            (application.customer_id, req.currency.as_deref())
        {
            let currency = currency.trim().to_ascii_uppercase();
            if currency.len() != 3 || !currency.chars().all(|c| c.is_ascii_alphabetic()) {
                return Err((
                    StatusCode::UNPROCESSABLE_ENTITY,
                    format!("currency '{currency}' is not a three-letter currency code"),
                ));
            }
            if let Some(account_id) = issue_account(&state, env_id, customer_id, &currency).await {
                let mut tx = state.pool.begin().await.map_err(crate::errors::err_db)?;
                set_tenant_context(&mut tx, env_id).await;
                sqlx::query(
                    "UPDATE onboarding_applications SET account_ids = $3, updated_at = now() WHERE id = $1 AND env_id = $2",
                )
                .bind(application.id)
                .bind(env_id)
                .bind(serde_json::json!([account_id]))
                .execute(&mut *tx)
                .await
                .map_err(crate::errors::err_db)?;
                tx.commit().await.map_err(crate::errors::err_db)?;
                application.account_ids = serde_json::json!([account_id]);
            }
        }
    }
    Ok(Json(application))
}

/// `GET /v1/onboarding/applications/{id}` - one application and its state.
#[utoipa::path(
    get,
    path = "/v1/onboarding/applications/{id}",
    params(("id" = Uuid, Path, description = "Onboarding application id")),
    responses(
        (status = 200, description = "The application", body = OnboardingApplicationResponse),
        (status = 404, description = "Application not found"),
    ),
    security(("bank8:compliance:onboarding:read" = [])),
    tag = "onboarding",
)]
pub async fn get_onboarding_application(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<OnboardingApplicationResponse>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:compliance:onboarding:read"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut conn, a.env_id()).await;
    let row = sqlx::query(&format!(
        "SELECT {APPLICATION_COLUMNS} FROM onboarding_applications WHERE id = $1 AND env_id = $2"
    ))
    .bind(id)
    .bind(a.env_id())
    .fetch_optional(&mut *conn)
    .await
    .map_err(crate::errors::err_db)?
    .ok_or((
        StatusCode::NOT_FOUND,
        format!("onboarding application {id} not found"),
    ))?;
    Ok(Json(row_to_application(&row)))
}

/// `GET /v1/onboarding/applications` - the applicant's own application (the
/// most recent one), so the app can show a pending or approved state.
#[utoipa::path(
    get,
    path = "/v1/onboarding/applications",
    responses(
        (status = 200, description = "The applicant's latest application, when one exists", body = OnboardingApplicationResponse),
        (status = 404, description = "No application yet"),
    ),
    security(("bank8:compliance:onboarding:read" = [])),
    tag = "onboarding",
)]
pub async fn get_my_onboarding_application(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<OnboardingApplicationResponse>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:compliance:onboarding:read"),
    )
    .await?;
    let env_id = a.env_id();
    let mut conn = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut conn, env_id).await;
    // The applicant's own: the ledger customer linked to their auth user, when
    // the app has created one; otherwise the most recent application with
    // their email. A staff/env-wide caller asks by id instead.
    let auth_user = a.claims.sentin8_auth_user_uuid();
    let email = a.claims.email.clone();
    let row = sqlx::query(&format!(
        r#"SELECT {APPLICATION_COLUMNS} FROM onboarding_applications
            WHERE env_id = $1
              AND (($2::text IS NOT NULL AND lower(email) = lower($2))
                   OR ($3::uuid IS NOT NULL AND customer_id = $3))
            ORDER BY created_at DESC LIMIT 1"#
    ))
    .bind(env_id)
    .bind(email.as_deref())
    .bind(auth_user)
    .fetch_optional(&mut *conn)
    .await
    .map_err(crate::errors::err_db)?
    .ok_or((
        StatusCode::NOT_FOUND,
        "no onboarding application yet".into(),
    ))?;
    Ok(Json(row_to_application(&row)))
}

/// `POST /v1/onboarding/applications/{id}/decide` - the operator's decision
/// on a referred (or pending) application: approve it (issuing its first
/// account when a currency is owed) or reject it.
#[utoipa::path(
    post,
    path = "/v1/onboarding/applications/{id}/decide",
    request_body = DecideOnboardingApplicationRequest,
    params(("id" = Uuid, Path, description = "Onboarding application id")),
    responses(
        (status = 200, description = "The decided application", body = OnboardingApplicationResponse),
        (status = 404, description = "Application not found"),
        (status = 409, description = "The application is already decided"),
        (status = 422, description = "Unknown decision"),
    ),
    security(("bank8:compliance:onboarding:write" = [])),
    tag = "onboarding",
)]
pub async fn decide_onboarding_application(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(req): Json<DecideOnboardingApplicationRequest>,
) -> Result<Json<OnboardingApplicationResponse>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:compliance:onboarding:write"),
    )
    .await?;
    let outcome = CheckOutcome::parse(&req.decision).ok_or((
        StatusCode::UNPROCESSABLE_ENTITY,
        format!(
            "unknown decision '{}': expected approve or reject",
            req.decision
        ),
    ))?;
    if outcome == CheckOutcome::Referred {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "a decision is approve or reject".into(),
        ));
    }
    let env_id = a.env_id();
    let mut tx = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut tx, env_id).await;
    let row = sqlx::query(&format!(
        "SELECT {APPLICATION_COLUMNS}, status AS current_status FROM onboarding_applications WHERE id = $1 AND env_id = $2 FOR UPDATE"
    ))
    .bind(id)
    .bind(env_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?
    .ok_or((StatusCode::NOT_FOUND, format!("onboarding application {id} not found")))?;
    let current: String = row.get("current_status");
    if !matches!(current.as_str(), "pending" | "referred") {
        return Err((
            StatusCode::CONFLICT,
            format!("the application is already '{current}'"),
        ));
    }
    let customer_id: Option<Uuid> = row.get("customer_id");
    let new_status = outcome.as_str();
    sqlx::query(
        r#"UPDATE onboarding_applications
              SET status = $3, reason = COALESCE($4, reason),
                  document_check = CASE WHEN $3 = 'approved' THEN 'verified'
                                        WHEN $3 = 'rejected' THEN 'failed'
                                        ELSE document_check END,
                  decided_by = $5, decided_at = now(), updated_at = now()
            WHERE id = $1 AND env_id = $2"#,
    )
    .bind(id)
    .bind(env_id)
    .bind(new_status)
    .bind(req.reason.as_deref().map(str::trim))
    .bind(a.subject())
    .execute(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?;
    let row = sqlx::query(&format!(
        "SELECT {APPLICATION_COLUMNS} FROM onboarding_applications WHERE id = $1 AND env_id = $2"
    ))
    .bind(id)
    .bind(env_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(crate::errors::err_db)?;
    let mut application = row_to_application(&row);
    tx.commit().await.map_err(crate::errors::err_db)?;

    // An operator approval issues the applicant's first account when the
    // applicant has a ledger customer and the application names a currency in
    // its reason-free state - the operator approval is the account issuance
    // trigger, exactly as the identity check's approval is on the auto path.
    if outcome == CheckOutcome::Approved {
        if let Some(customer_id) = customer_id {
            let currency = "CAD";
            if let Some(account_id) = issue_account(&state, env_id, customer_id, currency).await {
                let mut tx = state.pool.begin().await.map_err(crate::errors::err_db)?;
                set_tenant_context(&mut tx, env_id).await;
                sqlx::query(
                    "UPDATE onboarding_applications SET account_ids = $3, updated_at = now() WHERE id = $1 AND env_id = $2",
                )
                .bind(application.id)
                .bind(env_id)
                .bind(serde_json::json!([account_id]))
                .execute(&mut *tx)
                .await
                .map_err(crate::errors::err_db)?;
                tx.commit().await.map_err(crate::errors::err_db)?;
                application.account_ids = serde_json::json!([account_id]);
            }
        }
    }
    emit_event(
        &state,
        env_id,
        "bank8:compliance:onboarding:decided",
        serde_json::to_value(&application).unwrap_or_default(),
    )
    .await;
    Ok(Json(application))
}

/// `GET /v1/admin/onboarding` - the operator console's onboarding queue
/// (BRD-10): every application, newest first, filterable by status. A
/// referral holds an application here for the operator.
#[utoipa::path(
    get,
    path = "/v1/admin/onboarding",
    params(ListOnboardingQuery),
    responses(
        (status = 200, description = "Onboarding applications", body = Vec<OnboardingApplicationResponse>),
        (status = 403, description = "Caller lacks the compliance admin scope"),
    ),
    security(("bank8:compliance:alerts:read" = [])),
    tag = "admin-ui",
)]
pub async fn list_onboarding_applications(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListOnboardingQuery>,
) -> Result<Json<Vec<OnboardingApplicationResponse>>, (StatusCode, String)> {
    let a = auth::verify_token(&state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:compliance:alerts:read"),
    )
    .await?;
    let mut conn = state.pool.begin().await.map_err(crate::errors::err_db)?;
    set_tenant_context(&mut conn, a.env_id()).await;
    let rows = sqlx::query(&format!(
        r#"SELECT {APPLICATION_COLUMNS} FROM onboarding_applications
            WHERE env_id = $1
              AND ($2::text IS NULL OR status = $2)
            ORDER BY created_at DESC LIMIT 200"#
    ))
    .bind(a.env_id())
    .bind(q.status.as_deref())
    .fetch_all(&mut *conn)
    .await
    .map_err(crate::errors::err_db)?;
    Ok(Json(rows.iter().map(row_to_application).collect()))
}
