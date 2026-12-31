// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Node
// SPDX-License-Identifier: Apache-2.0

//! Chain8:Node HTTP handlers - accounts, balances, supply, operations, blocks
//! and day-close inspection over the protocol state machine.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::auth;
use crate::config::NodeConfig;
use crate::policy::Engine;

/// Shared application state bound into the shell.
#[derive(Clone)]
pub struct AppState {
    /// Node configuration.
    pub config: Arc<NodeConfig>,
    /// Capped PostgreSQL pool.
    pub pool: sqlx::PgPool,
    /// Shield policy engine - step 5 is the only gate.
    pub policy: Arc<Engine>,
    /// Certificate workload map for bearer-first fallback authentication.
    pub workload_registry: sentin8::auth::workload_registry::WorkloadMap,
}

/// Liveness payload returned by `GET /v1/health`.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct HealthBuild {
    /// `ok` while the process is live.
    pub status: String,
    /// Service short name.
    pub service: String,
    /// Build identity.
    pub version: String,
    /// Build hash.
    pub build: String,
}

/// Account balance for one asset.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct BalanceView {
    /// Asset identifier.
    pub asset_id: i64,
    /// Holder account identifier.
    pub account_id: i64,
    /// Committed units.
    pub units: i64,
    /// Height at which the balance was last updated.
    pub updated_height: i64,
}

/// Supply and outstanding claim exposure for one asset.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SupplyView {
    /// Asset identifier.
    pub asset_id: i64,
    /// Circulating supply at the requested height.
    pub supply: i64,
    /// Gross unsettled redemption liability.
    pub reserved: i64,
    /// Height used, or the current tip when omitted.
    pub height: i64,
}

/// Day-close exposure fixed by the reserve marker.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct DayCloseView {
    /// Asset identifier.
    pub asset_id: i64,
    /// Calendar ordinal.
    pub ordinal: i64,
    /// Cutoff instant.
    pub cutoff: i64,
    /// Height of the marker.
    pub height: i64,
    /// Supply pinned at the close.
    pub supply: i64,
    /// Gross claims pinned at the close.
    pub reserved: i64,
}

/// Committed block header.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct BlockView {
    /// Block height.
    pub height: i64,
    /// Committed state root, hex encoded.
    pub state_root: String,
    /// Block identity, hex encoded.
    pub block_id: String,
    /// Validator epoch that certified it.
    pub epoch: i64,
}

/// Query parameters for supply and close reads.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct SupplyQuery {
    /// Asset identifier.
    pub asset_id: i64,
    /// Optional pinned height; the current tip is used when omitted.
    pub at_height: Option<i64>,
}

/// Query parameters for day-close reads.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct CloseQuery {
    /// Asset identifier.
    pub asset_id: i64,
    /// Calendar ordinal.
    pub day: i64,
}

/// Set transaction-local tenant context on the connection.
async fn set_tenant_context(
    conn: &mut sqlx::PgConnection,
    env_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(env_id)
        .execute(conn)
        .await
        .map(|_| ())
}

/// Map a database failure to a sanitized HTTP 500.
fn err_db<E>(_: E) -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, "database error".into())
}

/// Authorize one node action after token or certificate verification.
async fn authorize(
    state: &AppState,
    headers: &HeaderMap,
    action: &str,
) -> Result<auth::AuthContext, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        headers,
        sentin8::shield::EvalTarget::new(action),
    )
    .await?;
    Ok(a)
}

/// Liveness probe for Captain.
#[utoipa::path(
    get,
    path = "/v1/health",
    responses((status = 200, description = "Liveness", body = HealthBuild)),
    tag = "meta"
)]
pub async fn health() -> Json<HealthBuild> {
    Json(HealthBuild {
        status: "ok".into(),
        service: "node".into(),
        version: sentin8::build_info::id(),
        build: sentin8::build_info::build_hash().to_string(),
    })
}

/// Read one accounted balance across all assets.
#[utoipa::path(
    get,
    path = "/v1/accounts/{id}/balance",
    params(("id" = i64, Path, description = "Account identifier")),
    responses(
        (status = 200, description = "Balances", body = Vec<BalanceView>),
        (status = 403, description = "Missing chain8:node:accounts:read")
    ),
    security(("chain8:node:accounts:read" = [])),
    tag = "node"
)]
pub async fn account_balances(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Json<Vec<BalanceView>>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:node:accounts:read").await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let rows = sqlx::query(
        "SELECT asset_id, account_id, units, updated_height FROM node.balances \
         WHERE env_id = $1 AND account_id = $2 ORDER BY asset_id",
    )
    .bind(a.env_id())
    .bind(id)
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(
        rows.iter()
            .map(|row| BalanceView {
                asset_id: row.get("asset_id"),
                account_id: row.get("account_id"),
                units: row.get("units"),
                updated_height: row.get("updated_height"),
            })
            .collect(),
    ))
}

/// Read circulating supply and reserved claims at a pinned height or the tip.
#[utoipa::path(
    get,
    path = "/v1/supply",
    params(SupplyQuery),
    responses(
        (status = 200, description = "Supply and claims", body = SupplyView),
        (status = 403, description = "Missing chain8:node:supply:read")
    ),
    security(("chain8:node:supply:read" = [])),
    tag = "node"
)]
pub async fn supply(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<SupplyQuery>,
) -> Result<Json<SupplyView>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:node:supply:read").await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let height = match query.at_height {
        Some(height) => height,
        None => {
            sqlx::query_scalar("SELECT COALESCE(MAX(height), 0) FROM node.blocks WHERE env_id = $1")
                .bind(a.env_id())
                .fetch_one(&mut *conn)
                .await
                .map_err(err_db)?
        }
    };
    let row = sqlx::query(
        "SELECT COALESCE(SUM(units), 0)::BIGINT AS supply FROM node.balances \
         WHERE env_id = $1 AND asset_id = $2 AND updated_height <= $3",
    )
    .bind(a.env_id())
    .bind(query.asset_id)
    .bind(height)
    .fetch_one(&mut *conn)
    .await
    .map_err(err_db)?;
    let reserved: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(gross_units), 0)::BIGINT FROM node.claims \
         WHERE env_id = $1 AND asset_id = $2 AND created_height <= $3 AND settlement_ref IS NULL",
    )
    .bind(a.env_id())
    .bind(query.asset_id)
    .bind(height)
    .fetch_one(&mut *conn)
    .await
    .map_err(err_db)?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(SupplyView {
        asset_id: query.asset_id,
        supply: row.get("supply"),
        reserved,
        height,
    }))
}

/// Read the pinned day-close exposure for one asset.
#[utoipa::path(
    get,
    path = "/v1/day-closes",
    params(CloseQuery),
    responses(
        (status = 200, description = "Day close", body = DayCloseView),
        (status = 404, description = "Close not found"),
        (status = 403, description = "Missing chain8:node:blocks:read")
    ),
    security(("chain8:node:blocks:read" = [])),
    tag = "node"
)]
pub async fn day_close(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<CloseQuery>,
) -> Result<Json<DayCloseView>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:node:blocks:read").await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let row = sqlx::query(
        "SELECT asset_id, ordinal, cutoff, height, supply, reserved FROM node.day_closes \
         WHERE env_id = $1 AND asset_id = $2 AND ordinal = $3",
    )
    .bind(a.env_id())
    .bind(query.asset_id)
    .bind(query.day)
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "day close not found".to_string()))?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(DayCloseView {
        asset_id: row.get("asset_id"),
        ordinal: row.get("ordinal"),
        cutoff: row.get("cutoff"),
        height: row.get("height"),
        supply: row.get("supply"),
        reserved: row.get("reserved"),
    }))
}

/// Read a committed block header at one height.
#[utoipa::path(
    get,
    path = "/v1/blocks/{height}",
    params(("height" = i64, Path, description = "Block height")),
    responses(
        (status = 200, description = "Block header", body = BlockView),
        (status = 404, description = "Block not found"),
        (status = 403, description = "Missing chain8:node:blocks:read")
    ),
    security(("chain8:node:blocks:read" = [])),
    tag = "node"
)]
pub async fn block(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(height): Path<i64>,
) -> Result<Json<BlockView>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:node:blocks:read").await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let row = sqlx::query(
        "SELECT height, state_root, block_id, epoch FROM node.blocks \
         WHERE env_id = $1 AND height = $2",
    )
    .bind(a.env_id())
    .bind(height)
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "block not found".to_string()))?;
    conn.commit().await.map_err(err_db)?;
    let root: Vec<u8> = row.get("state_root");
    let id: Vec<u8> = row.get("block_id");
    Ok(Json(BlockView {
        height: row.get("height"),
        state_root: hex_string(&root),
        block_id: hex_string(&id),
        epoch: row.get("epoch"),
    }))
}

/// Encode bytes as lowercase hex without an extra dependency.
fn hex_string(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Signed operation input for block submission.
#[derive(Debug, Deserialize, serde::Serialize, utoipa::ToSchema)]
pub struct SignedOperation {
    /// Canonical command bytes, hex encoded.
    pub command: String,
    /// ML-DSA-65 actor signature, hex encoded.
    pub signature: String,
    /// Optional issuer receipt signature, hex encoded.
    pub receipt: Option<String>,
}

/// Block commit body.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct BlockCommitRequest {
    /// Protocol chain identifier.
    pub chain: i64,
    /// Protocol environment identifier.
    pub environment: i64,
    /// Current validator epoch.
    pub epoch: i64,
    /// Consensus round that formed the certificate.
    pub round: i64,
    /// Ordered signed operations.
    pub operations: Vec<SignedOperation>,
    /// Certifying validator identity and signature pairs.
    pub certificate: Vec<CertificateVote>,
}

/// Certificate vote in a commit request.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CertificateVote {
    /// Validator identity.
    pub validator: i64,
    /// ML-DSA-65 signature, hex encoded.
    pub signature: String,
}

/// Result of committing one block.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct BlockCommitView {
    /// Committed height.
    pub height: i64,
    /// Hex-encoded state root.
    pub state_root: String,
    /// Hex-encoded block identity.
    pub block_id: String,
    /// Number of operations applied.
    pub operations: usize,
}

/// Decode a hex string into bytes without an extra dependency.
fn unhex(input: &str) -> Result<Vec<u8>, (StatusCode, String)> {
    if input.len() % 2 != 0 {
        return Err((StatusCode::BAD_REQUEST, "odd hex length".into()));
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let high = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid hex".to_string()))?;
        let low = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid hex".to_string()))?;
        out.push(((high << 4) | low) as u8);
    }
    Ok(out)
}

/// Commit a certified block of signed operations and persist the resulting state.
#[utoipa::path(
    post,
    path = "/v1/blocks",
    request_body = BlockCommitRequest,
    responses(
        (status = 200, description = "Block committed", body = BlockCommitView),
        (status = 400, description = "Invalid block or signature"),
        (status = 409, description = "Height already committed"),
        (status = 403, description = "Missing chain8:node:blocks:write")
    ),
    security(("chain8:node:blocks:write" = [])),
    tag = "node"
)]
pub async fn commit_block(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<BlockCommitRequest>,
) -> Result<Json<BlockCommitView>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:node:blocks:write").await?;
    let mut signed_block = Vec::with_capacity(body.operations.len());
    for operation in &body.operations {
        let bytes = unhex(&operation.command)?;
        let command = chain8_node::Command::decode(&bytes)
            .map_err(|error| (StatusCode::BAD_REQUEST, format!("command: {error:?}")))?;
        let signature: ml_dsa::Signature<ml_dsa::MlDsa65> = unhex(&operation.signature)?
            .as_slice()
            .try_into()
            .map_err(|_| {
                (
                    StatusCode::BAD_REQUEST,
                    "invalid actor signature".to_string(),
                )
            })?;
        let receipt = match &operation.receipt {
            Some(value) => Some(unhex(value)?.as_slice().try_into().map_err(|_| {
                (
                    StatusCode::BAD_REQUEST,
                    "invalid receipt signature".to_string(),
                )
            })?),
            None => None,
        };
        signed_block.push(chain8_node::Signed {
            command,
            signature,
            receipt,
        });
    }

    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let row = sqlx::query(
        "SELECT height, state_root, snapshot FROM node.state_snapshots \
         WHERE env_id = $1 ORDER BY height DESC LIMIT 1",
    )
    .bind(a.env_id())
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?
    .ok_or_else(|| {
        (
            StatusCode::CONFLICT,
            "node genesis not initialized".to_string(),
        )
    })?;
    let tip_height: i64 = row.get("height");
    let parent_root: Vec<u8> = row.get("state_root");
    let snapshot: Vec<u8> = row.get("snapshot");
    let mut state = chain8_node::State::decode(&snapshot).map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("state: {error:?}"),
        )
    })?;
    let root = state.execute(&signed_block).map_err(|error| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("rejected: {error:?}"),
        )
    })?;
    let height = tip_height + 1;
    let block_id = chain8_node::finality_block_id(
        body.chain,
        body.environment,
        height,
        body.epoch,
        body.round,
        &parent_root,
        &root,
    );
    let encoded = state.encode().map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("encode: {error:?}"),
        )
    })?;
    let members = sqlx::query(
        "SELECT validator_id, public_key, weight FROM node.validator_set \
         WHERE env_id = $1 AND epoch = $2 AND active = true",
    )
    .bind(a.env_id())
    .bind(body.epoch)
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;
    let mut committee_members = std::collections::BTreeMap::new();
    for member in &members {
        let encoded = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(
            member.get::<Vec<u8>, _>("public_key").as_slice(),
        )
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "invalid stored key".to_string(),
            )
        })?;
        committee_members.insert(
            member.get::<i64, _>("validator_id") as u64,
            (
                ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(&encoded),
                member.get::<i64, _>("weight") as u64,
            ),
        );
    }
    let committee = chain8_node::Committee::new(committee_members).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid validator set".to_string(),
        )
    })?;
    let mut votes = Vec::with_capacity(body.certificate.len());
    for vote in &body.certificate {
        let signature: ml_dsa::Signature<ml_dsa::MlDsa65> =
            unhex(&vote.signature)?.as_slice().try_into().map_err(|_| {
                (
                    StatusCode::BAD_REQUEST,
                    "invalid validator signature".to_string(),
                )
            })?;
        votes.push(chain8_node::Precommit {
            validator: vote.validator as u64,
            signature,
        });
    }
    let message = chain8_node::finality_precommit_message(
        body.chain
            .try_into()
            .map_err(|_| (StatusCode::BAD_REQUEST, "invalid chain".to_string()))?,
        body.environment
            .try_into()
            .map_err(|_| (StatusCode::BAD_REQUEST, "invalid environment".to_string()))?,
        height as u64,
        body.epoch as u64,
        body.round as u64,
        block_id,
    );
    committee.verify_votes(&message, &votes).map_err(|error| {
        (
            StatusCode::FORBIDDEN,
            format!("invalid quorum certificate: {error:?}"),
        )
    })?;
    let mut certificate = Vec::new();
    for vote in &body.certificate {
        certificate.push(serde_json::json!({
            "validator": vote.validator,
            "signature": vote.signature,
        }));
    }
    sqlx::query(
        "INSERT INTO node.state_snapshots (env_id, height, state_root, block_id, snapshot, created_at) \
         VALUES ($1, $2, $3, $4, $5, now())",
    )
    .bind(a.env_id())
    .bind(height)
    .bind(&root)
    .bind(&block_id)
    .bind(&encoded)
    .execute(&mut *conn)
    .await
    .map_err(err_db)?;
    sqlx::query(
        "INSERT INTO node.blocks (env_id, height, parent_id, block_id, state_root, epoch, round, certificate) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(a.env_id())
    .bind(height)
    .bind(&parent_root)
    .bind(&block_id)
    .bind(&root)
    .bind(body.epoch)
    .bind(body.round)
    .bind(serde_json::Value::Array(certificate))
    .execute(&mut *conn)
    .await
    .map_err(err_db)?;
    sentin8::audit::journal_insert(
        &mut *conn,
        &sentin8::audit::AuditEvent::builder()
            .service("chain8:node")
            .action(sentin8::audit::AuditAction::Update)
            .resource("block", height.to_string())
            .actor(a.claims.sub.clone(), "service")
            .tenant(uuid::Uuid::nil(), a.env_id())
            .details(serde_json::json!({ "block_id": hex_string(&block_id), "operations": body.operations.len() }))
            .build(),
    )
    .await
    .map_err(err_db)?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(BlockCommitView {
        height,
        state_root: hex_string(&root),
        block_id: hex_string(&block_id),
        operations: body.operations.len(),
    }))
}

/// Asset rule input for genesis.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AssetRuleInput {
    /// Asset identifier.
    pub asset_id: i64,
    /// Issuer authority key identifier.
    pub issuer: i64,
    /// Reserve authority key identifier.
    pub reserve: i64,
    /// Per-unit value on the asset's backing basis (par for a stablecoin).
    pub par: i64,
    /// Redemption fee cap in basis points.
    pub cap_bps: u16,
    /// Rule version.
    pub version: i64,
    /// Backing basis: `par`, `nav` or `quantity`.
    pub backing: String,
    /// Redemption basis: `par`, `nav`, `in_kind` or `none`.
    pub redemption: String,
    /// Mint evidence: `fiat_posting`, `subscription`, `custody_attestation`
    /// or `in_kind_deposit`.
    pub evidence: String,
    /// Whether the asset's type declares an income class.
    pub income_allowed: bool,
    /// Unit denomination (0..18).
    pub decimals: u8,
}

/// Public key input for genesis.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct PublicKeyInput {
    /// Actor identifier.
    pub actor_id: i64,
    /// ML-DSA-65 verifying key, hex encoded.
    pub key: String,
}

/// Genesis body.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct GenesisRequest {
    /// Protocol chain identifier.
    pub chain: i64,
    /// Protocol environment identifier.
    pub environment: i64,
    /// Trusted actor public keys.
    pub keys: Vec<PublicKeyInput>,
    /// Asset rules.
    pub rules: Vec<AssetRuleInput>,
}

/// Genesis result.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct GenesisView {
    /// Hex-encoded initial state root.
    pub state_root: String,
}

/// Initialize the chain state snapshot idempotently from approved keys and rules.
#[utoipa::path(
    post,
    path = "/v1/genesis",
    request_body = GenesisRequest,
    responses(
        (status = 200, description = "Genesis state root", body = GenesisView),
        (status = 400, description = "Invalid keys or rules"),
        (status = 409, description = "Genesis already initialized"),
        (status = 403, description = "Missing chain8:node:genesis:write")
    ),
    security(("chain8:node:genesis:write" = [])),
    tag = "node"
)]
pub async fn initialize_genesis(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<GenesisRequest>,
) -> Result<Json<GenesisView>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:node:genesis:write").await?;
    let mut keys = std::collections::BTreeMap::new();
    for input in &body.keys {
        let bytes = unhex(&input.key)?;
        let encoded = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(bytes.as_slice())
            .map_err(|_| (StatusCode::BAD_REQUEST, "invalid verifying key".to_string()))?;
        let key = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(&encoded);
        if keys.insert(input.actor_id as u64, key).is_some() {
            return Err((StatusCode::BAD_REQUEST, "duplicate actor id".into()));
        }
    }
    let mut rules = std::collections::BTreeMap::new();
    for input in &body.rules {
        let backing =
            chain8_node::asset_rule::BackingBasis::parse(&input.backing).ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    "rule backing must be par, nav or quantity".to_string(),
                )
            })?;
        let redemption = chain8_node::asset_rule::RedemptionBasis::parse(&input.redemption)
            .ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    "rule redemption must be par, nav, in_kind or none".to_string(),
                )
            })?;
        let evidence = chain8_node::asset_rule::MintEvidence::parse(&input.evidence)
            .ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    "rule evidence must be fiat_posting, subscription, custody_attestation or in_kind_deposit".to_string(),
                )
            })?;
        rules.insert(
            input.asset_id as u64,
            chain8_node::Rules {
                issuer: input.issuer as u64,
                reserve: input.reserve as u64,
                par: input.par as u64,
                cap_bps: input.cap_bps,
                version: input.version as u64,
                backing,
                redemption,
                evidence,
                income_allowed: input.income_allowed,
                decimals: input.decimals,
            },
        );
    }
    let state_value =
        chain8_node::State::genesis(body.chain as u64, body.environment as u64, keys, rules)
            .map_err(|error| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("invalid genesis: {error:?}"),
                )
            })?;
    let root = state_value
        .root()
        .map_err(|error| (StatusCode::BAD_REQUEST, format!("root: {error:?}")))?;
    let snapshot = state_value.encode().map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("encode: {error:?}"),
        )
    })?;
    let genesis_block_id =
        chain8_node::finality_block_id(body.chain, body.environment, 0, 1, 0, &[0u8; 32], &root);
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let inserted = sqlx::query(
        "INSERT INTO node.state_snapshots (env_id, height, state_root, block_id, snapshot, created_at) \
         VALUES ($1, 0, $2, $3, $4, now()) \
         ON CONFLICT (env_id, height) DO NOTHING",
    )
    .bind(a.env_id())
    .bind(root.as_slice())
    .bind(genesis_block_id.as_slice())
    .bind(&snapshot)
    .execute(&mut *conn)
    .await
    .map_err(err_db)?;
    if inserted.rows_affected() == 0 {
        return Err((StatusCode::CONFLICT, "genesis already initialized".into()));
    }
    conn.commit().await.map_err(err_db)?;
    Ok(Json(GenesisView {
        state_root: hex_string(&root),
    }))
}

/// Validator registration input.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ValidatorInput {
    /// Validator identifier.
    pub validator_id: i64,
    /// ML-DSA-65 verifying key, hex encoded.
    pub public_key: String,
    /// Voting weight.
    pub weight: i64,
}

/// Validator-set registration body.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ValidatorSetRequest {
    /// Epoch this set governs.
    pub epoch: i64,
    /// Members of the set.
    pub validators: Vec<ValidatorInput>,
}

/// Register or replace a validator set for an epoch.
#[utoipa::path(
    post,
    path = "/v1/validator-sets",
    request_body = ValidatorSetRequest,
    responses(
        (status = 200, description = "Validator set stored"),
        (status = 400, description = "Invalid validator set"),
        (status = 403, description = "Missing chain8:node:validators:write")
    ),
    security(("chain8:node:validators:write" = [])),
    tag = "node"
)]
pub async fn register_validators(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ValidatorSetRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:node:validators:write").await?;
    if body.epoch <= 0 || body.validators.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "epoch and validators required".into(),
        ));
    }
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    for validator in &body.validators {
        let key = unhex(&validator.public_key)?;
        let encoded = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(key.as_slice())
            .map_err(|_| {
                (
                    StatusCode::BAD_REQUEST,
                    "invalid validating key".to_string(),
                )
            })?;
        let _ = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(&encoded);
        sqlx::query(
            "INSERT INTO node.validator_set (env_id, epoch, validator_id, public_key, weight, active) \
             VALUES ($1, $2, $3, $4, $5, true) \
             ON CONFLICT (env_id, epoch, validator_id) DO UPDATE SET public_key = EXCLUDED.public_key, \
             weight = EXCLUDED.weight, active = true",
        )
        .bind(a.env_id())
        .bind(body.epoch)
        .bind(validator.validator_id)
        .bind(&key)
        .bind(validator.weight)
        .execute(&mut *conn)
        .await
        .map_err(err_db)?;
    }
    conn.commit().await.map_err(err_db)?;
    Ok(Json(serde_json::json!({
        "epoch": body.epoch,
        "validators": body.validators.len(),
    })))
}

/// Initialize an operation intake record before block execution.
#[utoipa::path(
    post,
    path = "/v1/operations",
    request_body = serde_json::Value,
    responses(
        (status = 202, description = "Operation accepted"),
        (status = 409, description = "Idempotency conflict"),
        (status = 403, description = "Missing chain8:node:operations:write")
    ),
    security(("chain8:node:operations:write" = [])),
    tag = "node"
)]
pub async fn accept_operation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    let key = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "idempotency-key required".into()))?
        .to_string();
    let a = authorize(&state, &headers, "chain8:node:operations:write").await?;
    let digest = sha2_digest(body.to_string().as_bytes());
    let asset_id = body["asset_id"].as_i64().unwrap_or(0);
    let actor_id = body["actor_id"].as_i64().unwrap_or(0);
    let sequence = body["sequence"].as_i64().unwrap_or(0);
    let kind = body["kind"].as_str().unwrap_or("operation").to_string();
    let operation_id = uuid::Uuid::new_v4();
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let inserted = sqlx::query(
        "INSERT INTO node.operations \
         (env_id, operation_id, idempotency_key, payload_digest, kind, asset_id, actor_id, sequence) \
         VALUES ($1, $2, $3, decode($4, 'hex'), $5, $6, $7, $8) \
         ON CONFLICT (env_id, idempotency_key) DO NOTHING",
    )
    .bind(a.env_id())
    .bind(operation_id)
    .bind(&key)
    .bind(&digest)
    .bind(&kind)
    .bind(asset_id)
    .bind(actor_id)
    .bind(sequence)
    .execute(&mut *conn)
    .await
    .map_err(err_db)?;
    if inserted.rows_affected() == 0 {
        let existing = sqlx::query(
            "SELECT operation_id, encode(payload_digest, 'hex') AS digest, outcome \
             FROM node.operations WHERE env_id = $1 AND idempotency_key = $2",
        )
        .bind(a.env_id())
        .bind(&key)
        .fetch_one(&mut *conn)
        .await
        .map_err(err_db)?;
        let stored: String = existing.get("digest");
        if stored != digest {
            return Err((
                StatusCode::CONFLICT,
                "idempotency key reused with a different payload".into(),
            ));
        }
        conn.commit().await.map_err(err_db)?;
        return Ok((
            StatusCode::ACCEPTED,
            Json(serde_json::json!({
                "operation_id": existing.get::<uuid::Uuid, _>("operation_id"),
                "outcome": existing.get::<String, _>("outcome"),
                "replayed": true,
            })),
        ));
    }
    conn.commit().await.map_err(err_db)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "operation_id": operation_id,
            "outcome": "pending",
            "replayed": false,
        })),
    ))
}

/// Compute a lowercase hex SHA-256 digest.
fn sha2_digest(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex_string(&Sha256::digest(bytes))
}

/// Query parameters for one operation.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct OperationQuery {
    /// Operation identifier.
    pub operation_id: uuid::Uuid,
}

/// Operation outcome view.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct OperationView {
    /// Operation identity.
    pub operation_id: uuid::Uuid,
    /// Request idempotency key.
    pub idempotency_key: String,
    /// Operation kind.
    pub kind: String,
    /// Asset identifier.
    pub asset_id: i64,
    /// Actor identifier.
    pub actor_id: i64,
    /// Actor sequence.
    pub sequence: i64,
    /// Current outcome.
    pub outcome: String,
    /// Committed height when committed.
    pub block_height: Option<i64>,
    /// Rejection code when rejected.
    pub error_code: Option<String>,
}

/// Read the stored outcome of one operation.
#[utoipa::path(
    get,
    path = "/v1/operations/{id}",
    params(("id" = uuid::Uuid, Path, description = "Operation identifier")),
    responses(
        (status = 200, description = "Operation", body = OperationView),
        (status = 404, description = "Operation not found"),
        (status = 403, description = "Missing chain8:node:operations:read")
    ),
    security(("chain8:node:operations:read" = [])),
    tag = "node"
)]
pub async fn get_operation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<uuid::Uuid>,
) -> Result<Json<OperationView>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:node:operations:read").await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let row = sqlx::query(
        "SELECT operation_id, idempotency_key, kind, asset_id, actor_id, sequence, outcome, block_height, error_code \
         FROM node.operations WHERE env_id = $1 AND operation_id = $2",
    )
    .bind(a.env_id())
    .bind(id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "operation not found".to_string()))?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(OperationView {
        operation_id: row.get("operation_id"),
        idempotency_key: row.get("idempotency_key"),
        kind: row.get("kind"),
        asset_id: row.get("asset_id"),
        actor_id: row.get("actor_id"),
        sequence: row.get("sequence"),
        outcome: row.get("outcome"),
        block_height: row.get("block_height"),
        error_code: row.get("error_code"),
    }))
}

/// Read the canonical state root at one height.
#[utoipa::path(
    get,
    path = "/v1/state-root/{height}",
    params(("height" = i64, Path, description = "Block height")),
    responses(
        (status = 200, description = "State root"),
        (status = 404, description = "Height not found"),
        (status = 403, description = "Missing chain8:node:blocks:read")
    ),
    security(("chain8:node:blocks:read" = [])),
    tag = "node"
)]
pub async fn state_root(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(height): Path<i64>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:node:blocks:read").await?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let row = sqlx::query(
        "SELECT state_root, block_id FROM node.state_snapshots \
         WHERE env_id = $1 AND height = $2",
    )
    .bind(a.env_id())
    .bind(height)
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "height not found".to_string()))?;
    conn.commit().await.map_err(err_db)?;
    let root: Vec<u8> = row.get("state_root");
    let id: Vec<u8> = row.get("block_id");
    Ok(Json(serde_json::json!({
        "height": height,
        "state_root": hex_string(&root),
        "block_id": hex_string(&id),
    })))
}

/// Validator vote submission body.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct VoteRequest {
    /// Chain identifier.
    pub chain: i64,
    /// Validator identifier.
    pub validator: i64,
    /// Height being voted on.
    pub height: i64,
    /// Consensus round.
    pub round: i64,
    /// Epoch of the vote.
    pub epoch: i64,
    /// Whether this is a precommit.
    pub precommit: bool,
    /// Block identity, hex encoded.
    pub block_id: String,
    /// Signature over the vote message, hex encoded.
    pub signature: String,
}

/// Record a validator's vote intent and return its acceptance.
#[utoipa::path(
    post,
    path = "/v1/votes",
    request_body = VoteRequest,
    responses(
        (status = 200, description = "Vote recorded"),
        (status = 409, description = "Conflicting or stale vote position"),
        (status = 403, description = "Missing chain8:node:votes:write")
    ),
    security(("chain8:node:votes:write" = [])),
    tag = "node"
)]
pub async fn record_vote(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<VoteRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize(&state, &headers, "chain8:node:votes:write").await?;
    let block = unhex(&body.block_id)?;
    if block.len() != 32 {
        return Err((StatusCode::BAD_REQUEST, "block_id must be 32 bytes".into()));
    }
    let signature = unhex(&body.signature)?;
    if signature.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "signature required".into()));
    }
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(err_db)?;
    let tip = sqlx::query_as::<_, (i64, i64, bool, [u8; 32])>(
        "SELECT height, round, precommit, block_id FROM node.vote_intents \
         WHERE env_id = $1 AND chain_id = $2 AND validator_id = $3 \
         ORDER BY height DESC, round DESC, precommit DESC LIMIT 1",
    )
    .bind(a.env_id())
    .bind(body.chain)
    .bind(body.validator)
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?;
    if let Some((height, round, precommit, block_id)) = tip {
        if height == body.height && round == body.round && precommit == body.precommit {
            conn.commit().await.map_err(err_db)?;
            if block_id.as_slice() == block.as_slice() {
                return Ok(Json(
                    serde_json::json!({ "recorded": true, "replayed": true }),
                ));
            }
            return Err((
                StatusCode::CONFLICT,
                "conflicting vote at the same position".into(),
            ));
        }
        if height > body.height
            || (height == body.height && (round, precommit) >= (body.round, body.precommit))
        {
            return Err((StatusCode::CONFLICT, "stale vote position".into()));
        }
    }
    sqlx::query(
        "INSERT INTO node.vote_intents \
         (env_id, chain_id, validator_id, height, round, precommit, epoch, block_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(a.env_id())
    .bind(body.chain)
    .bind(body.validator)
    .bind(body.height)
    .bind(body.round)
    .bind(body.precommit)
    .bind(body.epoch)
    .bind(&block)
    .execute(&mut *conn)
    .await
    .map_err(err_db)?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(
        serde_json::json!({ "recorded": true, "replayed": false }),
    ))
}
