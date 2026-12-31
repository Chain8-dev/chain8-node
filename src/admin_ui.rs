// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Node
// SPDX-License-Identifier: Apache-2.0

//! Chain8:Node operator surface - SDUI page and data definitions
//! (`DESIGN.md` §4).
//!
//! Sentin8:Dash and the Chain8 console are rendering hosts: the service
//! describes its admin pages here, the host paints them, and the sidebar
//! entries are published by `admin_ui` in the service registration so
//! `vertical enroll` writes them. Every read is gated by the same Shield
//! action the public API uses; the operator surface adds no second gate.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::Json;
use sentin8::sdui::page::{AdminPage, AdminUiAction, AdminUiActionType, AdminUiPage};
use sentin8::sdui::response::AdminUiResponse;
use sentin8::sdui::widget::{
    ButtonType, FormFieldType, FormMethod, SduiWidget, TextAlign, WidgetButton, WidgetCard,
    WidgetDataTable, WidgetDataTableColumn, WidgetForm, WidgetFormField, WidgetText,
    WidgetTextType,
};
use sqlx::Row;
use uuid::Uuid;

use crate::handlers::AppState;

/// Read scopes that may open the node operator surface.
const READ_SCOPES: &[&str] = &[
    "chain8:node:accounts:read",
    "chain8:node:supply:read",
    "chain8:node:blocks:read",
    "chain8:node:operations:read",
];

/// Authorize any one of the given Shield actions after identity verification.
async fn authorize_any(
    state: &AppState,
    headers: &HeaderMap,
    actions: &[&str],
) -> Result<crate::auth::AuthContext, (StatusCode, String)> {
    let a = crate::auth::verify(&state.workload_registry, &state.config, headers).await?;
    let mut last = None;
    for action in actions {
        match crate::policy::require(
            &state.policy,
            &a,
            headers,
            sentin8::shield::EvalTarget::new(*action),
        )
        .await
        {
            Ok(_) => return Ok(a),
            Err(error) => last = Some(error),
        }
    }
    Err(last.unwrap_or((
        StatusCode::FORBIDDEN,
        "missing a chain8:node read scope".into(),
    )))
}

/// Read the tenant context onto an admin connection.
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

/// Parse an integer field that the SDUI renderer sends as a string.
fn int_value(value: &serde_json::Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
}

fn text_value(value: &serde_json::Value) -> Option<String> {
    value
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn col(key: &str, label: &str, sortable: bool) -> WidgetDataTableColumn {
    WidgetDataTableColumn {
        key: key.into(),
        label: label.into(),
        sortable,
        width: None,
        format: None,
    }
}

fn table(columns: Vec<WidgetDataTableColumn>, endpoint: &str, empty: &str) -> SduiWidget {
    table_with_actions(columns, endpoint, empty, vec![])
}

fn table_with_actions(
    columns: Vec<WidgetDataTableColumn>,
    endpoint: &str,
    empty: &str,
    row_actions: Vec<WidgetButton>,
) -> SduiWidget {
    SduiWidget::DataTable(WidgetDataTable {
        columns,
        data_endpoint: endpoint.into(),
        sortable: true,
        filterable: true,
        page_size: 50,
        empty_message: Some(empty.into()),
        row_link: None,
        row_actions,
    })
}

fn row_action(label: &str, endpoint: &str) -> WidgetButton {
    WidgetButton {
        label: label.into(),
        button_type: ButtonType::Primary,
        route: None,
        endpoint: Some(endpoint.into()),
        icon: None,
    }
}

fn card(title: &str, body: &str) -> SduiWidget {
    SduiWidget::Card(WidgetCard {
        title: Some(title.into()),
        subtitle: None,
        children: vec![SduiWidget::Text(WidgetText {
            text: body.into(),
            text_type: WidgetTextType::Body,
            align: TextAlign::Left,
            max_lines: None,
        })],
        actions: vec![],
    })
}

fn form_field(
    key: &str,
    label: &str,
    field_type: FormFieldType,
    required: bool,
    placeholder: Option<&str>,
    help_text: Option<&str>,
) -> WidgetFormField {
    WidgetFormField {
        key: key.into(),
        label: label.into(),
        field_type,
        required,
        placeholder: placeholder.map(Into::into),
        default_value: None,
        options: None,
        validation: None,
        width: None,
        help_text: help_text.map(Into::into),
        visible_if: None,
    }
}

/// A select field whose option list is published and whose first option is the
/// default, so the form submits a valid value without the operator touching it.
fn select_field(
    key: &str,
    label: &str,
    options: &[(&str, &str)],
    help_text: Option<&str>,
) -> WidgetFormField {
    WidgetFormField {
        key: key.into(),
        label: label.into(),
        field_type: FormFieldType::Select,
        required: true,
        placeholder: None,
        default_value: options
            .first()
            .map(|(value, _)| serde_json::Value::String((*value).into())),
        options: Some(
            options
                .iter()
                .map(|(value, label)| sentin8::sdui::widget::FormFieldOption {
                    value: (*value).into(),
                    label: (*label).into(),
                })
                .collect(),
        ),
        validation: None,
        width: None,
        help_text: help_text.map(Into::into),
        visible_if: None,
    }
}

fn link(label: &str, route: &str) -> AdminUiAction {
    AdminUiAction {
        label: label.into(),
        action_type: AdminUiActionType::Link,
        route: Some(route.into()),
        endpoint: None,
        icon: Some("0xe145".into()),
    }
}

/// `GET /v1/admin/ui/{page}` - SDUI page definitions for the node surface.
#[utoipa::path(
    get,
    path = "/v1/admin/ui/{page}",
    params(("page" = String, Path, description = "Admin UI page route")),
    responses(
        (status = 200, description = "SDUI page definition", body = sentin8::sdui::AdminUiResponse),
        (status = 403, description = "Caller lacks a chain8:node read scope"),
        (status = 404, description = "Unknown page")
    ),
    security(("chain8:node:blocks:read" = [])),
    tag = "admin-ui"
)]
pub async fn get_admin_ui(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(page): Path<String>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    let _ = authorize_any(&state, &headers, READ_SCOPES).await?;
    // The route is a wildcard (`/v1/admin/ui/{*page}`) so nested page routes
    // such as `assets/new` resolve; the capture carries a leading slash.
    let page = page.trim_start_matches('/');
    let Some(def) = page_definition(page) else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("Unknown admin UI page: {page}"),
        ));
    };
    Ok(Json(AdminUiResponse::page(def)))
}

/// Resolve one admin page definition, or `None` for an unknown route.
///
/// Pure: no state, no authentication. The handler authorizes and then calls
/// this, and the contract test asserts every registered page resolves.
pub fn page_definition(page: &str) -> Option<AdminUiPage> {
    match page {
        "overview" => Some(
            AdminPage::new("Node Overview")
                .widget(card(
                    "Settlement chain",
                    "Chain8:Node evaluates signed settlement commands against an ordered \
                 block history and verifies the certificate for each block. A block is \
                 final once strictly more than two thirds of the configured weight \
                 certifies it. Supply changes only by an authorized mint or a holder \
                 redemption; this service holds public keys only and asks Sentin8:Keys \
                 to sign by key reference.",
                ))
                .widget(table(
                    vec![col("metric", "Metric", true), col("value", "Value", true)],
                    "/overview",
                    "No chain state recorded yet.",
                ))
                .build(),
        ),
        "assets" => Some(
            AdminPage::new("Assets")
                .action(link("Register asset", "assets/new"))
                .widget(card(
                    "Registered assets",
                    "An asset is a registry row: code, reference currency, type, per-unit value \
                 on its backing basis, fee cap, issuer and reserve authority, and status. The \
                 asset type names the backing basis, redemption basis, mint evidence and income \
                 class the mechanism reads from data. The protocol names an asset by id and \
                 never branches on a hardcoded code or type. A newly registered asset starts in \
                 draft; an operator activates it once the rule version, custody agreement and \
                 payout rail are approved.",
                ))
                .widget(table_with_actions(
                    vec![
                        col("asset_id", "Asset", true),
                        col("code", "Code", true),
                        col("asset_type", "Type", true),
                        col("currency", "Currency", true),
                        col("par", "Par", true),
                        col("backing_basis", "Backing", true),
                        col("decimals", "Decimals", true),
                        col("fee_cap_bps", "Fee cap (bps)", true),
                        col("status", "Status", true),
                        col("rule_version", "Rule version", true),
                    ],
                    "/assets",
                    "No assets registered yet.",
                    vec![
                        row_action("Activate", "/v1/admin/assets/{id}/activate"),
                        row_action("Suspend", "/v1/admin/assets/{id}/suspend"),
                        row_action("Retire", "/v1/admin/assets/{id}/retire"),
                    ],
                ))
                .widget(SduiWidget::Form(WidgetForm {
                    fields: vec![],
                    submit_endpoint: "/v1/admin/assets/seed".into(),
                    submit_label: "Seed asset profile".into(),
                    cancel_label: "Cancel".into(),
                    method: FormMethod::Post,
                }))
                .build(),
        ),
        "assets/new" => Some(
            AdminPage::new("Register Asset")
                .widget(card(
                    "Asset registry row",
                    "Register one asset as an asset row. The issuer and reserve authority \
                 are key identifiers resolved by Sentin8:Keys at signing time; no key material \
                 is stored here. The asset type is the rule-profile row the mechanism reads: \
                 backing basis, redemption basis, mint evidence and income class. Reserve \
                 classes and the regulatory profile are separate configuration rows for the \
                 same asset id.",
                ))
                .widget(SduiWidget::Form(WidgetForm {
                    fields: vec![
                        form_field(
                            "asset_id",
                            "Asset id",
                            FormFieldType::Number,
                            true,
                            Some("positive integer"),
                            None,
                        ),
                        form_field(
                            "code",
                            "Asset code",
                            FormFieldType::Text,
                            true,
                            Some("the asset's short code"),
                            None,
                        ),
                        form_field(
                            "currency",
                            "Reference currency",
                            FormFieldType::Text,
                            true,
                            Some("uppercase reference code"),
                            Some("The reference currency code, uppercase letters, at least three."),
                        ),
                        select_field(
                            "asset_type",
                            "Asset type",
                            &[
                                ("stablecoin", "Stablecoin"),
                                ("tokenised_fund", "Tokenised fund"),
                                ("tokenised_bond", "Tokenised bond"),
                                ("tokenised_equity", "Tokenised equity"),
                                ("commodity", "Commodity"),
                                ("tokenised_receivable", "Tokenised receivable"),
                            ],
                            Some("The rule-profile row the mechanism reads; a new type is a row."),
                        ),
                        select_field(
                            "backing_basis",
                            "Backing basis",
                            &[("par", "Par"), ("nav", "Net asset value"), ("quantity", "Quantity")],
                            Some("What one asset unit is backed by; the reserve test reads it."),
                        ),
                        select_field(
                            "redemption_basis",
                            "Redemption basis",
                            &[
                                ("par", "Par"),
                                ("nav", "Net asset value"),
                                ("in_kind", "In kind"),
                                ("none", "None"),
                            ],
                            Some("What the redemption gross is denominated in."),
                        ),
                        select_field(
                            "mint_evidence",
                            "Mint evidence",
                            &[
                                ("fiat_posting", "Fiat posting"),
                                ("subscription", "Subscription"),
                                ("custody_attestation", "Custody attestation"),
                                ("in_kind_deposit", "In-kind deposit"),
                            ],
                            Some("The settled evidence a mint of this asset must carry."),
                        ),
                        form_field(
                            "par",
                            "Par value",
                            FormFieldType::Number,
                            true,
                            Some("per-unit value on the backing basis"),
                            Some("One asset unit is backed by this per-unit value on the backing basis."),
                        ),
                        WidgetFormField {
                            key: "decimals".into(),
                            label: "Decimals".into(),
                            field_type: FormFieldType::Number,
                            required: true,
                            placeholder: Some("0 to 18".into()),
                            default_value: Some(serde_json::Value::from(0)),
                            options: None,
                            validation: None,
                            width: None,
                            help_text: Some("The asset's unit denomination.".into()),
                            visible_if: None,
                        },
                        form_field(
                            "fee_cap_bps",
                            "Fee cap (bps)",
                            FormFieldType::Number,
                            true,
                            Some("basis points, below 10000"),
                            Some("A redemption fee above this cap is invalid at protocol validation."),
                        ),
                        form_field(
                            "issuer_authority",
                            "Issuer authority",
                            FormFieldType::Number,
                            true,
                            Some("key identifier"),
                            Some("The issuer authority key identity, resolved by Sentin8:Keys."),
                        ),
                        form_field(
                            "reserve_authority",
                            "Reserve authority",
                            FormFieldType::Number,
                            true,
                            Some("key identifier"),
                            Some("The reserve authority key identity, resolved by Sentin8:Keys."),
                        ),
                        form_field(
                            "rule_version",
                            "Rule version",
                            FormFieldType::Number,
                            true,
                            Some("1"),
                            None,
                        ),
                        WidgetFormField {
                            key: "income_allowed".into(),
                            label: "Income distribution".into(),
                            field_type: FormFieldType::Toggle,
                            required: false,
                            placeholder: None,
                            default_value: Some(serde_json::Value::Bool(false)),
                            options: None,
                            validation: None,
                            width: None,
                            help_text: Some(
                                "Only on an asset type whose rule profile declares the income class."
                                    .into(),
                            ),
                            visible_if: None,
                        },
                    ],
                    submit_endpoint: "/v1/admin/assets".into(),
                    submit_label: "Register asset".into(),
                    cancel_label: "Cancel".into(),
                    method: FormMethod::Post,
                }))
                .build(),
        ),
        "accounts" => Some(
            AdminPage::new("Accounts")
                .widget(card(
                    "Admitted accounts",
                    "Every account maps one-to-one to a KYC'd legal entity with its residency \
                 recorded. Only admitted accounts hold or receive an asset; a frozen \
                 account's transfer legs are invalid at execution.",
                ))
                .widget(table(
                    vec![
                        col("account_id", "Account", true),
                        col("entity_id", "Entity", true),
                        col("residency", "Residency", true),
                        col("evidence", "Evidence", true),
                        col("status", "Status", true),
                        col("reason", "Reason", false),
                    ],
                    "/accounts",
                    "No accounts admitted yet.",
                ))
                .build(),
        ),
        "blocks" => Some(
            AdminPage::new("Blocks")
                .widget(card(
                    "Certified history",
                    "A committed block's state is final; the same ordered transactions produce \
                 the same state root on every node. Chain history is never deleted or \
                 rewritten.",
                ))
                .widget(table(
                    vec![
                        col("height", "Height", true),
                        col("block_id", "Block", true),
                        col("state_root", "State root", true),
                        col("epoch", "Epoch", true),
                        col("round", "Round", true),
                        col("committed_at", "Committed", true),
                    ],
                    "/blocks",
                    "No blocks committed yet.",
                ))
                .build(),
        ),
        "operations" => Some(
            AdminPage::new("Operations")
                .action(link("Submit operation", "operations/new"))
                .widget(card(
                    "Operation intake",
                    "An operation intake record is created before block execution and records \
                 its outcome: pending, committed or rejected, with the block height or the \
                 rejection code. A reused idempotency key with a different body is a \
                 conflict.",
                ))
                .widget(table(
                    vec![
                        col("operation_id", "Operation", true),
                        col("kind", "Kind", true),
                        col("asset_id", "Asset", true),
                        col("actor_id", "Actor", true),
                        col("sequence", "Sequence", true),
                        col("outcome", "Outcome", true),
                        col("block_height", "Height", true),
                        col("error_code", "Error", false),
                    ],
                    "/operations",
                    "No operations recorded yet.",
                ))
                .build(),
        ),
        "operations/new" => Some(
            AdminPage::new("Submit Operation")
                .widget(card(
                    "Operation intake",
                    "Record an operation intake before block execution. The response is the \
                 operation identity and its outcome; a signed command still has to be \
                 certified in a block by the validator set.",
                ))
                .widget(SduiWidget::Form(WidgetForm {
                    fields: vec![
                        form_field(
                            "kind",
                            "Operation kind",
                            FormFieldType::Text,
                            true,
                            Some("e.g. transfer, mint, redeem"),
                            None,
                        ),
                        form_field(
                            "asset_id",
                            "Asset id",
                            FormFieldType::Number,
                            true,
                            Some("e.g. 1"),
                            None,
                        ),
                        form_field(
                            "actor_id",
                            "Actor id",
                            FormFieldType::Number,
                            true,
                            Some("e.g. 1001"),
                            None,
                        ),
                        form_field(
                            "sequence",
                            "Actor sequence",
                            FormFieldType::Number,
                            true,
                            Some("next sequence for the actor"),
                            Some("A sequence gap or repeat is rejected at execution."),
                        ),
                    ],
                    submit_endpoint: "/v1/admin/operations".into(),
                    submit_label: "Submit operation".into(),
                    cancel_label: "Cancel".into(),
                    method: FormMethod::Post,
                }))
                .build(),
        ),
        "validators" => Some(
            AdminPage::new("Validators")
                .widget(card(
                    "Validator sets",
                    "The committee that certifies a block is runtime data: an epoch maps \
                 validator identities to ML-DSA-65 verifying keys and weights. Only the \
                 current committee can certify a successor.",
                ))
                .widget(table(
                    vec![
                        col("epoch", "Epoch", true),
                        col("validator_id", "Validator", true),
                        col("weight", "Weight", true),
                        col("active", "Active", true),
                        col("public_key", "Public key", false),
                    ],
                    "/validators",
                    "No validator set registered yet.",
                ))
                .build(),
        ),
        "votes" => Some(
            AdminPage::new("Votes")
                .widget(card(
                    "Vote journal",
                    "A validator vote is recorded under a high-water ordering: an exact replay \
                 is accepted, while a conflicting block at the same position or a stale \
                 position is refused.",
                ))
                .widget(table(
                    vec![
                        col("chain_id", "Chain", false),
                        col("validator_id", "Validator", true),
                        col("height", "Height", true),
                        col("round", "Round", true),
                        col("precommit", "Precommit", true),
                        col("epoch", "Epoch", true),
                        col("block_id", "Block", false),
                    ],
                    "/votes",
                    "No votes recorded yet.",
                ))
                .build(),
        ),
        "day-closes" => Some(
            AdminPage::new("Day Closes")
                .widget(card(
                    "Pinned exposure",
                    "A day close pins supply and reserved claims at one block height and cutoff \
                 instant. The reserve test reads the supply at that height, never the \
                 current tip.",
                ))
                .widget(table(
                    vec![
                        col("asset_id", "Asset", true),
                        col("ordinal", "Ordinal", true),
                        col("cutoff", "Cutoff", true),
                        col("height", "Height", true),
                        col("supply", "Supply", true),
                        col("reserved", "Reserved", true),
                    ],
                    "/day-closes",
                    "No day close pinned yet.",
                ))
                .build(),
        ),
        _ => None,
    }
}

/// `GET /v1/admin/overview` - settlement posture counters.
#[utoipa::path(
    get,
    path = "/v1/admin/overview",
    responses(
        (status = 200, description = "Node posture counters", body = Vec<serde_json::Value>),
        (status = 403, description = "Caller lacks a chain8:node read scope")
    ),
    security(("chain8:node:supply:read" = [])),
    tag = "admin-ui"
)]
pub async fn admin_overview(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize_any(&state, &headers, &["chain8:node:supply:read"]).await?;
    let env_id = a.env_id();
    let mut conn = state
        .pool
        .begin()
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    set_tenant_context(&mut conn, env_id)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    let metrics: Vec<(&str, &str)> = vec![
        (
            "Committed blocks",
            "SELECT count(*)::BIGINT FROM node.blocks WHERE env_id = $1",
        ),
        (
            "State snapshots",
            "SELECT count(*)::BIGINT FROM node.state_snapshots WHERE env_id = $1",
        ),
        (
            "Operations",
            "SELECT count(*)::BIGINT FROM node.operations WHERE env_id = $1",
        ),
        (
            "Pending operations",
            "SELECT count(*)::BIGINT FROM node.operations WHERE env_id = $1 AND outcome = 'pending'",
        ),
        (
            "Rejected operations",
            "SELECT count(*)::BIGINT FROM node.operations WHERE env_id = $1 AND outcome = 'rejected'",
        ),
        (
            "Active validators",
            "SELECT count(*)::BIGINT FROM node.validator_set WHERE env_id = $1 AND active",
        ),
    ];
    let mut rows = Vec::with_capacity(metrics.len());
    for (metric, sql) in metrics {
        let value: i64 = sqlx::query_scalar(sql)
            .bind(env_id)
            .fetch_one(&mut *conn)
            .await
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
        rows.push(serde_json::json!({ "id": metric, "metric": metric, "value": value }));
    }
    conn.commit()
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    Ok(Json(serde_json::Value::Array(rows)))
}

/// `GET /v1/admin/assets` - registered assets.
#[utoipa::path(
    get,
    path = "/v1/admin/assets",
    responses(
        (status = 200, description = "Asset registry rows", body = Vec<serde_json::Value>),
        (status = 403, description = "Caller lacks a chain8:node read scope")
    ),
    security(("chain8:node:blocks:read" = [])),
    tag = "admin-ui"
)]
pub async fn admin_assets(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize_any(&state, &headers, &["chain8:node:blocks:read"]).await?;
    let env_id = a.env_id();
    let mut conn = state
        .pool
        .begin()
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    set_tenant_context(&mut conn, env_id)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    let rows = sqlx::query(
        "SELECT asset_id, code, currency, par, fee_cap_bps, status, rule_version, \
                asset_type, backing_basis, redemption_basis, mint_evidence, \
                income_allowed, decimals \
         FROM node.assets WHERE env_id = $1 ORDER BY asset_id LIMIT 200",
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    conn.commit()
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    let out: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            let asset_id: i64 = row.get("asset_id");
            serde_json::json!({
                "id": asset_id,
                "asset_id": asset_id,
                "code": row.get::<String, _>("code"),
                "currency": row.get::<String, _>("currency"),
                "par": row.get::<i64, _>("par"),
                "fee_cap_bps": row.get::<i32, _>("fee_cap_bps"),
                "status": row.get::<String, _>("status"),
                "rule_version": row.get::<i64, _>("rule_version"),
                "asset_type": row.get::<String, _>("asset_type"),
                "backing_basis": row.get::<String, _>("backing_basis"),
                "redemption_basis": row.get::<String, _>("redemption_basis"),
                "mint_evidence": row.get::<String, _>("mint_evidence"),
                "income_allowed": row.get::<bool, _>("income_allowed"),
                "decimals": row.get::<i32, _>("decimals"),
            })
        })
        .collect();
    Ok(Json(serde_json::Value::Array(out)))
}

/// `GET /v1/admin/accounts` - admitted accounts.
#[utoipa::path(
    get,
    path = "/v1/admin/accounts",
    responses(
        (status = 200, description = "Account rows", body = Vec<serde_json::Value>),
        (status = 403, description = "Caller lacks a chain8:node read scope")
    ),
    security(("chain8:node:accounts:read" = [])),
    tag = "admin-ui"
)]
pub async fn admin_accounts(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize_any(&state, &headers, &["chain8:node:accounts:read"]).await?;
    let env_id = a.env_id();
    let mut conn = state
        .pool
        .begin()
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    set_tenant_context(&mut conn, env_id)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    let rows = sqlx::query(
        "SELECT account_id, entity_id, residency, evidence, status, reason \
         FROM node.accounts WHERE env_id = $1 ORDER BY account_id LIMIT 200",
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    conn.commit()
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    let out: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            let account_id: i64 = row.get("account_id");
            serde_json::json!({
                "id": account_id,
                "account_id": account_id,
                "entity_id": row.get::<i64, _>("entity_id"),
                "residency": row.get::<i64, _>("residency"),
                "evidence": row.get::<i64, _>("evidence"),
                "status": row.get::<String, _>("status"),
                "reason": row.get::<Option<i64>, _>("reason"),
            })
        })
        .collect();
    Ok(Json(serde_json::Value::Array(out)))
}

/// `GET /v1/admin/blocks` - committed block headers.
#[utoipa::path(
    get,
    path = "/v1/admin/blocks",
    responses(
        (status = 200, description = "Block rows", body = Vec<serde_json::Value>),
        (status = 403, description = "Caller lacks a chain8:node read scope")
    ),
    security(("chain8:node:blocks:read" = [])),
    tag = "admin-ui"
)]
pub async fn admin_blocks(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize_any(&state, &headers, &["chain8:node:blocks:read"]).await?;
    let env_id = a.env_id();
    let mut conn = state
        .pool
        .begin()
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    set_tenant_context(&mut conn, env_id)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    let rows = sqlx::query(
        "SELECT height, encode(block_id, 'hex') AS block_id, \
                encode(state_root, 'hex') AS state_root, epoch, round, committed_at \
         FROM node.blocks WHERE env_id = $1 ORDER BY height DESC LIMIT 200",
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    conn.commit()
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    let out: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            let height: i64 = row.get("height");
            serde_json::json!({
                "id": height,
                "height": height,
                "block_id": row.get::<String, _>("block_id"),
                "state_root": row.get::<String, _>("state_root"),
                "epoch": row.get::<i64, _>("epoch"),
                "round": row.get::<i64, _>("round"),
                "committed_at": row
                    .get::<chrono::DateTime<chrono::Utc>, _>("committed_at")
                    .to_rfc3339(),
            })
        })
        .collect();
    Ok(Json(serde_json::Value::Array(out)))
}

/// `GET /v1/admin/operations` - operation intake records.
#[utoipa::path(
    get,
    path = "/v1/admin/operations",
    responses(
        (status = 200, description = "Operation rows", body = Vec<serde_json::Value>),
        (status = 403, description = "Caller lacks a chain8:node read scope")
    ),
    security(("chain8:node:operations:read" = [])),
    tag = "admin-ui"
)]
pub async fn admin_operations(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize_any(&state, &headers, &["chain8:node:operations:read"]).await?;
    let env_id = a.env_id();
    let mut conn = state
        .pool
        .begin()
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    set_tenant_context(&mut conn, env_id)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    let rows = sqlx::query(
        "SELECT operation_id, kind, asset_id, actor_id, sequence, outcome, \
                block_height, error_code, created_at \
         FROM node.operations WHERE env_id = $1 ORDER BY created_at DESC, operation_id LIMIT 200",
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    conn.commit()
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    let out: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            let operation_id: Uuid = row.get("operation_id");
            serde_json::json!({
                "id": operation_id,
                "operation_id": operation_id,
                "kind": row.get::<String, _>("kind"),
                "asset_id": row.get::<i64, _>("asset_id"),
                "actor_id": row.get::<i64, _>("actor_id"),
                "sequence": row.get::<i64, _>("sequence"),
                "outcome": row.get::<String, _>("outcome"),
                "block_height": row.get::<Option<i64>, _>("block_height"),
                "error_code": row.get::<Option<String>, _>("error_code"),
                "created_at": row
                    .get::<chrono::DateTime<chrono::Utc>, _>("created_at")
                    .to_rfc3339(),
            })
        })
        .collect();
    Ok(Json(serde_json::Value::Array(out)))
}

/// `GET /v1/admin/validators` - validator set rows.
#[utoipa::path(
    get,
    path = "/v1/admin/validators",
    responses(
        (status = 200, description = "Validator rows", body = Vec<serde_json::Value>),
        (status = 403, description = "Caller lacks a chain8:node read scope")
    ),
    security(("chain8:node:blocks:read" = [])),
    tag = "admin-ui"
)]
pub async fn admin_validators(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize_any(&state, &headers, &["chain8:node:blocks:read"]).await?;
    let env_id = a.env_id();
    let mut conn = state
        .pool
        .begin()
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    set_tenant_context(&mut conn, env_id)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    let rows = sqlx::query(
        "SELECT epoch, validator_id, encode(public_key, 'hex') AS public_key, weight, active \
         FROM node.validator_set WHERE env_id = $1 \
         ORDER BY epoch DESC, validator_id LIMIT 200",
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    conn.commit()
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    let out: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            let epoch: i64 = row.get("epoch");
            let validator_id: i64 = row.get("validator_id");
            serde_json::json!({
                "id": format!("{epoch}:{validator_id}"),
                "epoch": epoch,
                "validator_id": validator_id,
                "weight": row.get::<i64, _>("weight"),
                "active": row.get::<bool, _>("active"),
                "public_key": row.get::<String, _>("public_key"),
            })
        })
        .collect();
    Ok(Json(serde_json::Value::Array(out)))
}

/// `GET /v1/admin/votes` - validator vote intents.
#[utoipa::path(
    get,
    path = "/v1/admin/votes",
    responses(
        (status = 200, description = "Vote rows", body = Vec<serde_json::Value>),
        (status = 403, description = "Caller lacks a chain8:node read scope")
    ),
    security(("chain8:node:blocks:read" = [])),
    tag = "admin-ui"
)]
pub async fn admin_votes(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize_any(&state, &headers, &["chain8:node:blocks:read"]).await?;
    let env_id = a.env_id();
    let mut conn = state
        .pool
        .begin()
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    set_tenant_context(&mut conn, env_id)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    let rows = sqlx::query(
        "SELECT chain_id, validator_id, height, round, precommit, epoch, \
                encode(block_id, 'hex') AS block_id \
         FROM node.vote_intents WHERE env_id = $1 ORDER BY height DESC, round DESC LIMIT 200",
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    conn.commit()
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    let out: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            let chain_id: i64 = row.get("chain_id");
            let validator_id: i64 = row.get("validator_id");
            let height: i64 = row.get("height");
            let round: i64 = row.get("round");
            let precommit: bool = row.get("precommit");
            serde_json::json!({
                "id": format!("{chain_id}:{validator_id}:{height}:{round}:{precommit}"),
                "chain_id": chain_id,
                "validator_id": validator_id,
                "height": height,
                "round": round,
                "precommit": precommit,
                "epoch": row.get::<i64, _>("epoch"),
                "block_id": row.get::<String, _>("block_id"),
            })
        })
        .collect();
    Ok(Json(serde_json::Value::Array(out)))
}

/// `GET /v1/admin/day-closes` - pinned day-close exposure.
#[utoipa::path(
    get,
    path = "/v1/admin/day-closes",
    responses(
        (status = 200, description = "Day close rows", body = Vec<serde_json::Value>),
        (status = 403, description = "Caller lacks a chain8:node read scope")
    ),
    security(("chain8:node:blocks:read" = [])),
    tag = "admin-ui"
)]
pub async fn admin_day_closes(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = authorize_any(&state, &headers, &["chain8:node:blocks:read"]).await?;
    let env_id = a.env_id();
    let mut conn = state
        .pool
        .begin()
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    set_tenant_context(&mut conn, env_id)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    let rows = sqlx::query(
        "SELECT asset_id, ordinal, cutoff, height, supply, reserved \
         FROM node.day_closes WHERE env_id = $1 ORDER BY ordinal DESC, asset_id LIMIT 200",
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    conn.commit()
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    let out: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            let asset_id: i64 = row.get("asset_id");
            let ordinal: i64 = row.get("ordinal");
            serde_json::json!({
                "id": format!("{asset_id}:{ordinal}"),
                "asset_id": asset_id,
                "ordinal": ordinal,
                "cutoff": row.get::<i64, _>("cutoff"),
                "height": row.get::<i64, _>("height"),
                "supply": row.get::<i64, _>("supply"),
                "reserved": row.get::<i64, _>("reserved"),
            })
        })
        .collect();
    Ok(Json(serde_json::Value::Array(out)))
}

/// `POST /v1/admin/operations` - operation intake from the admin form.
///
/// # Errors
///
/// Returns a validation or authorization refusal; on success it records the
/// intake through the public handler and redirects to the operations list.
#[utoipa::path(
    post,
    path = "/v1/admin/operations",
    request_body = serde_json::Value,
    responses(
        (status = 200, description = "Operation recorded (SDUI redirect)", body = sentin8::sdui::AdminUiResponse),
        (status = 400, description = "Invalid operation fields"),
        (status = 403, description = "Caller lacks chain8:node:operations:write"),
        (status = 409, description = "Idempotency conflict")
    ),
    security(("chain8:node:operations:write" = [])),
    tag = "admin-ui"
)]
pub async fn admin_accept_operation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    let kind = text_value(&body["kind"])
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "kind is required".to_string()))?;
    let asset_id = int_value(&body["asset_id"]).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "asset_id must be an integer".to_string(),
        )
    })?;
    let actor_id = int_value(&body["actor_id"]).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "actor_id must be an integer".to_string(),
        )
    })?;
    let sequence = int_value(&body["sequence"]).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "sequence must be an integer".to_string(),
        )
    })?;
    let mut forwarding = headers.clone();
    let key = text_value(&body["idempotency_key"]).unwrap_or_else(|| Uuid::new_v4().to_string());
    let value = HeaderValue::from_str(&key).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "invalid idempotency key".to_string(),
        )
    })?;
    forwarding.insert("idempotency-key", value);
    let payload = serde_json::json!({
        "asset_id": asset_id,
        "actor_id": actor_id,
        "sequence": sequence,
        "kind": kind,
    });
    let _ = crate::handlers::accept_operation(State(state), forwarding, Json(payload)).await?;
    Ok(Json(AdminUiResponse::redirect("operations")))
}

/// `POST /v1/admin/assets` - register one asset row from the admin form.
///
/// # Errors
///
/// Returns a validation or authorization refusal, or redirects to the asset
/// list.
#[utoipa::path(
    post,
    path = "/v1/admin/assets",
    request_body = serde_json::Value,
    responses(
        (status = 200, description = "Asset registered (SDUI redirect)", body = sentin8::sdui::AdminUiResponse),
        (status = 400, description = "Invalid asset row"),
        (status = 403, description = "Caller lacks chain8:node:blocks:write"),
        (status = 409, description = "Asset already registered")
    ),
    security(("chain8:node:blocks:write" = [])),
    tag = "admin-ui"
)]
pub async fn admin_register_asset(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    let a = authorize_any(&state, &headers, &["chain8:node:blocks:write"]).await?;
    let required = |key: &str| -> Result<i64, (StatusCode, String)> {
        int_value(&body[key])
            .ok_or_else(|| (StatusCode::BAD_REQUEST, format!("{key} must be an integer")))
    };
    let fee_cap_bps = i32::try_from(required("fee_cap_bps")?).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "fee_cap_bps out of range".to_string(),
        )
    })?;
    let asset = crate::seed::SeedAsset {
        asset_id: required("asset_id")?,
        code: text_value(&body["code"])
            .ok_or_else(|| (StatusCode::BAD_REQUEST, "code is required".to_string()))?,
        currency: text_value(&body["currency"])
            .ok_or_else(|| (StatusCode::BAD_REQUEST, "currency is required".to_string()))?,
        par: required("par")?,
        fee_cap_bps,
        issuer_authority: required("issuer_authority")?,
        reserve_authority: required("reserve_authority")?,
        rule_version: int_value(&body["rule_version"]).unwrap_or(1),
        asset_type: text_value(&body["asset_type"]).unwrap_or_else(|| "stablecoin".into()),
        backing_basis: text_value(&body["backing_basis"]).unwrap_or_else(|| "par".into()),
        redemption_basis: text_value(&body["redemption_basis"]).unwrap_or_else(|| "par".into()),
        mint_evidence: text_value(&body["mint_evidence"]).unwrap_or_else(|| "fiat_posting".into()),
        income_allowed: body["income_allowed"]
            .as_bool()
            .or_else(|| body["income_allowed"].as_str().map(|s| s == "true"))
            .unwrap_or(false),
        decimals: int_value(&body["decimals"]).unwrap_or(0),
    };
    crate::seed::validate(&asset).map_err(|error| (StatusCode::BAD_REQUEST, error))?;
    let mut conn = state
        .pool
        .begin()
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    let inserted = crate::seed::apply_asset(&mut conn, a.env_id(), &asset)
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    conn.commit()
        .await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()))?;
    if inserted == 0 {
        return Err((
            StatusCode::CONFLICT,
            "an asset with this id is already registered".into(),
        ));
    }
    Ok(Json(AdminUiResponse::redirect("assets")))
}

/// `POST /v1/admin/assets/{id}/activate` - move an asset to active.
///
/// # Errors
///
/// Returns an authorization refusal, a missing asset, or an invalid status
/// transition.
#[utoipa::path(
    post,
    path = "/v1/admin/assets/{id}/activate",
    params(("id" = i64, Path, description = "Asset identifier")),
    responses(
        (status = 200, description = "Asset activated (SDUI redirect)", body = sentin8::sdui::AdminUiResponse),
        (status = 403, description = "Caller lacks chain8:node:blocks:write"),
        (status = 404, description = "Asset not found"),
        (status = 409, description = "Invalid status transition")
    ),
    security(("chain8:node:blocks:write" = [])),
    tag = "admin-ui"
)]
pub async fn admin_activate_asset(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    admin_asset_transition(state, headers, id, "activate").await
}

/// `POST /v1/admin/assets/{id}/suspend` - suspend an active asset.
///
/// # Errors
///
/// Returns an authorization refusal, a missing asset, or an invalid status
/// transition.
#[utoipa::path(
    post,
    path = "/v1/admin/assets/{id}/suspend",
    params(("id" = i64, Path, description = "Asset identifier")),
    responses(
        (status = 200, description = "Asset suspended (SDUI redirect)", body = sentin8::sdui::AdminUiResponse),
        (status = 403, description = "Caller lacks chain8:node:blocks:write"),
        (status = 404, description = "Asset not found"),
        (status = 409, description = "Invalid status transition")
    ),
    security(("chain8:node:blocks:write" = [])),
    tag = "admin-ui"
)]
pub async fn admin_suspend_asset(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    admin_asset_transition(state, headers, id, "suspend").await
}

/// `POST /v1/admin/assets/{id}/retire` - retire an asset.
///
/// # Errors
///
/// Returns an authorization refusal, a missing asset, or an invalid status
/// transition.
#[utoipa::path(
    post,
    path = "/v1/admin/assets/{id}/retire",
    params(("id" = i64, Path, description = "Asset identifier")),
    responses(
        (status = 200, description = "Asset retired (SDUI redirect)", body = sentin8::sdui::AdminUiResponse),
        (status = 403, description = "Caller lacks chain8:node:blocks:write"),
        (status = 404, description = "Asset not found"),
        (status = 409, description = "Invalid status transition")
    ),
    security(("chain8:node:blocks:write" = [])),
    tag = "admin-ui"
)]
pub async fn admin_retire_asset(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    admin_asset_transition(state, headers, id, "retire").await
}

/// Apply one asset status transition. The registry status is a transition
/// only: draft becomes active, active suspends and resumes, and any
/// non-retired asset retires. Retirement is final.
async fn admin_asset_transition(
    state: AppState,
    headers: HeaderMap,
    id: i64,
    transition: &str,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    let a = authorize_any(&state, &headers, &["chain8:node:blocks:write"]).await?;
    let db_err = || {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "database error".to_string(),
        )
    };
    let mut conn = state.pool.begin().await.map_err(|_| db_err())?;
    set_tenant_context(&mut conn, a.env_id())
        .await
        .map_err(|_| db_err())?;
    let current: Option<String> = sqlx::query_scalar(
        "SELECT status FROM node.assets WHERE env_id = $1 AND asset_id = $2 FOR UPDATE",
    )
    .bind(a.env_id())
    .bind(id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|_| db_err())?;
    let Some(current) = current else {
        return Err((StatusCode::NOT_FOUND, "asset not found".into()));
    };
    let next = match (transition, current.as_str()) {
        ("activate", "draft") | ("activate", "suspended") => "active",
        ("suspend", "active") => "suspended",
        ("retire", "draft") | ("retire", "active") | ("retire", "suspended") => "retired",
        ("activate", "active") => {
            conn.commit().await.map_err(|_| db_err())?;
            return Ok(Json(AdminUiResponse::redirect("assets")));
        }
        ("suspend", "suspended") => {
            conn.commit().await.map_err(|_| db_err())?;
            return Ok(Json(AdminUiResponse::redirect("assets")));
        }
        _ => {
            return Err((
                StatusCode::CONFLICT,
                format!("asset is {current}; cannot {transition} it"),
            ));
        }
    };
    sqlx::query(
        "UPDATE node.assets SET status = $3, updated_at = now() \
         WHERE env_id = $1 AND asset_id = $2",
    )
    .bind(a.env_id())
    .bind(id)
    .bind(next)
    .execute(&mut *conn)
    .await
    .map_err(|_| db_err())?;
    conn.commit().await.map_err(|_| db_err())?;
    Ok(Json(AdminUiResponse::redirect("assets")))
}

/// `POST /v1/admin/assets/seed` - load the deployment asset profile.
///
/// Applies the embedded profile idempotently: an asset already registered is
/// left as the operator left it, and a new one starts in draft.
///
/// # Errors
///
/// Returns a validation or authorization refusal, or redirects to the asset
/// list.
#[utoipa::path(
    post,
    path = "/v1/admin/assets/seed",
    request_body = serde_json::Value,
    responses(
        (status = 200, description = "Asset profile applied (SDUI redirect)", body = sentin8::sdui::AdminUiResponse),
        (status = 400, description = "Invalid asset profile"),
        (status = 403, description = "Caller lacks chain8:node:blocks:write")
    ),
    security(("chain8:node:blocks:write" = [])),
    tag = "admin-ui"
)]
pub async fn admin_seed_assets(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(_body): Json<serde_json::Value>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    let a = authorize_any(&state, &headers, &["chain8:node:blocks:write"]).await?;
    let profile = crate::seed::profile().map_err(|error| (StatusCode::BAD_REQUEST, error))?;
    let db_err = || {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "database error".to_string(),
        )
    };
    let inserted = crate::seed::apply(&state.pool, a.env_id(), &profile)
        .await
        .map_err(|_| db_err())?;
    tracing::info!(
        env_id = %a.env_id(),
        assets = inserted,
        "node: deployment asset profile applied"
    );
    Ok(Json(AdminUiResponse::redirect("assets")))
}
