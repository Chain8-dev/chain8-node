// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Node
// SPDX-License-Identifier: Apache-2.0

//! Axum server setup for Chain8:Node - state binding and routes.

use axum::routing::{get, post};

use crate::handlers::{self, AppState};

/// Build the node service state from the shell core.
pub async fn build_state(core: sentin8::shell::ServiceCore) -> anyhow::Result<AppState> {
    let config = crate::config::NodeConfig::from_env();
    let workload_registry = match sentin8::auth::workload_registry::WorkloadMap::boot_load(
        "chain8:node",
    )
    .await
    {
        Ok(map) => map,
        Err(error) => {
            tracing::warn!(
                %error,
                "node: workload registry map unavailable at boot - certificate fallback fails closed"
            );
            sentin8::auth::workload_registry::WorkloadMap::boot_load_empty("chain8:node")
        }
    };
    let policy = core.admin.policy.clone();
    Ok(AppState {
        config: std::sync::Arc::new(config),
        pool: core.pool.clone(),
        policy,
        workload_registry,
    })
}

/// Add node routes onto the shell router.
pub fn routes(router: axum::Router<AppState>) -> axum::Router<AppState> {
    router
        .route("/v1/health", get(handlers::health))
        .route("/v1/accounts/{id}/balance", get(handlers::account_balances))
        .route("/v1/supply", get(handlers::supply))
        .route("/v1/day-closes", get(handlers::day_close))
        .route("/v1/blocks/{height}", get(handlers::block))
        .route("/v1/blocks", post(handlers::commit_block))
        .route("/v1/genesis", post(handlers::initialize_genesis))
        .route("/v1/validator-sets", post(handlers::register_validators))
        .route("/v1/operations", post(handlers::accept_operation))
        .route("/v1/operations/{id}", get(handlers::get_operation))
        .route("/v1/state-root/{height}", get(handlers::state_root))
        .route("/v1/votes", post(handlers::record_vote))
        // ── Operator surface (SDUI, DESIGN.md §4) ─────────────────────
        .route("/v1/admin/ui/{*page}", get(crate::admin_ui::get_admin_ui))
        // Literal admin data routes registered before the /v1/admin/{resource}
        // catch-all so axum matches them first.
        .route("/v1/admin/overview", get(crate::admin_ui::admin_overview))
        .route(
            "/v1/admin/assets",
            get(crate::admin_ui::admin_assets).post(crate::admin_ui::admin_register_asset),
        )
        .route(
            "/v1/admin/assets/seed",
            post(crate::admin_ui::admin_seed_assets),
        )
        .route(
            "/v1/admin/assets/{id}/activate",
            post(crate::admin_ui::admin_activate_asset),
        )
        .route(
            "/v1/admin/assets/{id}/suspend",
            post(crate::admin_ui::admin_suspend_asset),
        )
        .route(
            "/v1/admin/assets/{id}/retire",
            post(crate::admin_ui::admin_retire_asset),
        )
        .route("/v1/admin/accounts", get(crate::admin_ui::admin_accounts))
        .route("/v1/admin/blocks", get(crate::admin_ui::admin_blocks))
        .route(
            "/v1/admin/operations",
            get(crate::admin_ui::admin_operations).post(crate::admin_ui::admin_accept_operation),
        )
        .route(
            "/v1/admin/validators",
            get(crate::admin_ui::admin_validators),
        )
        .route("/v1/admin/votes", get(crate::admin_ui::admin_votes))
        .route(
            "/v1/admin/day-closes",
            get(crate::admin_ui::admin_day_closes),
        )
}
