// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Node
// SPDX-License-Identifier: Apache-2.0

//! OpenAPI document for Chain8:Node.

use utoipa::OpenApi;

use crate::admin_ui;
use crate::handlers;

/// The node service's HTTP contract.
#[derive(OpenApi)]
#[openapi(
    paths(
        handlers::health,
        handlers::account_balances,
        handlers::supply,
        handlers::day_close,
        handlers::block,
        handlers::commit_block,
        handlers::initialize_genesis,
        handlers::register_validators,
        handlers::accept_operation,
        handlers::get_operation,
        handlers::state_root,
        handlers::record_vote,
        admin_ui::get_admin_ui,
        admin_ui::admin_overview,
        admin_ui::admin_assets,
        admin_ui::admin_register_asset,
        admin_ui::admin_seed_assets,
        admin_ui::admin_activate_asset,
        admin_ui::admin_suspend_asset,
        admin_ui::admin_retire_asset,
        admin_ui::admin_accounts,
        admin_ui::admin_blocks,
        admin_ui::admin_operations,
        admin_ui::admin_accept_operation,
        admin_ui::admin_validators,
        admin_ui::admin_votes,
        admin_ui::admin_day_closes,
    ),
    components(schemas(
        handlers::HealthBuild,
        handlers::BalanceView,
        handlers::SupplyView,
        handlers::DayCloseView,
        handlers::BlockView,
        handlers::SignedOperation,
        handlers::BlockCommitRequest,
        handlers::CertificateVote,
        handlers::BlockCommitView,
        handlers::AssetRuleInput,
        handlers::PublicKeyInput,
        handlers::GenesisRequest,
        handlers::GenesisView,
        handlers::ValidatorInput,
        handlers::ValidatorSetRequest,
        handlers::OperationView,
        handlers::VoteRequest,
    )),
    tags(
        (name = "node", description = "Chain8:Node - settlement chain"),
        (name = "meta", description = "Liveness"),
        (name = "admin-ui", description = "SDUI admin UI"),
    )
)]
pub struct NodeOpenApi;
