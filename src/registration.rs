// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Node
// SPDX-License-Identifier: Apache-2.0

//! Service self-registration data for Chain8:Node.

use sentin8::registration::{
    AdminScope, AdminUi, AdminUiPage, ErrorCode, M2mGrant, PgRole, PolicySetDecl, Registration,
    SqlMigration,
};

const PG_ROLES: &[PgRole] = &[PgRole {
    scope: "chain8:node:read,chain8:node:write",
    role: "chain8_node_service",
    bypass_rls: false,
    database: "chain8",
    cross_schema_grants: &[],
}];

const M2M_GRANTS: &[M2mGrant] = &[
    M2mGrant {
        workload: "chain8:node",
        scopes: &[
            "sentin8:bus:produce",
            "sentin8:bus:consume",
            "sentin8:stat:measure",
            "chain8:node:admin",
        ],
    },
    M2mGrant {
        workload: "node",
        scopes: &[
            "sentin8:bus:produce",
            "sentin8:bus:consume",
            "sentin8:stat:measure",
            "chain8:node:admin",
        ],
    },
    M2mGrant {
        workload: "node-audit",
        scopes: &["sentin8:sys:audit:write"],
    },
    M2mGrant {
        workload: "chain8:node-policy",
        scopes: &["sentin8:bus:consume", "sentin8:stat:measure"],
    },
    M2mGrant {
        workload: "node-policy",
        scopes: &["sentin8:stat:measure"],
    },
    M2mGrant {
        workload: "chain8-node-tls",
        scopes: &["sentin8:sys:instances:read"],
    },
];

const ADMIN_SCOPES: &[AdminScope] = &[
    AdminScope::Typed {
        role: "chain8:node:admin",
        scope: "chain8:node:accounts:read",
    },
    AdminScope::Typed {
        role: "chain8:node:admin",
        scope: "chain8:node:supply:read",
    },
    AdminScope::Typed {
        role: "chain8:node:admin",
        scope: "chain8:node:operations:read",
    },
    AdminScope::Typed {
        role: "chain8:node:admin",
        scope: "chain8:node:blocks:read",
    },
    AdminScope::Typed {
        role: "chain8:node:admin",
        scope: "chain8:node:transfers:write",
    },
    AdminScope::Typed {
        role: "chain8:node:admin",
        scope: "chain8:node:mints:write",
    },
    AdminScope::Typed {
        role: "chain8:node:admin",
        scope: "chain8:node:redemptions:write",
    },
    AdminScope::Typed {
        role: "chain8:node:admin",
        scope: "chain8:node:accounts:admin",
    },
    AdminScope::Typed {
        role: "chain8:node:admin",
        scope: "chain8:node:blocks:write",
    },
    AdminScope::Typed {
        role: "chain8:node:admin",
        scope: "chain8:node:genesis:write",
    },
    AdminScope::Typed {
        role: "chain8:node:admin",
        scope: "chain8:node:validators:write",
    },
    AdminScope::Typed {
        role: "chain8:node:admin",
        scope: "chain8:node:operations:write",
    },
    AdminScope::Typed {
        role: "chain8:node:admin",
        scope: "chain8:node:votes:write",
    },
];

const SCOPE_MIRROR_POLICIES: &str = "permit(principal, action == Action::\"chain8:node:accounts:read\", resource) when { principal.scopes.contains(\"chain8:node:accounts:read\") };\npermit(principal, action == Action::\"chain8:node:accounts:read\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\npermit(principal, action == Action::\"chain8:node:supply:read\", resource) when { principal.scopes.contains(\"chain8:node:supply:read\") };\npermit(principal, action == Action::\"chain8:node:supply:read\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\npermit(principal, action == Action::\"chain8:node:operations:read\", resource) when { principal.scopes.contains(\"chain8:node:operations:read\") };\npermit(principal, action == Action::\"chain8:node:operations:read\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\npermit(principal, action == Action::\"chain8:node:blocks:read\", resource) when { principal.scopes.contains(\"chain8:node:blocks:read\") };\npermit(principal, action == Action::\"chain8:node:blocks:read\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\npermit(principal, action == Action::\"chain8:node:transfers:write\", resource) when { principal.scopes.contains(\"chain8:node:transfers:write\") };\npermit(principal, action == Action::\"chain8:node:transfers:write\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\npermit(principal, action == Action::\"chain8:node:mints:write\", resource) when { principal.scopes.contains(\"chain8:node:mints:write\") };\npermit(principal, action == Action::\"chain8:node:mints:write\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\npermit(principal, action == Action::\"chain8:node:redemptions:write\", resource) when { principal.scopes.contains(\"chain8:node:redemptions:write\") };\npermit(principal, action == Action::\"chain8:node:redemptions:write\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\npermit(principal, action == Action::\"chain8:node:accounts:admin\", resource) when { principal.scopes.contains(\"chain8:node:accounts:admin\") };\npermit(principal, action == Action::\"chain8:node:accounts:admin\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\npermit(principal, action == Action::\"chain8:node:blocks:write\", resource) when { principal.scopes.contains(\"chain8:node:blocks:write\") };\npermit(principal, action == Action::\"chain8:node:blocks:write\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\npermit(principal, action == Action::\"chain8:node:genesis:write\", resource) when { principal.scopes.contains(\"chain8:node:genesis:write\") };\npermit(principal, action == Action::\"chain8:node:genesis:write\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\npermit(principal, action == Action::\"chain8:node:validators:write\", resource) when { principal.scopes.contains(\"chain8:node:validators:write\") };\npermit(principal, action == Action::\"chain8:node:validators:write\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\npermit(principal, action == Action::\"chain8:node:operations:write\", resource) when { principal.scopes.contains(\"chain8:node:operations:write\") };\npermit(principal, action == Action::\"chain8:node:operations:write\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\npermit(principal, action == Action::\"chain8:node:votes:write\", resource) when { principal.scopes.contains(\"chain8:node:votes:write\") };\npermit(principal, action == Action::\"chain8:node:votes:write\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\n";

const POLICIES: &[PolicySetDecl] = &[PolicySetDecl {
    policy_set_name: "scope-mirror",
    description: "Action-granular scope permits for chain8:node over the live effective scope set.",
    policies: SCOPE_MIRROR_POLICIES,
    schema: None,
    mode: "enforced",
    default_enabled: true,
}];

const ERROR_CODES: &[ErrorCode] = &[ErrorCode {
    enum_name: "Invalid",
    error_code: "chain8.node.invalid",
    status_code: 400,
}];

const ADMIN_UI_PAGES: &[AdminUiPage] = &[
    AdminUiPage {
        route: "overview",
        label: "Overview",
        ui_endpoint: "/v1/admin/ui/overview",
        data_endpoint: "/v1/admin/overview",
        icon: "0xe1b1",
    },
    AdminUiPage {
        route: "assets",
        label: "Assets",
        ui_endpoint: "/v1/admin/ui/assets",
        data_endpoint: "/v1/admin/assets",
        icon: "0xe263",
    },
    AdminUiPage {
        route: "accounts",
        label: "Accounts",
        ui_endpoint: "/v1/admin/ui/accounts",
        data_endpoint: "/v1/admin/accounts",
        icon: "0xe7ef",
    },
    AdminUiPage {
        route: "blocks",
        label: "Blocks",
        ui_endpoint: "/v1/admin/ui/blocks",
        data_endpoint: "/v1/admin/blocks",
        icon: "0xe8df",
    },
    AdminUiPage {
        route: "operations",
        label: "Operations",
        ui_endpoint: "/v1/admin/ui/operations",
        data_endpoint: "/v1/admin/operations",
        icon: "0xe8a2",
    },
    AdminUiPage {
        route: "validators",
        label: "Validators",
        ui_endpoint: "/v1/admin/ui/validators",
        data_endpoint: "/v1/admin/validators",
        icon: "0xe8d7",
    },
    AdminUiPage {
        route: "votes",
        label: "Votes",
        ui_endpoint: "/v1/admin/ui/votes",
        data_endpoint: "/v1/admin/votes",
        icon: "0xe8c8",
    },
    AdminUiPage {
        route: "day-closes",
        label: "Day Closes",
        ui_endpoint: "/v1/admin/ui/day-closes",
        data_endpoint: "/v1/admin/day-closes",
        icon: "0xe8b5",
    },
];

/// The admin UI page routes this service publishes (contract-test input).
#[allow(dead_code)]
pub fn admin_ui_pages() -> Vec<&'static str> {
    ADMIN_UI_PAGES.iter().map(|page| page.route).collect()
}

const SQL_1_INIT: &str = include_str!("../sql/init.sql");

/// Static service identity used by registration and drift tests.
#[allow(dead_code)]
pub fn service_info() -> (&'static str, &'static str, &'static str, &'static str) {
    ("chain8:node", "chain8-node", "/v1/health", "/openapi.json")
}

/// Print the registration JSON for a requested section.
pub fn print(section: Option<String>) -> anyhow::Result<()> {
    #[cfg(not(test))]
    let dump: fn() -> serde_json::Value = crate::OPENAPI_DUMP;
    #[cfg(test)]
    let dump: fn() -> serde_json::Value = || serde_json::Value::Null;

    let reg = Registration {
        service_type: "chain8:node",
        subdomain: "chain8-node",
        exposure: "internal",
        health_path: "/v1/health",
        admin_scopes: ADMIN_SCOPES,
        error_codes: ERROR_CODES,
        consent_providers: &[],
        consent_flows: &[],
        admin_ui: Some(AdminUi {
            label: "Node",
            icon: "0xe1b1",
            service_flag: "chain8:node",
            pages: ADMIN_UI_PAGES,
        }),
        sql_migrations: vec![SqlMigration {
            version: 1,
            name: "init",
            sql: SQL_1_INIT,
        }],
        pg_roles: PG_ROLES,
        policies: POLICIES,
        relations: &[],
        event_triggers: &[],
        schedules: &[],
        audit_findings: None,
        service_actions: None,
        m2m_grants: Some(M2M_GRANTS),
        openapi_url: "/openapi.json",
        openapi: dump,
    };
    sentin8::registration::print_registration(section, &reg, dump)
}
