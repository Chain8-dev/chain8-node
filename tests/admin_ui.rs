// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Node
// SPDX-License-Identifier: Apache-2.0

//! SDUI contract tests for the Chain8:Node operator surface.
//!
//! Every page the registration publishes must resolve to a definition, and
//! every data endpoint a definition points at must be a route the service
//! actually serves. A page registered without a definition (or a definition
//! pointing at a dead endpoint) is a blank console page in production, so the
//! contract is pinned here.

/// Every page registered in `admin_ui` resolves to a definition.
#[test]
fn every_registered_page_resolves() {
    let pages = registration_pages();
    assert!(!pages.is_empty(), "the service registers at least one page");
    for route in &pages {
        let def = chain8_node::admin_ui::page_definition(route);
        assert!(
            def.is_some(),
            "registered page '{route}' has no SDUI definition"
        );
    }
}

/// An unknown page route resolves to `None` (the handler returns 404).
#[test]
fn unknown_page_has_no_definition() {
    assert!(chain8_node::admin_ui::page_definition("does-not-exist").is_none());
}

/// Every data endpoint a definition points at is served by the router.
#[tokio::test]
async fn every_page_data_endpoint_is_served() {
    let router: axum::Router<chain8_node::handlers::AppState> =
        chain8_node::server::routes(axum::Router::new());
    let served: Vec<String> = sentin8::shell::drift_guard::served_routes(&router)
        .into_iter()
        .map(|r| r.path)
        .collect();
    for route in registration_pages() {
        let def = chain8_node::admin_ui::page_definition(&route).expect("page resolves");
        for widget in &def.widgets {
            let json = serde_json::to_value(widget).expect("widget serializes");
            let Some(endpoint) = json.get("data_endpoint").and_then(|v| v.as_str()) else {
                continue;
            };
            // A data endpoint is admin-relative (`/overview`); the route is
            // served at `/v1/admin{endpoint}`.
            let path = format!("/v1/admin{endpoint}");
            assert!(
                served.iter().any(|p| p == &path),
                "page '{route}' reads {path}, which the router does not serve"
            );
        }
    }
}

/// The admin UI route is a wildcard, so a nested page route such as
/// `assets/new` reaches the handler instead of 404ing at the router.
///
/// A single-segment `/v1/admin/ui/{page}` capture matches only `assets`; the
/// nested form pages the sidebar and the page actions link to are two segments
/// (`mints/new`, `valuations/new`, `filings/new`), so they answered 404 with no
/// route-level error to explain it.
#[test]
fn the_admin_ui_route_covers_nested_page_routes() {
    let router: axum::Router<chain8_node::handlers::AppState> =
        chain8_node::server::routes(axum::Router::new());
    let debug = format!("{router:#?}");
    assert!(
        debug.contains("/v1/admin/ui/{*page}"),
        "the admin UI route must be a wildcard so nested page routes resolve\n{debug}"
    );
}

/// The registered page routes, read from the service registration itself.
fn registration_pages() -> Vec<String> {
    chain8_node::registration::admin_ui_pages()
        .into_iter()
        .map(str::to_string)
        .collect()
}

/// Every select field on the asset registry form publishes a non-empty option
/// list, and the type/basis options match the values the node's rule
/// vocabulary accepts - a select that publishes nothing or a value the service
/// then refuses is an operator who cannot register an asset.
#[test]
fn every_select_field_publishes_declared_options() {
    for route in registration_pages() {
        let def = chain8_node::admin_ui::page_definition(&route).expect("page resolves");
        for widget in &def.widgets {
            let json = serde_json::to_value(widget).expect("widget serializes");
            let Some(fields) = json.get("fields").and_then(|v| v.as_array()) else {
                continue;
            };
            for field in fields {
                if field.get("field_type").and_then(|v| v.as_str()) != Some("select") {
                    continue;
                }
                let key = field.get("key").and_then(|v| v.as_str()).unwrap_or("");
                let options = field
                    .get("options")
                    .and_then(|v| v.as_array())
                    .unwrap_or_else(|| {
                        panic!("page '{route}' select '{key}' publishes no options")
                    });
                assert!(
                    !options.is_empty(),
                    "page '{route}' select '{key}' is empty"
                );
                for option in options {
                    let value = option.get("value").and_then(|v| v.as_str()).unwrap_or("");
                    let label = option.get("label").and_then(|v| v.as_str()).unwrap_or("");
                    assert!(
                        !value.is_empty() && !label.is_empty(),
                        "page '{route}' select '{key}' has an option without value or label"
                    );
                    match key {
                        "backing_basis" => assert!(
                            chain8_node::asset_rule::BackingBasis::parse(value).is_some(),
                            "page '{route}' select '{key}' offers undeclared basis '{value}'"
                        ),
                        "redemption_basis" => assert!(
                            chain8_node::asset_rule::RedemptionBasis::parse(value).is_some(),
                            "page '{route}' select '{key}' offers undeclared basis '{value}'"
                        ),
                        "mint_evidence" => assert!(
                            chain8_node::asset_rule::MintEvidence::parse(value).is_some(),
                            "page '{route}' select '{key}' offers undeclared evidence '{value}'"
                        ),
                        _ => (),
                    }
                }
            }
        }
    }
}
