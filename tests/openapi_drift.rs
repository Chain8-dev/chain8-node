// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Node
// SPDX-License-Identifier: Apache-2.0

//! Router drift guard: every served route must appear in the compiled spec.

use sentin8::shell::drift_guard::{assert_openapi_covers_router, served_routes, spec_pairs};

#[tokio::test]
async fn openapi_spec_covers_every_served_route() {
    let router: axum::Router<chain8_node::handlers::AppState> =
        chain8_node::server::routes(axum::Router::new());
    let served = served_routes(&router);
    let pairs =
        spec_pairs(&<chain8_node::openapi::NodeOpenApi as sentin8::openapi::OpenApi>::openapi());
    assert_openapi_covers_router(&served, &pairs, &[]);
}

#[test]
fn registration_declares_node_service() {
    let reg = chain8_node::registration::service_info();
    assert_eq!(
        reg,
        ("chain8:node", "chain8-node", "/v1/health", "/openapi.json")
    );
}
