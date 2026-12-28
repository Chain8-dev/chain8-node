// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Node
// SPDX-License-Identifier: Apache-2.0

//! Identity verification for Chain8:Node. Steps 1-4 only: Shield at step 5
//! is the sole authorization decision.

use axum::http::{self, HeaderMap, StatusCode};

use crate::config::NodeConfig;

pub use sentin8::auth::client::AuthContext;

/// Verify a Bearer token and return the authenticated context.
///
/// # Errors
/// Returns `401` when the Authorization header is missing or the token fails
/// verification.
pub async fn verify_token(
    config: &NodeConfig,
    headers: &HeaderMap,
) -> Result<AuthContext, (StatusCode, String)> {
    sentin8::auth::client::verify_bearer_token(&config.sentin8_auth_client, headers).await
}

/// Bearer-first, certificate-fallback identity resolution.
///
/// A Bearer token always wins, including a delegated token with `act.sub`.
/// Only when no Authorization header is present is the TLS-injected workload
/// certificate resolved. A service caller presenting no bearer is therefore
/// authenticated by its certificate and still subject to Shield at step 5.
///
/// # Errors
/// Returns `401` or `403` from token or certificate verification.
pub async fn verify(
    registry: &sentin8::auth::workload_registry::WorkloadMap,
    config: &NodeConfig,
    headers: &HeaderMap,
) -> Result<AuthContext, (StatusCode, String)> {
    let has_bearer =
        headers.contains_key(http::header::AUTHORIZATION) || headers.contains_key("authorization");
    if !has_bearer {
        if let Some(workload) =
            sentin8::auth::client::resolve_workload_identity(registry, headers).await?
        {
            let tls = sentin8::middleware::context::TLSContext::from_headers(headers);
            return Ok(AuthContext::from_workload(workload, tls.env_id));
        }
    }
    verify_token(config, headers).await
}
