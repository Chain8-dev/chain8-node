// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Node
// SPDX-License-Identifier: Apache-2.0

//! Deployment asset-registry profile (`DESIGN.md` §3 - configuration).
//!
//! A registered stablecoin is a `node.assets` row, not a code path. A
//! deployment loads its profile through the operator surface; a second
//! stablecoin, reference currency or issuer is another profile row, never a
//! release. The seed file is data: [`SEED_PROFILE`] is compiled in so an
//! operator can apply it from a fresh environment, and the apply is idempotent
//! so a later operator edit survives a re-seed.
//!
//! The authority identifiers in the profile are KEY REFERENCES resolved by
//! Sentin8:Keys at signing time. No key material is stored in the profile,
//! the database, or this service.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The embedded deployment asset profile.
pub const SEED_PROFILE: &str = include_str!("../seed/profile.json");

/// One asset row in the deployment profile.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct SeedAsset {
    /// Asset identifier.
    pub asset_id: i64,
    /// Asset short code.
    pub code: String,
    /// Three-letter reference currency.
    pub currency: String,
    /// Par value in reference-currency minor units.
    pub par: i64,
    /// Redemption fee cap in basis points.
    pub fee_cap_bps: i32,
    /// Issuer authority key reference.
    pub issuer_authority: i64,
    /// Reserve authority key reference.
    pub reserve_authority: i64,
    /// Rule version.
    #[serde(default = "default_rule_version")]
    pub rule_version: i64,
}

fn default_rule_version() -> i64 {
    1
}

/// The deployment asset profile.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SeedProfile {
    /// Asset rows.
    pub assets: Vec<SeedAsset>,
}

/// Validate one asset row against the rules the registry accepts.
///
/// # Errors
/// Returns a message when a field cannot form a valid asset row.
pub fn validate(asset: &SeedAsset) -> Result<(), String> {
    if asset.asset_id <= 0 {
        return Err("asset_id must be positive".into());
    }
    if asset.code.trim().is_empty() {
        return Err(format!("asset {} needs a code", asset.asset_id));
    }
    if asset.currency.len() != 3 || !asset.currency.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(format!(
            "asset {} currency must be three uppercase letters",
            asset.asset_id
        ));
    }
    if asset.par <= 0 {
        return Err(format!("asset {} par must be positive", asset.asset_id));
    }
    if !(0..10_000).contains(&asset.fee_cap_bps) {
        return Err(format!(
            "asset {} fee cap must be below 10000 basis points",
            asset.asset_id
        ));
    }
    if asset.issuer_authority <= 0 || asset.reserve_authority <= 0 {
        return Err(format!(
            "asset {} needs issuer and reserve authority references",
            asset.asset_id
        ));
    }
    if asset.issuer_authority == asset.reserve_authority {
        return Err(format!(
            "asset {} issuer and reserve authority must be distinct identities",
            asset.asset_id
        ));
    }
    if asset.rule_version <= 0 {
        return Err(format!(
            "asset {} rule version must be positive",
            asset.asset_id
        ));
    }
    Ok(())
}

/// Parse one profile document.
///
/// # Errors
/// Returns a message when the document does not decode, validates a row as
/// invalid, or repeats an asset id or code.
pub fn parse(json: &str) -> Result<SeedProfile, String> {
    let profile: SeedProfile =
        serde_json::from_str(json).map_err(|error| format!("invalid asset profile: {error}"))?;
    let mut ids = std::collections::BTreeSet::new();
    let mut codes = std::collections::BTreeSet::new();
    for asset in &profile.assets {
        validate(asset)?;
        if !ids.insert(asset.asset_id) {
            return Err(format!("asset profile repeats asset id {}", asset.asset_id));
        }
        if !codes.insert(asset.code.trim()) {
            return Err(format!("asset profile repeats asset code {}", asset.code));
        }
    }
    if profile.assets.is_empty() {
        return Err("asset profile: no assets".into());
    }
    Ok(profile)
}

/// Parse the embedded deployment profile.
///
/// # Errors
/// Returns a message when the embedded profile is not a valid profile.
pub fn profile() -> Result<SeedProfile, String> {
    parse(SEED_PROFILE)
}

/// Apply one asset row to an env's registry as a draft. Idempotent: an asset
/// already registered is left as the operator left it.
///
/// # Errors
/// Returns the database error text when the insert fails.
pub async fn apply_asset(
    tx: &mut sqlx::PgConnection,
    env_id: Uuid,
    asset: &SeedAsset,
) -> Result<u64, sqlx::Error> {
    let inserted = sqlx::query(
        "INSERT INTO node.assets \
         (asset_id, env_id, code, currency, par, fee_cap_bps, issuer_authority, \
          reserve_authority, status, rule_version) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'draft', $9) \
         ON CONFLICT (env_id, asset_id) DO NOTHING",
    )
    .bind(asset.asset_id)
    .bind(env_id)
    .bind(asset.code.trim())
    .bind(&asset.currency)
    .bind(asset.par)
    .bind(asset.fee_cap_bps)
    .bind(asset.issuer_authority)
    .bind(asset.reserve_authority)
    .bind(asset.rule_version)
    .execute(tx)
    .await?
    .rows_affected();
    Ok(inserted)
}

/// Apply the whole profile idempotently.
///
/// # Errors
/// Returns the database error text when the transaction fails.
pub async fn apply(
    pool: &sqlx::PgPool,
    env_id: Uuid,
    profile: &SeedProfile,
) -> Result<u64, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(env_id)
        .execute(&mut *tx)
        .await?;
    let mut inserted = 0u64;
    for asset in &profile.assets {
        inserted += apply_asset(&mut tx, env_id, asset).await?;
    }
    tx.commit().await?;
    Ok(inserted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_embedded_profile_parses() {
        let profile = profile().expect("embedded profile is valid");
        assert!(!profile.assets.is_empty());
    }

    #[test]
    fn a_zero_par_row_is_refused() {
        let asset = SeedAsset {
            asset_id: 1,
            code: "X".into(),
            currency: "CAD".into(),
            par: 0,
            fee_cap_bps: 100,
            issuer_authority: 1,
            reserve_authority: 2,
            rule_version: 1,
        };
        assert!(validate(&asset).is_err());
    }

    #[test]
    fn a_fee_cap_at_one_hundred_percent_is_refused() {
        let asset = SeedAsset {
            asset_id: 1,
            code: "X".into(),
            currency: "CAD".into(),
            par: 1,
            fee_cap_bps: 10_000,
            issuer_authority: 1,
            reserve_authority: 2,
            rule_version: 1,
        };
        assert!(validate(&asset).is_err());
    }

    #[test]
    fn the_issuer_and_reserve_authority_must_differ() {
        let asset = SeedAsset {
            asset_id: 1,
            code: "X".into(),
            currency: "CAD".into(),
            par: 1,
            fee_cap_bps: 100,
            issuer_authority: 1,
            reserve_authority: 1,
            rule_version: 1,
        };
        assert!(validate(&asset).is_err());
    }
}
