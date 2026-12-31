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
    /// Reference currency code, uppercase letters.
    pub currency: String,
    /// Per-unit value on the asset's backing basis.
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
    /// Asset type: the rule-profile row the mechanism reads.
    #[serde(default = "default_type")]
    pub asset_type: String,
    /// Backing basis: `par`, `nav` or `quantity`.
    #[serde(default = "default_backing")]
    pub backing_basis: String,
    /// Redemption basis: `par`, `nav`, `in_kind` or `none`.
    #[serde(default = "default_redemption")]
    pub redemption_basis: String,
    /// Mint evidence: `fiat_posting`, `subscription`, `custody_attestation`
    /// or `in_kind_deposit`.
    #[serde(default = "default_evidence")]
    pub mint_evidence: String,
    /// Whether an issuer-declared distribution is permitted.
    #[serde(default)]
    pub income_allowed: bool,
    /// Unit denomination (0..18).
    #[serde(default)]
    pub decimals: i64,
}

fn default_rule_version() -> i64 {
    1
}

fn default_type() -> String {
    "stablecoin".into()
}

fn default_backing() -> String {
    "par".into()
}

fn default_redemption() -> String {
    "par".into()
}

fn default_evidence() -> String {
    "fiat_posting".into()
}

/// One asset-type rule row in the deployment profile: the tuple of answers
/// the mechanism reads from data (`design/asset-types.md` section 2).
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct SeedType {
    /// The type name (`stablecoin`, `tokenised_fund`, ...).
    pub asset_type: String,
    /// Backing basis: `par`, `nav` or `quantity`.
    pub backing_basis: String,
    /// Redemption basis: `par`, `nav`, `in_kind` or `none`.
    pub redemption_basis: String,
    /// Mint evidence: `fiat_posting`, `subscription`, `custody_attestation`
    /// or `in_kind_deposit`.
    pub mint_evidence: String,
    /// Whether an issuer-declared distribution is permitted.
    #[serde(default)]
    pub income_allowed: bool,
    /// Unit denomination (0..18).
    pub decimals: i64,
}

/// The deployment asset profile.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SeedProfile {
    /// Asset-type rule rows.
    #[serde(default)]
    pub asset_types: Vec<SeedType>,
    /// Asset rows.
    pub assets: Vec<SeedAsset>,
}

/// Validate one asset-type rule row against the rules the registry accepts.
///
/// # Errors
/// Returns a message when a field cannot form a valid type row.
pub fn validate_type(kind: &SeedType) -> Result<(), String> {
    if kind.asset_type.trim().is_empty() {
        return Err("asset type needs a name".into());
    }
    if crate::asset_rule::BackingBasis::parse(&kind.backing_basis).is_none() {
        return Err(format!(
            "asset type {} backing basis must be par, nav or quantity",
            kind.asset_type
        ));
    }
    if crate::asset_rule::RedemptionBasis::parse(&kind.redemption_basis).is_none() {
        return Err(format!(
            "asset type {} redemption basis must be par, nav, in_kind or none",
            kind.asset_type
        ));
    }
    if crate::asset_rule::MintEvidence::parse(&kind.mint_evidence).is_none() {
        return Err(format!(
            "asset type {} mint evidence must be fiat_posting, subscription, custody_attestation or in_kind_deposit",
            kind.asset_type
        ));
    }
    if !(0..=i64::from(crate::asset_rule::MAX_DECIMALS)).contains(&kind.decimals) {
        return Err(format!(
            "asset type {} decimals must be between 0 and 18",
            kind.asset_type
        ));
    }
    Ok(())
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
    if asset.currency.len() < 3 || !asset.currency.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(format!(
            "asset {} currency must be at least three uppercase letters",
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
    // The type is a rule-profile row the mechanism reads: every resolved basis
    // and the denomination must be a declared value.
    if asset.asset_type.trim().is_empty() {
        return Err(format!("asset {} needs an asset type", asset.asset_id));
    }
    if crate::asset_rule::BackingBasis::parse(&asset.backing_basis).is_none() {
        return Err(format!(
            "asset {} backing basis must be par, nav or quantity",
            asset.asset_id
        ));
    }
    if crate::asset_rule::RedemptionBasis::parse(&asset.redemption_basis).is_none() {
        return Err(format!(
            "asset {} redemption basis must be par, nav, in_kind or none",
            asset.asset_id
        ));
    }
    if crate::asset_rule::MintEvidence::parse(&asset.mint_evidence).is_none() {
        return Err(format!(
            "asset {} mint evidence must be fiat_posting, subscription, custody_attestation or in_kind_deposit",
            asset.asset_id
        ));
    }
    if !(0..=i64::from(crate::asset_rule::MAX_DECIMALS)).contains(&asset.decimals) {
        return Err(format!(
            "asset {} decimals must be between 0 and 18",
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
    let mut type_names = std::collections::BTreeSet::new();
    for kind in &profile.asset_types {
        validate_type(kind)?;
        if !type_names.insert(kind.asset_type.as_str()) {
            return Err(format!(
                "asset profile repeats asset type {}",
                kind.asset_type
            ));
        }
    }
    let mut ids = std::collections::BTreeSet::new();
    let mut codes = std::collections::BTreeSet::new();
    for asset in &profile.assets {
        validate(asset)?;
        // An asset row carries the basis its type rule declares; the type row
        // is the rule profile and the asset row must not quietly depart from it.
        if let Some(kind) = profile
            .asset_types
            .iter()
            .find(|kind| kind.asset_type == asset.asset_type)
        {
            if kind.backing_basis != asset.backing_basis
                || kind.redemption_basis != asset.redemption_basis
                || kind.mint_evidence != asset.mint_evidence
                || kind.income_allowed != asset.income_allowed
                || kind.decimals != asset.decimals
            {
                return Err(format!(
                    "asset {} rule does not match its type {} rule",
                    asset.asset_id, asset.asset_type
                ));
            }
        }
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
          reserve_authority, status, rule_version, asset_type, backing_basis, \
          redemption_basis, mint_evidence, income_allowed, decimals) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'draft', $9, $10, $11, $12, $13, $14, $15) \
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
    .bind(asset.asset_type.trim())
    .bind(&asset.backing_basis)
    .bind(&asset.redemption_basis)
    .bind(&asset.mint_evidence)
    .bind(asset.income_allowed)
    .bind(asset.decimals)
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
    for kind in &profile.asset_types {
        inserted += sqlx::query(
            "INSERT INTO node.asset_types \
             (env_id, asset_type, backing_basis, redemption_basis, mint_evidence, income_allowed, decimals) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (env_id, asset_type) DO NOTHING",
        )
        .bind(env_id)
        .bind(kind.asset_type.trim())
        .bind(&kind.backing_basis)
        .bind(&kind.redemption_basis)
        .bind(&kind.mint_evidence)
        .bind(kind.income_allowed)
        .bind(kind.decimals)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    }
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

    fn asset() -> SeedAsset {
        SeedAsset {
            asset_id: 1,
            code: "X".into(),
            currency: "CAD".into(),
            par: 1,
            fee_cap_bps: 100,
            issuer_authority: 1,
            reserve_authority: 2,
            rule_version: 1,
            asset_type: "stablecoin".into(),
            backing_basis: "par".into(),
            redemption_basis: "par".into(),
            mint_evidence: "fiat_posting".into(),
            income_allowed: false,
            decimals: 0,
        }
    }

    #[test]
    fn a_zero_par_row_is_refused() {
        assert!(validate(&SeedAsset { par: 0, ..asset() }).is_err());
    }

    #[test]
    fn a_fee_cap_at_one_hundred_percent_is_refused() {
        assert!(validate(&SeedAsset {
            fee_cap_bps: 10_000,
            ..asset()
        })
        .is_err());
    }

    #[test]
    fn the_issuer_and_reserve_authority_must_differ() {
        assert!(validate(&SeedAsset {
            reserve_authority: 1,
            ..asset()
        })
        .is_err());
    }

    #[test]
    fn an_unknown_basis_or_evidence_is_refused() {
        assert!(validate(&SeedAsset {
            backing_basis: "spot".into(),
            ..asset()
        })
        .is_err());
        assert!(validate(&SeedAsset {
            redemption_basis: "par_value".into(),
            ..asset()
        })
        .is_err());
        assert!(validate(&SeedAsset {
            mint_evidence: "posting".into(),
            ..asset()
        })
        .is_err());
        assert!(validate(&SeedAsset {
            asset_type: "  ".into(),
            ..asset()
        })
        .is_err());
        assert!(validate(&SeedAsset {
            decimals: 19,
            ..asset()
        })
        .is_err());
    }

    #[test]
    fn a_long_reference_code_is_accepted() {
        assert!(validate(&SeedAsset {
            currency: "CADX".into(),
            ..asset()
        })
        .is_ok());
    }

    fn profile_json(asset: &str, types: &str) -> String {
        format!(r#"{{"asset_types":[{types}],"assets":[{asset}]}}"#)
    }

    /// One asset row matching the stablecoin type row.
    fn matching_asset() -> &'static str {
        r#"{"asset_id":1,"code":"CAD8","currency":"CAD","par":1,"fee_cap_bps":100,
            "issuer_authority":1,"reserve_authority":2,"rule_version":1,
            "asset_type":"stablecoin","backing_basis":"par","redemption_basis":"par",
            "mint_evidence":"fiat_posting","decimals":0}"#
    }

    #[test]
    fn the_embedded_profile_seeds_every_classified_type() {
        let profile = profile().expect("embedded profile is valid");
        assert_eq!(profile.asset_types.len(), 6, "six classified types");
        let names: Vec<_> = profile
            .asset_types
            .iter()
            .map(|kind| kind.asset_type.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "stablecoin",
                "tokenised_fund",
                "tokenised_bond",
                "tokenised_equity",
                "commodity",
                "tokenised_receivable"
            ]
        );
        for kind in &profile.asset_types {
            validate_type(kind).expect("every seeded type row is valid");
        }
        // The stablecoin type keeps the current behaviour: par, at par, fiat
        // posting, no income, whole units.
        let stablecoin = profile
            .asset_types
            .iter()
            .find(|kind| kind.asset_type == "stablecoin")
            .expect("stablecoin type");
        assert_eq!(stablecoin.backing_basis, "par");
        assert_eq!(stablecoin.redemption_basis, "par");
        assert_eq!(stablecoin.mint_evidence, "fiat_posting");
        assert!(!stablecoin.income_allowed);
        assert_eq!(stablecoin.decimals, 0);
    }

    #[test]
    fn a_type_row_with_an_unknown_basis_is_refused() {
        for kind in [
            SeedType {
                asset_type: "x".into(),
                backing_basis: "spot".into(),
                redemption_basis: "par".into(),
                mint_evidence: "fiat_posting".into(),
                income_allowed: false,
                decimals: 0,
            },
            SeedType {
                asset_type: "x".into(),
                backing_basis: "par".into(),
                redemption_basis: "at_maturity".into(),
                mint_evidence: "fiat_posting".into(),
                income_allowed: false,
                decimals: 0,
            },
            SeedType {
                asset_type: "x".into(),
                backing_basis: "par".into(),
                redemption_basis: "par".into(),
                mint_evidence: "posting".into(),
                income_allowed: false,
                decimals: 0,
            },
            SeedType {
                asset_type: "x".into(),
                backing_basis: "par".into(),
                redemption_basis: "par".into(),
                mint_evidence: "fiat_posting".into(),
                income_allowed: false,
                decimals: 19,
            },
        ] {
            assert!(validate_type(&kind).is_err(), "{kind:?}");
        }
    }

    #[test]
    fn a_profile_repeats_a_type_row_is_refused() {
        let kind = r#"{"asset_type":"stablecoin","backing_basis":"par",
            "redemption_basis":"par","mint_evidence":"fiat_posting","decimals":0}"#;
        let json = profile_json(matching_asset(), &format!("{kind},{kind}"));
        assert!(parse(&json).is_err());
    }

    #[test]
    fn an_asset_row_must_match_its_type_rule() {
        let stablecoin = r#"{"asset_type":"stablecoin","backing_basis":"par",
            "redemption_basis":"par","mint_evidence":"fiat_posting","decimals":0}"#;
        let ok = profile_json(matching_asset(), stablecoin);
        assert!(parse(&ok).is_ok(), "a matching rule parses");
        // The asset row departs from its type: a fund backing basis on a
        // stablecoin type must not quietly register.
        let mismatched = r#"{"asset_id":1,"code":"CAD8","currency":"CAD","par":1,"fee_cap_bps":100,
            "issuer_authority":1,"reserve_authority":2,"rule_version":1,
            "asset_type":"stablecoin","backing_basis":"nav","redemption_basis":"par",
            "mint_evidence":"fiat_posting","decimals":0}"#;
        assert!(
            parse(&profile_json(mismatched, stablecoin)).is_err(),
            "an asset rule must match its type row"
        );
        // An asset naming a type with no rule row is accepted as given: the
        // type row is optional in the profile, the rule is what the row says.
        assert!(parse(&profile_json(matching_asset(), "")).is_ok());
    }

    #[test]
    fn an_asset_row_without_the_type_fields_defaults_to_the_stablecoin_rule() {
        let json = r#"{"assets":[{"asset_id":1,"code":"CAD8","currency":"CAD",
            "par":1,"fee_cap_bps":100,"issuer_authority":1,"reserve_authority":2,
            "rule_version":1}]}"#;
        let profile = parse(json).expect("a legacy asset row still parses");
        let row = &profile.assets[0];
        assert_eq!(row.asset_type, "stablecoin");
        assert_eq!(row.backing_basis, "par");
        assert_eq!(row.redemption_basis, "par");
        assert_eq!(row.mint_evidence, "fiat_posting");
        assert!(!row.income_allowed);
        assert_eq!(row.decimals, 0);
    }
}
