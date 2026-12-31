// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Node
// SPDX-License-Identifier: Apache-2.0

//! The asset-type rule vocabulary (`DESIGN.md` section 8 invariant 11;
//! `chain8/design/asset-types.md`).
//!
//! An asset **type** is not a label: it is a row in `node.asset_types`
//! resolving the tuple of four answers the mechanism must read from data -
//! the backing basis, the redemption basis, the mint evidence and the income
//! class - plus the unit denomination. The mechanism branches on those
//! declared values, never on an asset code or a hardcoded type name. A new
//! asset type is a rule-profile row, never a code path.

use serde::{Deserialize, Serialize};

/// What one asset unit is backed by.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum BackingBasis {
    /// A fixed per-unit par value.
    Par,
    /// Net asset value per unit.
    Nav,
    /// Physical or commodity quantity priced at spot.
    Quantity,
}

impl BackingBasis {
    /// The stable string name of the basis.
    pub fn name(self) -> &'static str {
        match self {
            BackingBasis::Par => "par",
            BackingBasis::Nav => "nav",
            BackingBasis::Quantity => "quantity",
        }
    }

    /// Parse a basis name, or `None` for an unknown basis.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "par" => Some(BackingBasis::Par),
            "nav" => Some(BackingBasis::Nav),
            "quantity" => Some(BackingBasis::Quantity),
            _ => None,
        }
    }
}

/// What the gross of a redemption is denominated in.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum RedemptionBasis {
    /// 1:1 at the pinned per-unit value of the reference currency.
    Par,
    /// At the pinned net asset value.
    Nav,
    /// Delivery of the underlying, not a fiat transfer.
    InKind,
    /// No protocol redemption; transfer only.
    None,
}

impl RedemptionBasis {
    /// The stable string name of the basis.
    pub fn name(self) -> &'static str {
        match self {
            RedemptionBasis::Par => "par",
            RedemptionBasis::Nav => "nav",
            RedemptionBasis::InKind => "in_kind",
            RedemptionBasis::None => "none",
        }
    }

    /// Parse a basis name, or `None` for an unknown basis.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "par" => Some(RedemptionBasis::Par),
            "nav" => Some(RedemptionBasis::Nav),
            "in_kind" => Some(RedemptionBasis::InKind),
            "none" => Some(RedemptionBasis::None),
            _ => None,
        }
    }
}

/// The settled evidence a mint must carry.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum MintEvidence {
    /// A settled posting from Bank8:Ledger.
    FiatPosting,
    /// A cash subscription into the fund.
    Subscription,
    /// A vault or bar custody attestation.
    CustodyAttestation,
    /// A delivery or assignment of the underlying, in kind.
    InKindDeposit,
}

impl MintEvidence {
    /// The stable string name of the evidence kind.
    pub fn name(self) -> &'static str {
        match self {
            MintEvidence::FiatPosting => "fiat_posting",
            MintEvidence::Subscription => "subscription",
            MintEvidence::CustodyAttestation => "custody_attestation",
            MintEvidence::InKindDeposit => "in_kind_deposit",
        }
    }

    /// Parse an evidence name, or `None` for an unknown kind.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "fiat_posting" => Some(MintEvidence::FiatPosting),
            "subscription" => Some(MintEvidence::Subscription),
            "custody_attestation" => Some(MintEvidence::CustodyAttestation),
            "in_kind_deposit" => Some(MintEvidence::InKindDeposit),
            _ => None,
        }
    }
}

/// The largest unit denomination the chain accepts.
pub const MAX_DECIMALS: u8 = 18;

/// Validate one resolved asset-type denomination: within the supported range.
pub fn valid_decimals(decimals: u8) -> bool {
    decimals <= MAX_DECIMALS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_basis_round_trips_through_its_name() {
        for basis in [BackingBasis::Par, BackingBasis::Nav, BackingBasis::Quantity] {
            assert_eq!(BackingBasis::parse(basis.name()), Some(basis));
        }
        for basis in [
            RedemptionBasis::Par,
            RedemptionBasis::Nav,
            RedemptionBasis::InKind,
            RedemptionBasis::None,
        ] {
            assert_eq!(RedemptionBasis::parse(basis.name()), Some(basis));
        }
        for evidence in [
            MintEvidence::FiatPosting,
            MintEvidence::Subscription,
            MintEvidence::CustodyAttestation,
            MintEvidence::InKindDeposit,
        ] {
            assert_eq!(MintEvidence::parse(evidence.name()), Some(evidence));
        }
        assert_eq!(BackingBasis::parse("spot"), None);
        assert_eq!(RedemptionBasis::parse("par_value"), None);
        assert_eq!(MintEvidence::parse("posting"), None);
    }

    #[test]
    fn the_denomination_is_bounded() {
        assert!(valid_decimals(0));
        assert!(valid_decimals(MAX_DECIMALS));
        assert!(!valid_decimals(MAX_DECIMALS + 1));
    }
}
