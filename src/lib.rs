// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Node
// SPDX-License-Identifier: Apache-2.0

//! Candidate block execution and service runtime for Chain8:Node. See DESIGN.md.
extern crate self as chain8_node;
pub mod admin_ui;
pub mod asset_rule;
pub mod auth;
pub mod config;
pub mod finality;
pub mod handlers;
pub mod openapi;
pub mod policy;
pub mod registration;
pub mod seed;
pub mod server;
/// Build the precommit message for a persisted block.
pub use finality::precommit_message as finality_precommit_message;
pub use finality::{
    finality_block_id, Chain, Committee, Precommit, VoteIntent, VoteProvider, VoteStep,
};

#[allow(dead_code)]
static OPENAPI_DUMP: fn() -> serde_json::Value = || {
    use utoipa::OpenApi as _;
    serde_json::to_value(openapi::NodeOpenApi::openapi()).unwrap_or(serde_json::Value::Null)
};
use asset_rule::{BackingBasis, MintEvidence, RedemptionBasis};
use ml_dsa::{KeyInit, MlDsa65, Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// External signing identity; only the public key enters state.
pub type PublicKey = VerifyingKey<MlDsa65>;

/// Immutable asset rules provisioned at genesis. `par` is the per-unit value
/// on the asset's backing basis (`design/asset-types.md` section 3.1).
#[derive(Clone, Deserialize, Serialize)]
pub struct Rules {
    pub issuer: u64,
    pub reserve: u64,
    pub par: u64,
    pub cap_bps: u16,
    pub version: u64,
    /// The backing basis the mint cap and the reserve test read.
    pub backing: BackingBasis,
    /// The redemption basis the redeem gross and the payout leg read.
    pub redemption: RedemptionBasis,
    /// The settled evidence a mint of this asset must carry.
    pub evidence: MintEvidence,
    /// Whether the asset's type declares an income class.
    pub income_allowed: bool,
    /// The asset's unit denomination.
    pub decimals: u8,
}

/// Signed operation body. Identifiers are opaque references, never bank details.
#[derive(Clone, Deserialize, Serialize)]
pub enum Action {
    Admit {
        holder: u64,
        entity: u64,
        residency: u64,
        evidence: u64,
    },
    Freeze {
        holder: u64,
        frozen: bool,
        reason: u64,
    },
    Suspend(bool),
    Snapshot {
        version: u64,
        through: u64,
        value: u64,
        evidence: u64,
        reconciled: Vec<(u64, u64)>,
    },
    Mint {
        holder: u64,
        units: u64,
        source: u64,
        reference: u64,
        snapshot: u64,
    },
    Transfer {
        recipient: u64,
        units: u64,
    },
    Redeem {
        claim: u64,
        units: u64,
        fee: u64,
        payout: u64,
        deadline: u64,
    },
    Deny {
        holder: u64,
        reason: u64,
    },
    Close {
        holder: u64,
    },
    DayClose {
        day: u32,
        cutoff: u64,
    },
    Valuation {
        day: u32,
        cutoff: u64,
        height: u64,
        version: u64,
        through: u64,
        value: u64,
        evidence: u64,
        reconciled: Vec<(u64, u64)>,
    },
}

/// Envelope signed by the actor and, for redemption, countersigned by the issuer.
#[derive(Clone, Deserialize, Serialize)]
pub struct Command {
    pub chain: u64,
    pub environment: u64,
    pub asset: u64,
    pub rules: u64,
    pub actor: u64,
    pub sequence: u64,
    pub expiry: u64,
    pub action: Action,
}

/// Deterministic block rejection reason.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Unauthorized,
    Sequence,
    Account,
    Funds,
    Overflow,
    Backing,
    Duplicate,
    Fee,
    Encoding,
    Quorum,
}

impl Command {
    /// Versioned canonical bytes sent to the external signing boundary.
    pub fn bytes(&self) -> Result<Vec<u8>, Error> {
        postcard::to_allocvec(&("chain8:operation:v1", self)).map_err(|_| Error::Encoding)
    }

    /// Decode canonical bytes, rejecting a wrong domain or noncanonical encoding.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (domain, command): (&str, Self) =
            postcard::from_bytes(bytes).map_err(|_| Error::Encoding)?;
        if domain != "chain8:operation:v1" || command.bytes()? != bytes {
            return Err(Error::Encoding);
        }
        Ok(command)
    }
}

/// Detached signatures over the same command bytes.
pub struct Signed {
    pub command: Command,
    pub signature: Signature<MlDsa65>,
    pub receipt: Option<Signature<MlDsa65>>,
}

#[derive(Clone, Deserialize, Serialize)]
struct Account {
    entity: u64,
    residency: u64,
    evidence: u64,
    frozen: bool,
    balance: u64,
}

#[derive(Clone, Deserialize, Serialize)]
struct Claim {
    holder: u64,
    gross: u64,
    fee: u64,
    payout: u64,
    deadline: u64,
    settlement: Option<u64>,
}

/// End-of-block exposure fixed by a reserve-authorized calendar marker.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct DayClose {
    pub height: u64,
    pub cutoff: u64,
    pub supply: u64,
    pub reserved: u64,
}

#[derive(Clone, Default, Deserialize, Serialize)]
struct Asset {
    denied: BTreeMap<u64, u64>,
    closed: BTreeSet<u64>,
    closes: BTreeMap<u32, DayClose>,
    accounts: BTreeMap<u64, Account>,
    claims: BTreeMap<u64, Claim>,
    supply: u64,
    reserved: u64,
    value: u64,
    snapshot: u64,
    evidence: u64,
    through: u64,
    suspended: bool,
}

impl Asset {
    fn active(&mut self, holder: u64) -> Result<&mut Account, Error> {
        if self.closed.contains(&holder) {
            return Err(Error::Account);
        }
        self.accounts
            .get_mut(&holder)
            .filter(|account| !account.frozen)
            .ok_or(Error::Account)
    }
}

/// Execution state for a single tenant and chain, separate from consensus.
#[derive(Clone, Deserialize, Serialize)]
pub struct State {
    chain: u64,
    environment: u64,
    keys: BTreeMap<u64, Vec<u8>>,
    rules: BTreeMap<u64, Rules>,
    assets: BTreeMap<u64, Asset>,
    sequences: BTreeMap<u64, u64>,
    funding: BTreeSet<(u64, u64)>,
    settlements: BTreeSet<u64>,
    height: u64,
}

impl State {
    /// Construct an empty ledger from approved public identities and asset rules.
    pub fn genesis(
        chain: u64,
        environment: u64,
        keys: BTreeMap<u64, PublicKey>,
        rules: BTreeMap<u64, Rules>,
    ) -> Result<Self, Error> {
        let keys: BTreeMap<_, _> = keys
            .into_iter()
            .map(|(id, key)| (id, key.encode().to_vec()))
            .collect();
        if chain == 0
            || environment == 0
            || keys.contains_key(&0)
            || rules.is_empty()
            || rules.contains_key(&0)
            || keys.values().collect::<BTreeSet<_>>().len() != keys.len()
            || rules.values().any(|rule| {
                rule.version == 0
                    || rule.par == 0
                    || rule.cap_bps >= 10000
                    || !asset_rule::valid_decimals(rule.decimals)
                    || rule.issuer == rule.reserve
                    || !keys.contains_key(&rule.issuer)
                    || !keys.contains_key(&rule.reserve)
            })
        {
            return Err(Error::Invalid);
        }
        let assets = rules.keys().map(|id| (*id, Asset::default())).collect();
        Ok(Self {
            chain,
            environment,
            keys,
            rules,
            assets,
            sequences: BTreeMap::new(),
            funding: BTreeSet::new(),
            settlements: BTreeSet::new(),
            height: 0,
        })
    }

    /// Hash the complete, ordered execution state.
    pub fn root(&self) -> Result<[u8; 32], Error> {
        let bytes =
            postcard::to_allocvec(&("chain8:state:v1", self)).map_err(|_| Error::Encoding)?;
        Ok(Sha256::digest(bytes).into())
    }

    /// Serialize the complete state for durable snapshot storage.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        postcard::to_allocvec(&("chain8:state:v1", self)).map_err(|_| Error::Encoding)
    }

    /// Restore a state snapshot, verifying the domain tag.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (domain, state): (&str, Self) =
            postcard::from_bytes(bytes).map_err(|_| Error::Encoding)?;
        if domain != "chain8:state:v1" {
            return Err(Error::Encoding);
        }
        Ok(state)
    }

    /// Expose the current height for persistence bookkeeping.
    pub fn height(&self) -> u64 {
        self.height
    }

    /// Return circulating units and gross unsettled fiat liability.
    pub fn exposure(&self, asset: u64) -> Option<(u64, u64)> {
        self.assets
            .get(&asset)
            .map(|state| (state.supply, state.reserved))
    }

    /// Query an admitted account in asset units.
    pub fn balance(&self, asset: u64, holder: u64) -> Option<u64> {
        let state = self.assets.get(&asset)?;
        if state.closed.contains(&holder) {
            return None;
        }
        Some(state.accounts.get(&holder)?.balance)
    }

    /// Read immutable day-close exposure without substituting the current height.
    pub fn close_at(&self, asset: u64, day: u32) -> Option<DayClose> {
        self.assets.get(&asset)?.closes.get(&day).copied()
    }

    /// Evaluate the next ordered block atomically. No persistence or finality is implied.
    pub fn execute(&mut self, block: &[Signed]) -> Result<[u8; 32], Error> {
        let mut next = self.clone();
        next.height = self.height.checked_add(1).ok_or(Error::Overflow)?;
        for signed in block {
            next.apply(signed)?;
        }
        let root = next.root()?;
        *self = next;
        Ok(root)
    }

    fn verify(
        &self,
        actor: u64,
        bytes: &[u8],
        signature: &Signature<MlDsa65>,
    ) -> Result<(), Error> {
        let key = self.keys.get(&actor).ok_or(Error::Unauthorized)?;
        PublicKey::new_from_slice(key)
            .map_err(|_| Error::Invalid)?
            .verify(bytes, signature)
            .map_err(|_| Error::Unauthorized)
    }

    fn apply(&mut self, signed: &Signed) -> Result<(), Error> {
        let command = &signed.command;
        let rules = self.rules.get(&command.asset).ok_or(Error::Invalid)?;
        let actor = command.actor;
        if command.chain != self.chain
            || command.environment != self.environment
            || command.expiry < self.height
            || command.rules != rules.version
        {
            return Err(Error::Invalid);
        }
        if self
            .sequences
            .get(&actor)
            .copied()
            .unwrap_or_default()
            .checked_add(1)
            != Some(command.sequence)
        {
            return Err(Error::Sequence);
        }
        let bytes = command.bytes()?;
        self.verify(actor, &bytes, &signed.signature)?;
        match (&command.action, &signed.receipt) {
            (Action::Redeem { .. }, Some(receipt)) => self.verify(rules.issuer, &bytes, receipt)?,
            (Action::Redeem { .. }, None) | (_, Some(_)) => return Err(Error::Unauthorized),
            (Action::Snapshot { .. } | Action::DayClose { .. } | Action::Valuation { .. }, _) => {
                if actor != rules.reserve {
                    return Err(Error::Unauthorized);
                }
            }
            (Action::Transfer { .. }, _) => (),
            _ if actor == rules.issuer => (),
            _ => return Err(Error::Unauthorized),
        }
        match command.action {
            Action::Admit { holder, entity, .. }
                if self.assets.values().any(|other| {
                    other
                        .accounts
                        .iter()
                        .any(|(id, account)| (*id == holder) != (account.entity == entity))
                }) =>
            {
                return Err(Error::Account);
            }
            Action::Close { holder }
                if self.assets.values().any(|other| {
                    other
                        .accounts
                        .get(&holder)
                        .is_some_and(|account| account.balance != 0)
                        || other
                            .claims
                            .values()
                            .any(|claim| claim.holder == holder && claim.settlement.is_none())
                }) =>
            {
                return Err(Error::Account);
            }
            _ => (),
        }
        let asset = self.assets.get_mut(&command.asset).ok_or(Error::Invalid)?;
        let latest = asset.closes.last_key_value();
        if latest.is_some_and(|(_, close)| close.height == self.height) {
            return Err(Error::Invalid);
        }
        match command.action {
            Action::Snapshot { .. } if latest.is_some() => return Err(Error::Backing),
            Action::Valuation {
                day,
                cutoff,
                height,
                ..
            } if !latest.is_some_and(|(ordinal, close)| {
                (*ordinal, close.cutoff, close.height) == (day, cutoff, height)
            }) =>
            {
                return Err(Error::Backing);
            }
            _ => (),
        }
        match command.action {
            Action::Deny { holder, reason } => {
                if reason == 0
                    || !self.keys.contains_key(&holder)
                    || asset.accounts.contains_key(&holder)
                    || asset.denied.contains_key(&holder)
                {
                    return Err(Error::Account);
                }
                asset.denied.insert(holder, reason);
            }
            Action::Close { holder } => {
                if !asset.accounts.contains_key(&holder) || !asset.closed.insert(holder) {
                    return Err(Error::Account);
                }
            }
            Action::DayClose { day, cutoff } => {
                if day == 0
                    || cutoff == 0
                    || latest.is_some_and(|(prior, close)| {
                        prior.checked_add(1) != Some(day) || close.cutoff >= cutoff
                    })
                {
                    return Err(Error::Invalid);
                }
                asset.closes.insert(
                    day,
                    DayClose {
                        height: self.height,
                        cutoff,
                        supply: asset.supply,
                        reserved: asset.reserved,
                    },
                );
                asset.through = 0;
            }
            Action::Admit {
                holder,
                entity,
                residency,
                evidence,
            } => {
                if [entity, residency, evidence].contains(&0)
                    || !self.keys.contains_key(&holder)
                    || holder == rules.issuer
                    || holder == rules.reserve
                    || asset.denied.contains_key(&holder)
                    || asset.accounts.contains_key(&holder)
                    || asset
                        .accounts
                        .values()
                        .any(|account| account.entity == entity)
                {
                    return Err(Error::Account);
                }
                asset.accounts.insert(
                    holder,
                    Account {
                        entity,
                        residency,
                        evidence,
                        frozen: false,
                        balance: 0,
                    },
                );
            }
            Action::Freeze {
                holder,
                frozen,
                reason,
            } => {
                if reason == 0 || asset.closed.contains(&holder) {
                    return Err(Error::Invalid);
                }
                asset
                    .accounts
                    .get_mut(&holder)
                    .ok_or(Error::Account)?
                    .frozen = frozen;
            }
            Action::Suspend(suspended) => asset.suspended = suspended,
            Action::Valuation {
                version,
                through,
                value,
                evidence,
                ref reconciled,
                ..
            }
            | Action::Snapshot {
                version,
                through,
                value,
                evidence,
                ref reconciled,
            } => {
                if evidence == 0 || version <= asset.snapshot || through < self.height {
                    return Err(Error::Backing);
                }
                for &(id, posting) in reconciled {
                    let claim = asset.claims.get_mut(&id).ok_or(Error::Invalid)?;
                    if posting == 0
                        || claim.settlement.is_some()
                        || !self.settlements.insert(posting)
                    {
                        return Err(Error::Duplicate);
                    }
                    claim.settlement = Some(posting);
                    asset.reserved = asset
                        .reserved
                        .checked_sub(claim.gross)
                        .ok_or(Error::Overflow)?;
                }
                asset.snapshot = version;
                asset.value = value;
                asset.through = through;
                asset.evidence = evidence;
            }
            Action::Mint {
                holder,
                units,
                source,
                reference,
                snapshot,
            } => {
                if [units, source, reference].contains(&0) {
                    return Err(Error::Invalid);
                }
                if asset.suspended || snapshot != asset.snapshot || self.height > asset.through {
                    return Err(Error::Backing);
                }
                // The evidence reference the asset's rule requires is present
                // and consumed once across assets: a funding posting is never
                // reused for a second mint.
                if !self.funding.insert((source, reference)) {
                    return Err(Error::Duplicate);
                }
                asset.supply = asset.supply.checked_add(units).ok_or(Error::Overflow)?;
                if asset
                    .supply
                    .checked_mul(rules.par)
                    .and_then(|value| value.checked_add(asset.reserved))
                    .ok_or(Error::Overflow)?
                    > asset.value
                {
                    return Err(Error::Backing);
                }
                let account = asset.active(holder)?;
                account.balance = account.balance.checked_add(units).ok_or(Error::Overflow)?;
            }
            Action::Transfer { recipient, units } => {
                if units == 0 || actor == recipient || asset.suspended {
                    return Err(Error::Invalid);
                }
                let sender = asset.active(actor)?;
                sender.balance = sender.balance.checked_sub(units).ok_or(Error::Funds)?;
                let receiver = asset.active(recipient)?;
                receiver.balance = receiver.balance.checked_add(units).ok_or(Error::Overflow)?;
            }
            Action::Redeem {
                claim,
                units,
                fee,
                payout,
                deadline,
            } => {
                if [claim, units, payout, deadline].contains(&0) {
                    return Err(Error::Invalid);
                }
                if rules.redemption == RedemptionBasis::None {
                    return Err(Error::Invalid);
                }
                if asset.claims.contains_key(&claim) {
                    return Err(Error::Duplicate);
                }
                // The gross is the redemption basis value: `par` is the
                // per-unit value on the asset's backing basis (`payout` names
                // the delivery for an in-kind redemption).
                let gross = units.checked_mul(rules.par).ok_or(Error::Overflow)?;
                if u128::from(fee) > u128::from(gross) * u128::from(rules.cap_bps) / 10000 {
                    return Err(Error::Fee);
                }
                let holder = asset.active(actor)?;
                holder.balance = holder.balance.checked_sub(units).ok_or(Error::Funds)?;
                asset.supply = asset.supply.checked_sub(units).ok_or(Error::Overflow)?;
                asset.reserved = asset.reserved.checked_add(gross).ok_or(Error::Overflow)?;
                asset.claims.insert(
                    claim,
                    Claim {
                        holder: actor,
                        gross,
                        fee,
                        payout,
                        deadline,
                        settlement: None,
                    },
                );
            }
        }
        self.sequences.insert(actor, command.sequence);
        Ok(())
    }
}
