// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Node
// SPDX-License-Identifier: Apache-2.0

use chain8_node::asset_rule::{BackingBasis, MintEvidence, RedemptionBasis};
use chain8_node::{Action, Command, Error, Rules, Signed, State};
use ml_dsa::{Generate, Keypair, MlDsa65, Signer, SigningKey};
use std::collections::BTreeMap;

struct Keys(BTreeMap<u64, SigningKey<MlDsa65>>);

impl Keys {
    fn setup() -> (Self, State) {
        let keys = Self((1..=5).map(|id| (id, SigningKey::generate())).collect());
        let public = keys
            .0
            .iter()
            .map(|(id, key)| (*id, key.verifying_key().clone()))
            .collect();
        let rules = [10, 20]
            .into_iter()
            .map(|asset| {
                (
                    asset,
                    Rules {
                        issuer: 1,
                        reserve: 2,
                        par: asset / 10,
                        cap_bps: 100,
                        version: 1,
                        backing: BackingBasis::Par,
                        redemption: RedemptionBasis::Par,
                        evidence: MintEvidence::FiatPosting,
                        income_allowed: false,
                        decimals: 0,
                    },
                )
            })
            .collect();
        let mut state = State::genesis(1, 2, public, rules).unwrap();
        for (index, asset) in [(0, 10), (1, 20)] {
            let mut block = vec![keys.sign(asset, 2, index + 1, snapshot(1, 100, vec![]))];
            for holder in [3, 4] {
                block.push(keys.sign(
                    asset,
                    1,
                    index * 2 + holder - 2,
                    Action::Admit {
                        holder,
                        entity: holder,
                        residency: 1,
                        evidence: holder,
                    },
                ));
            }
            state.execute(&block).unwrap();
        }
        (keys, state)
    }

    fn sign(&self, asset: u64, actor: u64, sequence: u64, action: Action) -> Signed {
        let command = Command {
            chain: 1,
            environment: 2,
            asset,
            rules: 1,
            actor,
            sequence,
            expiry: 100,
            action,
        };
        let bytes = command.bytes().unwrap();
        Signed {
            signature: self.0[&actor].sign(&bytes),
            receipt: matches!(command.action, Action::Redeem { .. })
                .then(|| self.0[&1].sign(&bytes)),
            command,
        }
    }
}

fn snapshot(version: u64, value: u64, reconciled: Vec<(u64, u64)>) -> Action {
    Action::Snapshot {
        version,
        through: 10,
        value,
        evidence: version,
        reconciled,
    }
}

fn mint(units: u64, posting: u64) -> Action {
    Action::Mint {
        holder: 3,
        units,
        source: 1,
        reference: posting,
        snapshot: 1,
    }
}

fn redeem(units: u64, fee: u64) -> Action {
    Action::Redeem {
        claim: 8,
        units,
        fee,
        payout: 7,
        deadline: 1234,
    }
}

fn reject(state: &mut State, block: &[Signed], error: Error) {
    let before = state.root().unwrap();
    assert_eq!(state.execute(block), Err(error));
    assert_eq!(state.root().unwrap(), before);
}

#[test]
fn account_decisions_preserve_debts_and_identity() {
    let (keys, mut state) = Keys::setup();
    reject(
        &mut state,
        &[keys.sign(
            10,
            1,
            5,
            Action::Deny {
                holder: 3,
                reason: 1,
            },
        )],
        Error::Account,
    );
    state
        .execute(&[keys.sign(
            10,
            1,
            5,
            Action::Deny {
                holder: 5,
                reason: 1,
            },
        )])
        .unwrap();
    reject(
        &mut state,
        &[keys.sign(
            10,
            1,
            6,
            Action::Admit {
                holder: 5,
                entity: 5,
                residency: 1,
                evidence: 5,
            },
        )],
        Error::Account,
    );
    state
        .execute(&[
            keys.sign(10, 1, 6, mint(20, 1)),
            keys.sign(10, 3, 1, redeem(20, 0)),
        ])
        .unwrap();
    reject(
        &mut state,
        &[keys.sign(20, 1, 7, Action::Close { holder: 3 })],
        Error::Account,
    );
    state
        .execute(&[
            keys.sign(10, 2, 3, snapshot(2, 80, vec![(8, 9)])),
            keys.sign(10, 1, 7, Action::Close { holder: 3 }),
        ])
        .unwrap();
    assert_eq!(state.balance(10, 3), None);
    reject(
        &mut state,
        &[keys.sign(
            10,
            1,
            8,
            Action::Freeze {
                holder: 3,
                frozen: false,
                reason: 1,
            },
        )],
        Error::Invalid,
    );
}

#[test]
fn day_close_expires_mint_permission_until_matching_valuation() {
    let (keys, mut state) = Keys::setup();
    state
        .execute(&[
            keys.sign(10, 1, 5, mint(20, 1)),
            keys.sign(
                10,
                2,
                3,
                Action::DayClose {
                    day: 7,
                    cutoff: 100,
                },
            ),
        ])
        .unwrap();
    let pin = state.close_at(10, 7).unwrap();
    assert_eq!((pin.height, pin.supply), (3, 20));
    assert!(state.close_at(20, 7).is_none());
    reject(
        &mut state,
        &[keys.sign(10, 1, 6, mint(1, 2))],
        Error::Backing,
    );
    reject(
        &mut state,
        &[keys.sign(10, 2, 4, snapshot(2, 100, vec![]))],
        Error::Backing,
    );
    reject(
        &mut state,
        &[keys.sign(
            10,
            2,
            4,
            Action::DayClose {
                day: 9,
                cutoff: 200,
            },
        )],
        Error::Invalid,
    );
    let valuation = |height| Action::Valuation {
        day: 7,
        cutoff: 100,
        height,
        version: 2,
        through: 10,
        value: 100,
        evidence: 2,
        reconciled: vec![],
    };
    reject(
        &mut state,
        &[keys.sign(10, 2, 4, valuation(4))],
        Error::Backing,
    );
    state
        .execute(&[
            keys.sign(10, 2, 4, valuation(3)),
            keys.sign(
                10,
                1,
                6,
                Action::Mint {
                    holder: 3,
                    units: 1,
                    source: 1,
                    reference: 2,
                    snapshot: 2,
                },
            ),
        ])
        .unwrap();
    assert_eq!(state.close_at(10, 7), Some(pin));
    assert_eq!(state.exposure(10), Some((21, 0)));
}

#[test]
fn sdk_transfer_fixture() {
    let command = Command {
        chain: 1,
        environment: 2,
        asset: 10,
        rules: 1,
        actor: 3,
        sequence: 1,
        expiry: 100,
        action: Action::Transfer {
            recipient: 4,
            units: 40,
        },
    };
    assert_eq!(
        command.bytes().unwrap(),
        b"\x13chain8:operation:v1\x01\x02\x0a\x01\x03\x01\x64\x05\x04\x28"
    );
}

#[test]
fn signed_domain_and_authority_are_mandatory() {
    let (keys, mut state) = Keys::setup();
    let mut signed = keys.sign(10, 1, 5, mint(100, 1));
    signed.command.environment = 3;
    reject(&mut state, std::slice::from_ref(&signed), Error::Invalid);
    signed.command.environment = 2;
    signed.command.asset = 20;
    reject(
        &mut state,
        std::slice::from_ref(&signed),
        Error::Unauthorized,
    );
    signed.command.asset = 10;
    signed.command.action = mint(1, 1);
    reject(&mut state, &[signed], Error::Unauthorized);
    reject(
        &mut state,
        &[keys.sign(10, 3, 1, mint(1, 1))],
        Error::Unauthorized,
    );
    let mut burn = keys.sign(10, 3, 1, redeem(1, 0));
    burn.receipt = None;
    reject(&mut state, &[burn], Error::Unauthorized);
}

#[test]
fn mixed_asset_replay_and_funding_uniqueness() {
    let (keys, mut state) = Keys::setup();
    let mut replay = state.clone();
    let block = [
        keys.sign(10, 1, 5, mint(90, 1)),
        keys.sign(20, 1, 6, mint(50, 2)),
        keys.sign(
            10,
            3,
            1,
            Action::Transfer {
                recipient: 4,
                units: 40,
            },
        ),
    ];
    assert_eq!(
        state.execute(&block).unwrap(),
        replay.execute(&block).unwrap()
    );
    assert_eq!(
        (
            state.balance(10, 3),
            state.balance(10, 4),
            state.balance(20, 3)
        ),
        (Some(50), Some(40), Some(50))
    );
    reject(&mut state, &block, Error::Sequence);
    reject(
        &mut state,
        &[keys.sign(10, 1, 7, mint(1, 2))],
        Error::Duplicate,
    );
    reject(
        &mut state,
        &[
            keys.sign(10, 1, 7, mint(6, 3)),
            keys.sign(10, 1, 8, mint(6, 4)),
        ],
        Error::Backing,
    );
    state.execute(&[keys.sign(10, 1, 7, mint(6, 3))]).unwrap();
    assert_eq!(state.exposure(10), Some((96, 0)));
}

#[test]
fn freeze_and_insufficient_funds_are_atomic() {
    let (keys, mut state) = Keys::setup();
    state
        .execute(&[
            keys.sign(10, 1, 5, mint(100, 1)),
            keys.sign(
                10,
                1,
                6,
                Action::Freeze {
                    holder: 4,
                    frozen: true,
                    reason: 1,
                },
            ),
        ])
        .unwrap();
    for (actor, recipient) in [(3, 4), (4, 3), (3, 9)] {
        reject(
            &mut state,
            &[keys.sign(
                10,
                actor,
                1,
                Action::Transfer {
                    recipient,
                    units: 1,
                },
            )],
            Error::Account,
        );
    }
    reject(
        &mut state,
        &[keys.sign(10, 3, 1, redeem(101, 0))],
        Error::Funds,
    );
}

#[test]
fn claim_does_not_release_backing_before_reconciliation() {
    let (keys, mut state) = Keys::setup();
    state
        .execute(&[
            keys.sign(10, 1, 5, mint(100, 1)),
            keys.sign(10, 3, 1, redeem(20, 0)),
        ])
        .unwrap();
    assert_eq!(state.exposure(10), Some((80, 20)));
    reject(
        &mut state,
        &[keys.sign(10, 1, 6, mint(1, 2))],
        Error::Backing,
    );
    state
        .execute(&[keys.sign(10, 2, 3, snapshot(2, 80, vec![(8, 9)]))])
        .unwrap();
    assert_eq!(state.exposure(10), Some((80, 0)));
    reject(
        &mut state,
        &[keys.sign(10, 2, 4, snapshot(3, 80, vec![(8, 9)]))],
        Error::Duplicate,
    );
    reject(
        &mut state,
        &[keys.sign(
            10,
            1,
            6,
            Action::Mint {
                holder: 3,
                units: 1,
                source: 1,
                reference: 2,
                snapshot: 2,
            },
        )],
        Error::Backing,
    );
}

#[test]
fn fees_round_down_and_overflow_is_rejected() {
    let (keys, mut state) = Keys::setup();
    reject(
        &mut state,
        &[keys.sign(20, 1, 5, mint(u64::MAX, 1))],
        Error::Overflow,
    );
    state.execute(&[keys.sign(10, 1, 5, mint(100, 1))]).unwrap();
    for (units, maximum) in [(1, 0), (99, 0), (100, 1)] {
        reject(
            &mut state,
            &[keys.sign(10, 3, 1, redeem(units, maximum + 1))],
            Error::Fee,
        );
        state
            .clone()
            .execute(&[keys.sign(10, 3, 1, redeem(units, maximum))])
            .unwrap();
    }
}

#[test]
fn stale_or_expired_backing_cannot_authorize_issuance() {
    let (keys, mut state) = Keys::setup();
    reject(
        &mut state,
        &[keys.sign(10, 2, 3, snapshot(1, 1000, vec![]))],
        Error::Backing,
    );
    for _ in 3..=10 {
        state.execute(&[]).unwrap();
    }
    reject(
        &mut state,
        &[keys.sign(10, 1, 5, mint(1, 1))],
        Error::Backing,
    );
}

#[test]
fn a_type_with_no_redemption_basis_refuses_a_redeem() {
    // An asset whose rule declares `redemption = none` is transfer-only: a
    // redeem is invalid at protocol validation, never a silent payout.
    let keys = Keys::setup().0;
    let public = keys
        .0
        .iter()
        .map(|(id, key)| (*id, key.verifying_key().clone()))
        .collect();
    let rules = BTreeMap::from([(
        10,
        Rules {
            issuer: 1,
            reserve: 2,
            par: 1,
            cap_bps: 100,
            version: 1,
            backing: BackingBasis::Nav,
            redemption: RedemptionBasis::None,
            evidence: MintEvidence::InKindDeposit,
            income_allowed: true,
            decimals: 2,
        },
    )]);
    let mut state = State::genesis(1, 2, public, rules).unwrap();
    state
        .execute(&[
            keys.sign(10, 2, 1, snapshot(1, 100, vec![])),
            keys.sign(
                10,
                1,
                1,
                Action::Admit {
                    holder: 3,
                    entity: 3,
                    residency: 1,
                    evidence: 3,
                },
            ),
            keys.sign(10, 1, 2, mint(10, 1)),
        ])
        .unwrap();
    assert_eq!(state.balance(10, 3), Some(10));
    reject(
        &mut state,
        &[keys.sign(10, 3, 1, redeem(5, 0))],
        Error::Invalid,
    );
    assert_eq!(state.balance(10, 3), Some(10));
}

#[test]
fn a_redemption_basis_declared_by_the_rule_sets_the_gross() {
    // The gross is `units * the pinned per-unit value` whatever the basis is:
    // with a NAV of 3 minor units per unit, 10 units redeem for a gross of 30
    // and the fee cap is measured against 30, not against a hardcoded par.
    let keys = Keys::setup().0;
    let public = keys
        .0
        .iter()
        .map(|(id, key)| (*id, key.verifying_key().clone()))
        .collect();
    let rules = BTreeMap::from([(
        10,
        Rules {
            issuer: 1,
            reserve: 2,
            par: 3,
            cap_bps: 100,
            version: 1,
            backing: BackingBasis::Nav,
            redemption: RedemptionBasis::Nav,
            evidence: MintEvidence::Subscription,
            income_allowed: true,
            decimals: 6,
        },
    )]);
    let mut state = State::genesis(1, 2, public, rules).unwrap();
    state
        .execute(&[
            keys.sign(10, 2, 1, snapshot(1, 100, vec![])),
            keys.sign(
                10,
                1,
                1,
                Action::Admit {
                    holder: 3,
                    entity: 3,
                    residency: 1,
                    evidence: 3,
                },
            ),
            keys.sign(10, 1, 2, mint(10, 1)),
        ])
        .unwrap();
    // Gross 30, cap 1% = 0 (floor): a fee of 1 is above the cap.
    reject(
        &mut state,
        &[keys.sign(10, 3, 1, redeem(10, 1))],
        Error::Fee,
    );
    // A fee at the cap is valid: gross 30 * 100 / 10000 = 0, so the exact
    // boundary is zero and the claim's reserved exposure is the gross 30.
    state
        .execute(&[keys.sign(10, 3, 1, redeem(10, 0))])
        .unwrap();
    assert_eq!(state.exposure(10), Some((0, 30)));
}

#[test]
fn a_type_with_a_quantity_basis_backs_on_supply_times_the_spot_value() {
    // A commodity backs on quantity at a spot price: required is supply times
    // the pinned per-unit spot value, the same arithmetic on the declared basis.
    let keys = Keys::setup().0;
    let public = keys
        .0
        .iter()
        .map(|(id, key)| (*id, key.verifying_key().clone()))
        .collect();
    let rules = BTreeMap::from([(
        10,
        Rules {
            issuer: 1,
            reserve: 2,
            par: 5,
            cap_bps: 100,
            version: 1,
            backing: BackingBasis::Quantity,
            redemption: RedemptionBasis::InKind,
            evidence: MintEvidence::CustodyAttestation,
            income_allowed: false,
            decimals: 6,
        },
    )]);
    let mut state = State::genesis(1, 2, public, rules).unwrap();
    state
        .execute(&[
            keys.sign(10, 2, 1, snapshot(1, 400, vec![])),
            keys.sign(
                10,
                1,
                1,
                Action::Admit {
                    holder: 3,
                    entity: 3,
                    residency: 1,
                    evidence: 3,
                },
            ),
        ])
        .unwrap();
    // supply 10 * spot 5 = 50 required, valuation 400 covers.
    state.execute(&[keys.sign(10, 1, 2, mint(10, 1))]).unwrap();
    assert_eq!(state.exposure(10), Some((10, 0)));
    // An in-kind redemption still records a gross liability: 4 units * 5 = 20.
    state.execute(&[keys.sign(10, 3, 1, redeem(4, 0))]).unwrap();
    assert_eq!(state.exposure(10), Some((6, 20)));
    // A valuation below the required backing is accepted as a pinned fact and
    // refuses the next mint: supply 6 * spot 5 + 20 reserved = 50 required,
    // value 20 is below it.
    state
        .execute(&[keys.sign(10, 2, 2, snapshot(2, 20, vec![(8, 9)]))])
        .unwrap();
    reject(
        &mut state,
        &[keys.sign(
            10,
            1,
            3,
            Action::Mint {
                holder: 3,
                units: 1,
                source: 1,
                reference: 2,
                snapshot: 2,
            },
        )],
        Error::Backing,
    );
    assert_eq!(state.balance(10, 3), Some(6));
}

#[test]
fn the_mint_evidence_reference_is_consumed_once_per_type() {
    // Two assets of different evidence kinds share the funding set: a custody
    // attestation reference used on a commodity cannot be reused for a second
    // commodity mint either.
    let keys = Keys::setup().0;
    let public = keys
        .0
        .iter()
        .map(|(id, key)| (*id, key.verifying_key().clone()))
        .collect();
    let rules = BTreeMap::from([
        (
            10,
            Rules {
                issuer: 1,
                reserve: 2,
                par: 1,
                cap_bps: 100,
                version: 1,
                backing: BackingBasis::Par,
                redemption: RedemptionBasis::Par,
                evidence: MintEvidence::FiatPosting,
                income_allowed: false,
                decimals: 0,
            },
        ),
        (
            20,
            Rules {
                issuer: 1,
                reserve: 2,
                par: 1,
                cap_bps: 100,
                version: 1,
                backing: BackingBasis::Quantity,
                redemption: RedemptionBasis::InKind,
                evidence: MintEvidence::CustodyAttestation,
                income_allowed: false,
                decimals: 6,
            },
        ),
    ]);
    let mut state = State::genesis(1, 2, public, rules).unwrap();
    // Sequences are per actor across assets: the second asset's setup uses the
    // next issuer and reserve sequences.
    for (index, asset) in [10, 20].into_iter().enumerate() {
        let sequence = index as u64 + 1;
        state
            .execute(&[
                keys.sign(asset, 2, sequence, snapshot(1, 100, vec![])),
                keys.sign(
                    asset,
                    1,
                    sequence,
                    Action::Admit {
                        holder: 3,
                        entity: 3,
                        residency: 1,
                        evidence: 3,
                    },
                ),
            ])
            .unwrap();
    }
    let mint_with = |source: u64, reference: u64| Action::Mint {
        holder: 3,
        units: 1,
        source,
        reference,
        snapshot: 1,
    };
    state
        .execute(&[
            keys.sign(10, 1, 3, mint_with(1, 5)),
            keys.sign(20, 1, 4, mint_with(1, 6)),
        ])
        .unwrap();
    // The evidence reference is consumed once across assets regardless of the
    // evidence kind: reusing the stablecoin's fiat reference for a commodity
    // mint is refused.
    reject(
        &mut state,
        &[keys.sign(20, 1, 5, mint_with(1, 5))],
        Error::Duplicate,
    );
}

#[test]
fn genesis_refuses_an_out_of_range_denomination() {
    let keys = Keys::setup().0;
    let public: BTreeMap<u64, _> = keys
        .0
        .iter()
        .map(|(id, key)| (*id, key.verifying_key().clone()))
        .collect();
    let rules_with = |decimals: u8| {
        BTreeMap::from([(
            10u64,
            Rules {
                issuer: 1,
                reserve: 2,
                par: 1,
                cap_bps: 100,
                version: 1,
                backing: BackingBasis::Par,
                redemption: RedemptionBasis::Par,
                evidence: MintEvidence::FiatPosting,
                income_allowed: false,
                decimals,
            },
        )])
    };
    assert!(State::genesis(1, 2, public.clone(), rules_with(18)).is_ok());
    assert!(matches!(
        State::genesis(1, 2, public, rules_with(19)),
        Err(Error::Invalid)
    ));
}
