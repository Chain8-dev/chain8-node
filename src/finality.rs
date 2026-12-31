// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Node
// SPDX-License-Identifier: Apache-2.0

//! Certified execution and validator epochs from DESIGN.md.
use super::{Error, PublicKey, Signed, State};
use ml_dsa::{MlDsa65, Signature, Verifier};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Unique validator identities with positive weights fixed for an epoch.
#[derive(Clone)]
pub struct Committee {
    members: BTreeMap<u64, (PublicKey, u64)>,
    total: u128,
    digest: [u8; 32],
}

impl Committee {
    /// Reject aliases that could count the same signing key twice.
    pub fn new(members: BTreeMap<u64, (PublicKey, u64)>) -> Result<Self, Error> {
        let mut keys = BTreeSet::new();
        let mut digest = Sha256::new();
        digest.update(b"chain8:committee:v1");
        let mut total = 0u128;
        for (id, (key, weight)) in &members {
            let encoded = key.encode();
            if *id == 0 || *weight == 0 || !keys.insert(encoded.to_vec()) {
                return Err(Error::Invalid);
            }
            digest.update(id.to_be_bytes());
            digest.update(encoded);
            digest.update(weight.to_be_bytes());
            total += u128::from(*weight);
        }
        if total == 0 || total > u128::from(u64::MAX) {
            return Err(Error::Invalid);
        }
        Ok(Self {
            members,
            total,
            digest: digest.finalize().into(),
        })
    }

    /// Verify distinct weighted signatures over the exact message bytes.
    pub fn verify_votes(&self, bytes: &[u8], votes: &[Precommit]) -> Result<(), Error> {
        self.verify(bytes, votes)
    }

    fn verify(&self, bytes: &[u8], votes: &[Precommit]) -> Result<(), Error> {
        let mut signed = BTreeSet::new();
        let mut weight = 0u128;
        for vote in votes {
            if !signed.insert(vote.validator) {
                return Err(Error::Duplicate);
            }
            let (key, power) = self
                .members
                .get(&vote.validator)
                .ok_or(Error::Unauthorized)?;
            key.verify(bytes, &vote.signature)
                .map_err(|_| Error::Unauthorized)?;
            weight += u128::from(*power);
        }
        if weight * 3 <= self.total * 2 {
            return Err(Error::Quorum);
        }
        Ok(())
    }
}

pub fn precommit_message(
    chain: u64,
    environment: u64,
    height: u64,
    epoch: u64,
    round: u64,
    block: [u8; 32],
) -> Vec<u8> {
    postcard::to_allocvec(&(
        "chain8:precommit:v1",
        chain,
        environment,
        height,
        epoch,
        round,
        block,
    ))
    .unwrap_or_default()
}

/// A vote returned by a validator's external signing boundary.
pub struct Precommit {
    pub validator: u64,
    pub signature: Signature<MlDsa65>,
}

/// Journal position scoped by the provider to a single chain, tenant and member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoteIntent {
    pub height: u64,
    pub epoch: u64,
    pub round: u64,
    pub precommit: bool,
    pub block: [u8; 32],
}

/// One configured validator's storage and external signing boundary.
pub trait VoteProvider {
    /// Resolve the configured member for this protocol tenant and chain.
    fn member(&self, chain: u64, environment: u64) -> Result<u64, Error>;
    /// Read the last intent and latest precommit at its height atomically.
    fn recover(&mut self) -> Result<(Option<VoteIntent>, Option<VoteIntent>), Error>;
    /// Compare and append durably, rejecting conflicts and accepting identical retries.
    fn persist(&mut self, expected: Option<VoteIntent>, next: VoteIntent) -> Result<(), Error>;
    /// Sign through the configured key reference only after persistence.
    fn sign(&mut self, bytes: &[u8]) -> Result<Signature<MlDsa65>, Error>;
}

/// Proofs consist of distinct signed prevotes for the proposed block.
pub enum VoteStep<'a> {
    Prevote {
        proof: Option<(u64, &'a [Precommit])>,
    },
    Precommit {
        prevotes: &'a [Precommit],
    },
}

/// Finalized tip. There is no state replacement or rollback API.
pub struct Chain {
    state: State,
    committee: Committee,
    epoch: u64,
    tip: [u8; 32],
}

impl Chain {
    /// Anchor a fresh execution state and its initial committee.
    pub fn new(state: State, committee: Committee) -> Result<Self, Error> {
        if state.height != 0 {
            return Err(Error::Invalid);
        }
        let tip = Sha256::new()
            .chain_update(b"chain8:genesis:v1")
            .chain_update(state.root()?)
            .chain_update(committee.digest)
            .finalize()
            .into();
        Ok(Self {
            state,
            committee,
            epoch: 1,
            tip,
        })
    }

    /// Read finalized state without granting mutable execution access.
    pub fn state(&self) -> &State {
        &self.state
    }

    /// Return the certified height and block identity.
    pub fn tip(&self) -> (u64, [u8; 32]) {
        (self.state.height, self.tip)
    }

    fn candidate(
        &self,
        block: &[Signed],
        successor: Option<&Committee>,
    ) -> Result<(State, [u8; 32]), Error> {
        let mut next = self.state.clone();
        next.height = next.height.checked_add(1).ok_or(Error::Overflow)?;
        let mut ordered = Sha256::new();
        for signed in block {
            next.apply(signed)?;
            ordered.update(Sha256::digest(signed.command.bytes()?));
            ordered.update(signed.signature.encode());
            ordered.update([u8::from(signed.receipt.is_some())]);
            if let Some(receipt) = &signed.receipt {
                ordered.update(receipt.encode());
            }
        }
        let header = postcard::to_allocvec(&(
            "chain8:block:v1",
            next.chain,
            next.environment,
            next.height,
            self.epoch,
            self.committee.digest,
            self.tip,
            ordered.finalize().as_slice(),
            next.root()?,
            successor.map(|set| set.digest),
        ))
        .map_err(|_| Error::Encoding)?;
        Ok((next, Sha256::digest(header).into()))
    }

    fn message(&self, round: u64, block: [u8; 32]) -> Result<Vec<u8>, Error> {
        postcard::to_allocvec(&("chain8:precommit:v1", self.epoch, round, block))
            .map_err(|_| Error::Encoding)
    }

    fn prevote(&self, round: u64, block: [u8; 32]) -> Result<Vec<u8>, Error> {
        postcard::to_allocvec(&("chain8:prevote:v1", self.epoch, round, block))
            .map_err(|_| Error::Encoding)
    }

    /// Validate the candidate, enforce the recovered lock and persist before signing.
    pub fn vote(
        &self,
        provider: &mut impl VoteProvider,
        round: u64,
        block: &[Signed],
        successor: Option<&Committee>,
        step: VoteStep<'_>,
    ) -> Result<Precommit, Error> {
        let validator = provider.member(self.state.chain, self.state.environment)?;
        let (key, _) = self
            .committee
            .members
            .get(&validator)
            .ok_or(Error::Unauthorized)?;
        let (state, id) = self.candidate(block, successor)?;
        let (tip, lock) = provider.recover()?;
        let next = VoteIntent {
            height: state.height,
            epoch: self.epoch,
            round,
            block: id,
            precommit: matches!(step, VoteStep::Precommit { .. }),
        };
        if tip.is_some_and(|last| {
            last.height > next.height
                || last.epoch > next.epoch
                || (last.height == next.height
                    && (last.epoch != next.epoch
                        || (last != next
                            && (last.round, last.precommit) >= (round, next.precommit))
                        || (last.precommit && lock != tip)))
        }) || lock.is_some_and(|held| {
            !held.precommit
                || !tip.is_some_and(|last| {
                    last.height == held.height
                        && last.epoch == held.epoch
                        && (held.round, true) <= (last.round, last.precommit)
                })
        }) {
            return Err(Error::Invalid);
        }
        let conflict = lock.filter(|held| held.height == next.height && held.block != id);
        let bytes = match step {
            VoteStep::Prevote { proof } => {
                if let Some((prior, votes)) = proof {
                    if prior >= round || conflict.is_some_and(|held| prior <= held.round) {
                        return Err(Error::Quorum);
                    }
                    self.committee.verify(&self.prevote(prior, id)?, votes)?;
                } else if conflict.is_some() {
                    return Err(Error::Quorum);
                }
                self.prevote(round, id)?
            }
            VoteStep::Precommit { prevotes } => {
                self.committee.verify(&self.prevote(round, id)?, prevotes)?;
                self.message(round, id)?
            }
        };
        provider.persist(tip, next)?;
        let signature = provider.sign(&bytes)?;
        key.verify(&bytes, &signature)
            .map_err(|_| Error::Unauthorized)?;
        Ok(Precommit {
            validator,
            signature,
        })
    }

    /// Compute the exact bytes authenticated by a precommit for the next height.
    pub fn precommit_bytes(
        &self,
        round: u64,
        block: &[Signed],
        successor: Option<&Committee>,
    ) -> Result<Vec<u8>, Error> {
        let (_, id) = self.candidate(block, successor)?;
        self.message(round, id)
    }

    /// Re-execute, verify and atomically advance. Failed verification changes nothing.
    pub fn commit(
        &mut self,
        round: u64,
        block: &[Signed],
        successor: Option<Committee>,
        votes: &[Precommit],
    ) -> Result<[u8; 32], Error> {
        let (next, id) = self.candidate(block, successor.as_ref())?;
        self.committee.verify(&self.message(round, id)?, votes)?;
        if let Some(set) = successor {
            self.epoch = self.epoch.checked_add(1).ok_or(Error::Overflow)?;
            self.committee = set;
        }
        self.state = next;
        self.tip = id;
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Rules;
    use ml_dsa::{Generate, Keypair, Signer, SigningKey};

    struct Provider {
        key: SigningKey<MlDsa65>,
        tip: Option<VoteIntent>,
        lock: Option<VoteIntent>,
        offline: bool,
        attempts: usize,
    }

    impl VoteProvider for Provider {
        fn member(&self, _chain: u64, _environment: u64) -> Result<u64, Error> {
            Ok(1)
        }
        fn recover(&mut self) -> Result<(Option<VoteIntent>, Option<VoteIntent>), Error> {
            Ok((self.tip, self.lock))
        }
        fn persist(&mut self, expected: Option<VoteIntent>, next: VoteIntent) -> Result<(), Error> {
            if self.offline || expected != self.tip {
                return Err(Error::Invalid);
            }
            self.tip = Some(next);
            if next.precommit {
                self.lock = self.tip;
            }
            Ok(())
        }
        fn sign(&mut self, bytes: &[u8]) -> Result<Signature<MlDsa65>, Error> {
            self.attempts += 1;
            if self.attempts == 2 {
                return Err(Error::Unauthorized);
            }
            Ok(self.key.sign(bytes))
        }
    }

    #[test]
    fn lock_survives_signer_failure_and_requires_newer_proof() {
        let mut provider = Provider {
            key: SigningKey::generate(),
            tip: None,
            lock: None,
            offline: true,
            attempts: 0,
        };
        let peers: Vec<_> = (0..3).map(|_| SigningKey::<MlDsa65>::generate()).collect();
        let key = |index: usize| peers[index].verifying_key().clone();
        let committee = Committee::new(BTreeMap::from([
            (1, (provider.key.verifying_key().clone(), 1)),
            (2, (key(0), 1)),
            (3, (key(1), 1)),
            (4, (key(2), 1)),
        ]))
        .unwrap();
        let state = State::genesis(
            1,
            2,
            BTreeMap::from([(1, key(0)), (2, key(1))]),
            BTreeMap::from([(
                1,
                Rules {
                    issuer: 1,
                    reserve: 2,
                    par: 1,
                    cap_bps: 100,
                    version: 1,
                    backing: crate::asset_rule::BackingBasis::Par,
                    redemption: crate::asset_rule::RedemptionBasis::Par,
                    evidence: crate::asset_rule::MintEvidence::FiatPosting,
                    income_allowed: false,
                    decimals: 0,
                },
            )]),
        )
        .unwrap();
        let mut chain = Chain::new(state, committee.clone()).unwrap();
        let first = VoteStep::Prevote { proof: None };
        assert!(chain.vote(&mut provider, 0, &[], None, first).is_err());
        assert_eq!(provider.attempts, 0);
        provider.offline = false;
        let local = chain
            .vote(
                &mut provider,
                0,
                &[],
                None,
                VoteStep::Prevote { proof: None },
            )
            .unwrap();
        let proof = |round, successor| {
            let bytes = chain
                .prevote(round, chain.candidate(&[], successor).unwrap().1)
                .unwrap();
            peers
                .iter()
                .enumerate()
                .map(|(index, peer)| Precommit {
                    validator: index as u64 + 2,
                    signature: peer.sign(&bytes),
                })
                .collect::<Vec<_>>()
        };
        let mut votes = proof(0, None);
        votes[0] = local;
        assert!(chain
            .vote(
                &mut provider,
                0,
                &[],
                None,
                VoteStep::Precommit {
                    prevotes: &votes[..2]
                }
            )
            .is_err());
        assert!(chain
            .vote(
                &mut provider,
                0,
                &[],
                None,
                VoteStep::Precommit { prevotes: &votes }
            )
            .is_err());
        assert!(provider.lock.is_some());
        chain
            .vote(
                &mut provider,
                0,
                &[],
                None,
                VoteStep::Precommit { prevotes: &votes },
            )
            .unwrap();
        let alternate = Some(&committee);
        assert!(chain
            .vote(
                &mut provider,
                2,
                &[],
                alternate,
                VoteStep::Prevote { proof: None }
            )
            .is_err());
        assert!(chain
            .vote(
                &mut provider,
                2,
                &[],
                alternate,
                VoteStep::Prevote {
                    proof: Some((0, &proof(0, alternate)))
                }
            )
            .is_err());
        chain
            .vote(
                &mut provider,
                2,
                &[],
                alternate,
                VoteStep::Prevote {
                    proof: Some((1, &proof(1, alternate))),
                },
            )
            .unwrap();
        assert_eq!(provider.lock.unwrap().round, 0);
        assert!(matches!(
            chain.commit(0, &[], None, &votes),
            Err(Error::Unauthorized)
        ));
    }

    #[test]
    fn quorum_binds_round_parent_and_membership() {
        let keys: Vec<_> = (0..4).map(|_| SigningKey::<MlDsa65>::generate()).collect();
        let key = |index: usize| keys[index].verifying_key().clone();
        let committee = Committee::new(BTreeMap::from([
            (1, (key(0), 2)),
            (2, (key(1), 1)),
            (3, (key(2), 3)),
        ]))
        .unwrap();
        assert!(Committee::new(BTreeMap::from([(1, (key(0), 2)), (2, (key(0), 1))])).is_err());
        let successor = Committee::new(BTreeMap::from([(4, (key(3), 1))])).unwrap();
        let state = State::genesis(
            1,
            2,
            BTreeMap::from([(1, key(0)), (2, key(1))]),
            BTreeMap::from([(
                1,
                Rules {
                    issuer: 1,
                    reserve: 2,
                    par: 1,
                    cap_bps: 100,
                    version: 1,
                    backing: crate::asset_rule::BackingBasis::Par,
                    redemption: crate::asset_rule::RedemptionBasis::Par,
                    evidence: crate::asset_rule::MintEvidence::FiatPosting,
                    income_allowed: false,
                    decimals: 0,
                },
            )]),
        )
        .unwrap();
        let mut chain = Chain::new(state.clone(), committee.clone()).unwrap();
        let mut replay = Chain::new(state, committee).unwrap();
        let bytes = chain.precommit_bytes(2, &[], Some(&successor)).unwrap();
        let vote = |validator: u64| Precommit {
            validator,
            signature: keys[validator as usize - 1].sign(&bytes),
        };
        assert_eq!(
            chain.commit(2, &[], Some(successor.clone()), &[vote(2), vote(3)]),
            Err(Error::Quorum)
        );
        assert_eq!(
            chain.commit(2, &[], Some(successor.clone()), &[vote(3), vote(3)]),
            Err(Error::Duplicate)
        );
        let votes = [vote(1), vote(3)];
        assert_eq!(
            chain.commit(1, &[], Some(successor.clone()), &votes),
            Err(Error::Unauthorized)
        );
        assert_eq!(chain.commit(2, &[], None, &votes), Err(Error::Unauthorized));
        assert_eq!(chain.tip(), replay.tip());
        chain
            .commit(2, &[], Some(successor.clone()), &votes)
            .unwrap();
        replay.commit(2, &[], Some(successor), &votes).unwrap();
        assert_eq!(chain.tip(), replay.tip());
        assert_eq!(chain.commit(2, &[], None, &votes), Err(Error::Unauthorized));
        let bytes = chain.precommit_bytes(0, &[], None).unwrap();
        let votes = [Precommit {
            validator: 4,
            signature: keys[3].sign(&bytes),
        }];
        chain.commit(0, &[], None, &votes).unwrap();
        assert_eq!(chain.commit(0, &[], None, &votes), Err(Error::Unauthorized));
        assert_eq!(chain.tip().0, 2);
    }
}

/// Compute the block identity from the header fields and ordered transaction digest.
pub fn block_id(
    chain: u64,
    environment: u64,
    height: u64,
    epoch: u64,
    round: u64,
    parent: &[u8; 32],
    state_root: &[u8; 32],
) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let header = postcard::to_allocvec(&(
        "chain8:block:v1",
        chain,
        environment,
        height,
        epoch,
        round,
        parent,
        state_root,
    ))
    .unwrap_or_default();
    Sha256::digest(header).into()
}

/// Compute the block identity for a persisted commit using signed integers.
pub fn finality_block_id(
    chain: i64,
    environment: i64,
    height: i64,
    epoch: i64,
    round: i64,
    parent: &[u8],
    state_root: &[u8],
) -> [u8; 32] {
    let parent: [u8; 32] = parent.try_into().unwrap_or([0; 32]);
    let root: [u8; 32] = state_root.try_into().unwrap_or([0; 32]);
    block_id(
        chain as u64,
        environment as u64,
        height as u64,
        epoch as u64,
        round as u64,
        &parent,
        &root,
    )
}
