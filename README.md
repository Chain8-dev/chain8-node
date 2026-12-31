<!--
SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Node
SPDX-License-Identifier: Apache-2.0
-->

# Chain8:Node - README

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

The chain of record: a permissioned, deterministic settlement state machine,
ordered block certification and validator finality for registered assets.
An asset's type is a rule row - backing basis, redemption basis, mint evidence,
income class and denomination - and the stablecoin is one such type.

## 1. Summary

Chain8:Node evaluates signed settlement commands against an ordered block
history and verifies certificates for those blocks. It owns account balances,
unpaid redemption claims, consumed funding references and day-close exposure;
it holds public keys only and delegates signing to an external boundary.

A candidate execution result is not final until a committee certifies it with
strictly more than two thirds of configured weight.

## 2. Motivation

Independent validators must agree on the same ordered settlement result
without trusting a single writer or calling a live bank during execution. They
also need monetary rules that generic ledgers do not provide: supply changes
only by authorized mint or holder redemption, a funding reference is consumed
once across assets, outstanding claims retain backing, and an invalid
instruction cannot consume evidence or move state.

The node addresses these needs with deterministic candidate execution and
quorum-certified history. It does not own bank integration, identity, key
storage or network transport; those belong to the platform and the operator
deployment.

## 3. Architecture & High-Level Design

```mermaid
graph TD
    subgraph platform["Sentin8 platform"]
        AUTH["Sentin8:Auth<br/>bearer and workload identity"]
        SHIELD["Shield<br/>live policy decision"]
        BUS["Sentin8:Bus"]
        SYS["Sentin8:Sys"]
        STAT["Sentin8:Stat"]
        CAPT["Sentin8:Captain<br/>probe, scale, drain"]
    end
    subgraph chain8["Chain8 services"]
        NODE["Chain8:Node"]
        ISSUER["Chain8:Issuer"]
        RESERVE["Chain8:Reserve"]
        REG["Chain8:Regulatory"]
    end
    subgraph external["Trust boundary"]
        VAL["Validator set<br/>independent operators"]
        SIGN["Signing boundary<br/>HSM or KMS by reference"]
        HOLDER["Admitted holders"]
    end
    PG[("chain8 database<br/>schema node")]
    HOLDER -->|"BFF /proxy/chain8/*"| NODE
    NODE -->|"verify token or cert"| AUTH
    NODE -->|"step-5 policy"| SHIELD
    NODE -->|"FORCE RLS / node schema"| PG
    NODE -->|"outbox relay / POST /v1/produce"| BUS
    NODE -->|"POST /v1/audit"| SYS
    NODE -->|"telemetry"| STAT
    CAPT -->|"GET /v1/health, scale, drain"| NODE
    NODE <-->|"signed votes / ML-DSA-65"| VAL
    NODE -->|"signing request by reference"| SIGN
    RESERVE -->|"supply at pinned height"| NODE
    ISSUER -->|"mint and redemption receipts"| NODE
    REG -->|"verified close facts via API"| NODE
```

The service runs as the `chain8-node` binary on the Sentin8 shell. It exposes
health, balance, supply, day-close and block routes over the `node` schema and
wires the execution and certificate core into the platform auth, policy, RLS,
outbox and audit paths. [DESIGN.md](DESIGN.md) documents the schema, routes,
registration and recovery behavior.

## 4. Key Traits and Data Structures

- `State` - candidate execution state: ordered accounts and claims per asset,
  supply and reserved debt, actor sequences, consumed funding and settled
  posting identities, and the current height.
- `Rules` - asset-specific authorities, par value, fee cap in basis points and
  rule version. There is no rate or yield field.
- `Action` and `Command` - typed and asset-generic operations, authenticated by
  the complete signed command.
- `Chain` - finalized state, active committee, epoch and parent block identity.
  `Chain::commit` re-executes a candidate, verifies votes and advances only on
  success.
- `Committee` - unique validator identities, positive weights and a committee
  digest used to bind proposals.
- `VoteProvider` - the external storage and signing boundary. `vote` persists
  the intent before requesting a signature and verifies the returned signature
  under the member key.
- `State::close_at` - the signed day-close exposure for an asset; `exposure`
  reports circulating supply and reserved claims.
- `node.assets` - the asset registry, provisioned through the operator surface:
  the register form (`POST /v1/admin/assets`), the deployment asset profile
  (`POST /v1/admin/assets/seed`) and the status transitions
  (`/v1/admin/assets/{id}/activate|suspend|retire`). A new stablecoin is a row,
  not a release; a new asset type is a rule-profile row.
- `service-registration.json` and `--print-registration` - enrollment metadata
  for roles, scopes, policy sets, SQL, triggers, M2M grants and OpenAPI.

## 5. Rationale, Trade-offs, and Alternatives

- **Atomic candidate execution over undo records.** `State::execute` applies
  the whole block to a copy and swaps it only when every instruction succeeds.
  A rejected block leaves the parent state, sequences and evidence intact.
- **Explicit authority signatures over trusted database writes.** Protocol
  validity depends on a verified ML-DSA-65 signature and the complete signed
  action, not on who can write a row.
- **Deterministic state over wall clock or live API.** Consensus cannot read
  the current time or call a bank. Day close and valuation carry explicit
  pinned facts, so replay produces the same state root on every validator.
- **Quorum certificates with lock-aware voting.** A precommit requires a
  current-round prevote quorum; changing a lock requires a newer quorum proof.
  The cost is more voting state, and the benefit is safety across restarts and
  delayed messages.
- **External signing boundary.** The node holds public keys only. A missing
  signer stops validation instead of falling back to software keys.
- **Rejected:** rollback past finality, reusing a funding posting across
  assets, releasing claim backing before settlement is proven, a default
  validator set, and classical signature fallback.

## 6. Internal Implementation & Invariants

- Only mint and redeem change supply. A transfer preserves supply.
- Required backing includes post-mint par plus all outstanding gross claims.
- A funding reference is consumed once across assets; a settled posting used
  for reconciliation is consumed once.
- Fees are rounded down to whole smallest units using checked integer
  arithmetic; an overflow rejects the block.
- Closing an account requires zero balances and no outstanding claims across
  assets. Admission preserves one holder per legal entity and one entity per
  holder.
- A day close pins exposure, expires the previous backing permission and is the
  last operation for that asset in its block.
- A certificate requires distinct validator identities, strictly more than two
  thirds of weight, the current epoch and the matching parent and round.
- A restarted validator recovers the last intent and same-height precommit lock
  and cannot write a conflicting position.
- No unsafe blocks and no classical signature fallback are used.

Build and test through the group wrappers: `make build`, `make test`,
`make test-node`. The development cluster proves execution and certificate
logic on a single validator; it does not prove network liveness, independent
operation or production custody.

## 7. Unresolved Questions / Future Designs

- Which transport and peer-authentication design lets independent validators
  exchange proposals and recover after a partition?
- How are block storage, certified catch-up and operator evidence retained
  across process and host loss?
- Which confidentiality model hides corporate balances from the validator set
  without weakening determinism?
- What performance bounds hold as the registry, account set and historical
  state grow? No latency or throughput figure is claimed before measurement.