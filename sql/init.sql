-- SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
-- SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
-- SPDX-FileCopyrightText: Copyright Contributors to the Chain8:Node
-- SPDX-License-Identifier: Apache-2.0

-- Chain8:Node - schema `node`: assets, accounts, balances, finalized blocks,
-- operations, intakes, commitments and the day-close record.

CREATE SCHEMA IF NOT EXISTS node;

CREATE TABLE IF NOT EXISTS node.asset_types (
    env_id              UUID NOT NULL,
    asset_type          TEXT NOT NULL,
    backing_basis       TEXT NOT NULL CHECK (backing_basis IN ('par', 'nav', 'quantity')),
    redemption_basis    TEXT NOT NULL CHECK (redemption_basis IN ('par', 'nav', 'in_kind', 'none')),
    mint_evidence       TEXT NOT NULL CHECK (mint_evidence IN ('fiat_posting', 'subscription', 'custody_attestation', 'in_kind_deposit')),
    income_allowed      BOOLEAN NOT NULL DEFAULT false,
    decimals            INTEGER NOT NULL CHECK (decimals BETWEEN 0 AND 18),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (env_id, asset_type)
);

CREATE TABLE IF NOT EXISTS node.assets (
    asset_id        BIGINT NOT NULL,
    env_id          UUID NOT NULL,
    code            TEXT NOT NULL,
    currency        TEXT NOT NULL CHECK (char_length(currency) >= 3 AND currency = upper(currency)),
    par             BIGINT NOT NULL CHECK (par > 0),
    fee_cap_bps     INTEGER NOT NULL CHECK (fee_cap_bps >= 0 AND fee_cap_bps < 10000),
    issuer_authority BIGINT NOT NULL,
    reserve_authority BIGINT NOT NULL,
    asset_type      TEXT NOT NULL,
    backing_basis   TEXT NOT NULL CHECK (backing_basis IN ('par', 'nav', 'quantity')),
    redemption_basis TEXT NOT NULL CHECK (redemption_basis IN ('par', 'nav', 'in_kind', 'none')),
    mint_evidence   TEXT NOT NULL CHECK (mint_evidence IN ('fiat_posting', 'subscription', 'custody_attestation', 'in_kind_deposit')),
    income_allowed  BOOLEAN NOT NULL DEFAULT false,
    decimals        INTEGER NOT NULL DEFAULT 0 CHECK (decimals BETWEEN 0 AND 18),
    status          TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'active', 'suspended', 'retired')),
    rule_version    BIGINT NOT NULL DEFAULT 1,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (env_id, asset_id),
    UNIQUE (env_id, code)
);
CREATE INDEX IF NOT EXISTS idx_node_assets_env ON node.assets (env_id);

CREATE TABLE IF NOT EXISTS node.accounts (
    account_id      BIGINT NOT NULL,
    env_id          UUID NOT NULL,
    entity_id       BIGINT NOT NULL,
    residency       BIGINT NOT NULL,
    evidence        BIGINT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'active', 'frozen', 'denied', 'closed')),
    reason          BIGINT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (env_id, account_id),
    UNIQUE (env_id, entity_id)
);
CREATE INDEX IF NOT EXISTS idx_node_accounts_env ON node.accounts (env_id);

CREATE TABLE IF NOT EXISTS node.balances (
    env_id          UUID NOT NULL,
    asset_id        BIGINT NOT NULL,
    account_id      BIGINT NOT NULL,
    units           BIGINT NOT NULL DEFAULT 0 CHECK (units >= 0),
    updated_height  BIGINT NOT NULL DEFAULT 0,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (env_id, asset_id, account_id)
);
CREATE INDEX IF NOT EXISTS idx_node_balances_account ON node.balances (env_id, account_id);

CREATE TABLE IF NOT EXISTS node.blocks (
    env_id          UUID NOT NULL,
    height          BIGINT NOT NULL CHECK (height >= 0),
    parent_id       BYTEA NOT NULL CHECK (octet_length(parent_id) = 32),
    block_id        BYTEA NOT NULL CHECK (octet_length(block_id) = 32),
    state_root      BYTEA NOT NULL CHECK (octet_length(state_root) = 32),
    epoch           BIGINT NOT NULL CHECK (epoch > 0),
    round           BIGINT NOT NULL CHECK (round >= 0),
    certificate     JSONB NOT NULL,
    committed_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (env_id, height),
    UNIQUE (env_id, block_id)
);

CREATE TABLE IF NOT EXISTS node.state_snapshots (
    env_id          UUID NOT NULL,
    height          BIGINT NOT NULL CHECK (height > 0),
    state_root      BYTEA NOT NULL CHECK (octet_length(state_root) = 32),
    block_id        BYTEA NOT NULL CHECK (octet_length(block_id) = 32),
    snapshot        BYTEA NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (env_id, height)
);

CREATE TABLE IF NOT EXISTS node.operations (
    env_id          UUID NOT NULL,
    operation_id    UUID NOT NULL,
    idempotency_key TEXT NOT NULL,
    payload_digest  BYTEA NOT NULL CHECK (octet_length(payload_digest) = 32),
    kind            TEXT NOT NULL,
    asset_id        BIGINT NOT NULL,
    actor_id        BIGINT NOT NULL,
    sequence        BIGINT NOT NULL,
    outcome         TEXT NOT NULL DEFAULT 'pending' CHECK (outcome IN ('pending', 'committed', 'rejected')),
    block_height    BIGINT,
    error_code      TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (env_id, operation_id),
    UNIQUE (env_id, kind, actor_id, sequence)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_node_operations_idempotency
    ON node.operations (env_id, idempotency_key);
CREATE INDEX IF NOT EXISTS idx_node_operations_actor ON node.operations (env_id, actor_id);

CREATE TABLE IF NOT EXISTS node.reserve_snapshots (
    env_id          UUID NOT NULL,
    asset_id        BIGINT NOT NULL,
    version         BIGINT NOT NULL CHECK (version > 0),
    through_height  BIGINT NOT NULL,
    eligible_value  BIGINT NOT NULL CHECK (eligible_value >= 0),
    evidence        BIGINT NOT NULL,
    created_height  BIGINT NOT NULL,
    PRIMARY KEY (env_id, asset_id, version)
);

CREATE TABLE IF NOT EXISTS node.claims (
    env_id          UUID NOT NULL,
    asset_id        BIGINT NOT NULL,
    claim_id        BIGINT NOT NULL,
    holder_id       BIGINT NOT NULL,
    gross_units     BIGINT NOT NULL CHECK (gross_units > 0),
    fee_units       BIGINT NOT NULL CHECK (fee_units >= 0),
    payout_ref      BIGINT NOT NULL,
    deadline        BIGINT NOT NULL,
    settlement_ref  BIGINT,
    created_height  BIGINT NOT NULL,
    PRIMARY KEY (env_id, asset_id, claim_id)
);

CREATE TABLE IF NOT EXISTS node.day_closes (
    env_id          UUID NOT NULL,
    asset_id        BIGINT NOT NULL,
    ordinal         BIGINT NOT NULL CHECK (ordinal > 0),
    cutoff          BIGINT NOT NULL CHECK (cutoff > 0),
    height          BIGINT NOT NULL CHECK (height > 0),
    supply          BIGINT NOT NULL CHECK (supply >= 0),
    reserved        BIGINT NOT NULL CHECK (reserved >= 0),
    PRIMARY KEY (env_id, asset_id, ordinal)
);

CREATE TABLE IF NOT EXISTS node.validator_set (
    env_id          UUID NOT NULL,
    epoch           BIGINT NOT NULL CHECK (epoch > 0),
    validator_id    BIGINT NOT NULL CHECK (validator_id > 0),
    public_key      BYTEA NOT NULL,
    weight          BIGINT NOT NULL CHECK (weight > 0),
    active          BOOLEAN NOT NULL DEFAULT true,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (env_id, epoch, validator_id)
);

CREATE TABLE IF NOT EXISTS node.vote_intents (
    env_id          UUID NOT NULL,
    chain_id        BIGINT NOT NULL CHECK (chain_id > 0),
    validator_id    BIGINT NOT NULL CHECK (validator_id > 0),
    height          BIGINT NOT NULL CHECK (height > 0),
    round           BIGINT NOT NULL CHECK (round >= 0),
    precommit       BOOLEAN NOT NULL,
    epoch           BIGINT NOT NULL CHECK (epoch > 0),
    block_id        BYTEA NOT NULL CHECK (octet_length(block_id) = 32),
    PRIMARY KEY (env_id, chain_id, validator_id, height, round, precommit)
);

ALTER TABLE node.asset_types ENABLE ROW LEVEL SECURITY;
ALTER TABLE node.asset_types FORCE ROW LEVEL SECURITY;
CREATE POLICY node_asset_types_tenant ON node.asset_types
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE node.assets ENABLE ROW LEVEL SECURITY;
ALTER TABLE node.assets FORCE ROW LEVEL SECURITY;
CREATE POLICY node_assets_tenant ON node.assets
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE node.accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE node.accounts FORCE ROW LEVEL SECURITY;
CREATE POLICY node_accounts_tenant ON node.accounts
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE node.balances ENABLE ROW LEVEL SECURITY;
ALTER TABLE node.balances FORCE ROW LEVEL SECURITY;
CREATE POLICY node_balances_tenant ON node.balances
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE node.blocks ENABLE ROW LEVEL SECURITY;
ALTER TABLE node.blocks FORCE ROW LEVEL SECURITY;
CREATE POLICY node_blocks_tenant ON node.blocks
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE node.state_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE node.state_snapshots FORCE ROW LEVEL SECURITY;
CREATE POLICY node_state_snapshots_tenant ON node.state_snapshots
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE node.operations ENABLE ROW LEVEL SECURITY;
ALTER TABLE node.operations FORCE ROW LEVEL SECURITY;
CREATE POLICY node_operations_tenant ON node.operations
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE node.reserve_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE node.reserve_snapshots FORCE ROW LEVEL SECURITY;
CREATE POLICY node_snapshots_tenant ON node.reserve_snapshots
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE node.claims ENABLE ROW LEVEL SECURITY;
ALTER TABLE node.claims FORCE ROW LEVEL SECURITY;
CREATE POLICY node_claims_tenant ON node.claims
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE node.day_closes ENABLE ROW LEVEL SECURITY;
ALTER TABLE node.day_closes FORCE ROW LEVEL SECURITY;
CREATE POLICY node_day_closes_tenant ON node.day_closes
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE node.validator_set ENABLE ROW LEVEL SECURITY;
ALTER TABLE node.validator_set FORCE ROW LEVEL SECURITY;
CREATE POLICY node_validator_set_tenant ON node.validator_set
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE node.vote_intents ENABLE ROW LEVEL SECURITY;
ALTER TABLE node.vote_intents FORCE ROW LEVEL SECURITY;
CREATE POLICY node_vote_intents_tenant ON node.vote_intents
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

CREATE TABLE IF NOT EXISTS node.outbox (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id              UUID NOT NULL,
    event_type          TEXT NOT NULL,
    stream_family       TEXT NOT NULL,
    payload             JSONB NOT NULL,
    publisher_id_token  TEXT,
    publisher_subject   TEXT,
    relayed             BOOLEAN NOT NULL DEFAULT false,
    relayed_at          TIMESTAMPTZ,
    relay_attempts      INTEGER NOT NULL DEFAULT 0,
    next_retry_at       TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_node_outbox_unrelayed
    ON node.outbox (created_at) WHERE relayed = false;
ALTER TABLE node.outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE node.outbox FORCE ROW LEVEL SECURITY;
CREATE POLICY node_outbox_select ON node.outbox FOR SELECT
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
CREATE POLICY node_outbox_insert ON node.outbox FOR INSERT
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
CREATE POLICY node_outbox_update ON node.outbox FOR UPDATE
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

CREATE OR REPLACE FUNCTION node.node_notify_outbox() RETURNS TRIGGER
LANGUAGE plpgsql AS $fn$
BEGIN
    PERFORM pg_notify('node_outbox_changed', '');
    RETURN NEW;
END;
$fn$;
DROP TRIGGER IF EXISTS node_outbox_notify ON node.outbox;
CREATE TRIGGER node_outbox_notify AFTER INSERT ON node.outbox
    FOR EACH ROW EXECUTE FUNCTION node.node_notify_outbox();

CREATE TABLE IF NOT EXISTS node.audit_journal (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    action          TEXT NOT NULL,
    target_resource_type TEXT,
    target_resource_id    TEXT,
    actor_user_id   TEXT,
    actor_subject_type TEXT,
    severity        TEXT NOT NULL DEFAULT 'info',
    correlation_id  TEXT,
    before_state    JSONB,
    after_state     JSONB,
    details         JSONB,
    pushed          BOOLEAN NOT NULL DEFAULT false,
    pushed_at       TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_node_audit_journal_unpushed
    ON node.audit_journal (created_at) WHERE pushed = false;
ALTER TABLE node.audit_journal ENABLE ROW LEVEL SECURITY;
ALTER TABLE node.audit_journal FORCE ROW LEVEL SECURITY;
CREATE POLICY node_audit_journal_dml ON node.audit_journal
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'chain8_node_service') THEN
        ALTER ROLE chain8_node_service SET search_path = node, public;
        GRANT USAGE ON SCHEMA node TO chain8_node_service;
        GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA node TO chain8_node_service;
        GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA node TO chain8_node_service;
    END IF;
END $$;
