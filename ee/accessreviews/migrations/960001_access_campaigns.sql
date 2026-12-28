-- SPDX-License-Identifier: LicenseRef-trstctl-EE
-- Access reviews that come back on a schedule. Every table is projected from the
-- access_campaign.* events and can be rebuilt from them.
CREATE TABLE IF NOT EXISTS access_campaigns (
    tenant_id uuid NOT NULL, campaign_id uuid NOT NULL, definition text NOT NULL, name text NOT NULL,
    requested_by text NOT NULL, escalate_to text NOT NULL, next_start timestamptz, stopped_at timestamptz,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, campaign_id)
);
CREATE TABLE IF NOT EXISTS access_campaign_rounds (
    tenant_id uuid NOT NULL, round_id uuid NOT NULL, campaign_id uuid NOT NULL, number integer NOT NULL,
    previous_round text NOT NULL DEFAULT '', state text NOT NULL CHECK (state IN ('collecting', 'open', 'closed')),
    started_at timestamptz NOT NULL, ends_at timestamptz NOT NULL, reminded_at timestamptz,
    escalated_at timestamptz, closed_at timestamptz, closed_by text NOT NULL DEFAULT '',
    -- Lists that may name a person are JSON arrays in text, so that erasing a
    -- person reaches them.
    problems text NOT NULL DEFAULT '[]', notices text[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (tenant_id, round_id),
    UNIQUE (tenant_id, campaign_id, number)
);
CREATE TABLE IF NOT EXISTS access_campaign_items (
    tenant_id uuid NOT NULL, round_id uuid NOT NULL, item_id uuid NOT NULL, access_ref text NOT NULL,
    kind text NOT NULL, holder text NOT NULL, concerned text NOT NULL, display_name text NOT NULL,
    resource text NOT NULL, entitlement text NOT NULL, risk text NOT NULL, facts text NOT NULL,
    last_used_at timestamptz, since timestamptz, owner_record text NOT NULL, change text NOT NULL,
    previous_decision text NOT NULL, reviewer text NOT NULL, reviewer_rule text NOT NULL,
    assigned_sequence bigint NOT NULL,
    decision text NOT NULL DEFAULT '', decided_by text NOT NULL DEFAULT '', on_behalf_of text NOT NULL DEFAULT '',
    decided_at timestamptz, reason text NOT NULL DEFAULT '', by_default boolean NOT NULL DEFAULT false,
    withdrawal text NOT NULL DEFAULT '' CHECK (withdrawal IN ('', 'due', 'open', 'proven')),
    withdrawal_detail text NOT NULL DEFAULT '', carried_by text NOT NULL DEFAULT '', checked_at timestamptz,
    exception_id text NOT NULL DEFAULT '', event_sequence bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, round_id, item_id)
);
CREATE INDEX IF NOT EXISTS access_campaign_items_reviewer ON access_campaign_items (tenant_id, reviewer) WHERE decision = '';
CREATE INDEX IF NOT EXISTS access_campaign_items_withdrawal ON access_campaign_items (tenant_id, withdrawal) WHERE withdrawal IN ('due', 'open');
CREATE TABLE IF NOT EXISTS access_campaign_delegations (
    tenant_id uuid NOT NULL, delegation_id uuid NOT NULL, reviewer text NOT NULL, delegate text NOT NULL,
    from_at timestamptz NOT NULL, until_at timestamptz NOT NULL, reason text NOT NULL, created_by text NOT NULL,
    ended_at timestamptz,
    PRIMARY KEY (tenant_id, delegation_id)
);
CREATE TABLE IF NOT EXISTS access_campaign_exceptions (
    tenant_id uuid NOT NULL, exception_id uuid NOT NULL, campaign_id uuid NOT NULL, round_id uuid NOT NULL,
    item_id uuid NOT NULL, access_ref text NOT NULL, display_name text NOT NULL, accountable text NOT NULL,
    reason text NOT NULL, control text NOT NULL, granted_by text NOT NULL, granted_at timestamptz NOT NULL,
    ends_at timestamptz NOT NULL, asked_at timestamptz, ended_at timestamptz, end_reason text NOT NULL DEFAULT '',
    event_sequence bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, exception_id)
);
DO $$
DECLARE name text;
BEGIN
    FOREACH name IN ARRAY ARRAY['access_campaigns', 'access_campaign_rounds', 'access_campaign_items',
        'access_campaign_delegations', 'access_campaign_exceptions'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', name);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', name);
        EXECUTE format('DROP POLICY IF EXISTS %I ON %I', name || '_isolation', name);
        EXECUTE format('CREATE POLICY %I ON %I USING (tenant_id = current_setting(''trstctl.tenant_id'', true)::uuid) '
            'WITH CHECK (tenant_id = current_setting(''trstctl.tenant_id'', true)::uuid)', name || '_isolation', name);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO trstctl_app', name);
    END LOOP;
END $$;
