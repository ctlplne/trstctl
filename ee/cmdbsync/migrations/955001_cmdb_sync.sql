-- SPDX-License-Identifier: LicenseRef-trstctl-EE
-- Keeping ServiceNow's configuration database up to date: the configured
-- instances, their write credentials and one row for each configuration item.

CREATE TABLE cmdb_sync_instances (
    tenant_id        uuid        NOT NULL,
    instance_id      uuid        NOT NULL,
    name             text        NOT NULL,
    settings         jsonb       NOT NULL,
    state            text        NOT NULL DEFAULT 'draft' CHECK (state IN ('draft', 'enabled', 'off')),
    enabled_by       text        NOT NULL DEFAULT '',
    enabled_at       timestamptz,
    disabled_at      timestamptz,
    previewed_digest text        NOT NULL DEFAULT '',
    paused_until     timestamptz,
    last_error       text        NOT NULL DEFAULT '',
    backoff_step     integer     NOT NULL DEFAULT 0,
    last_success_at  timestamptz,
    checked_at       timestamptz,
    check_cursor     text        NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL,
    event_sequence   bigint      NOT NULL,
    PRIMARY KEY (tenant_id, instance_id)
);
CREATE UNIQUE INDEX cmdb_sync_instances_name ON cmdb_sync_instances (tenant_id, lower(name));

-- The sealed write credential. It is not projected from events: no secret is
-- ever in one.
CREATE TABLE cmdb_sync_credentials (
    tenant_id   uuid  NOT NULL,
    instance_id uuid  NOT NULL,
    sealed      bytea NOT NULL,
    PRIMARY KEY (tenant_id, instance_id)
);

CREATE TABLE cmdb_sync_items (
    tenant_id      uuid        NOT NULL,
    instance_id    uuid        NOT NULL,
    item_id        uuid        NOT NULL,
    certificate_id uuid        NOT NULL,
    -- The record as JSON text: erasing a person replaces a record that names them.
    record         text        NOT NULL,
    status         text        NOT NULL CHECK (status IN ('synced', 'conflict', 'duplicate', 'failed', 'missing')),
    digest         text        NOT NULL DEFAULT '',
    sys_id         text        NOT NULL DEFAULT '',
    retry_at       timestamptz,
    updated_at     timestamptz NOT NULL,
    event_sequence bigint      NOT NULL,
    PRIMARY KEY (tenant_id, instance_id, item_id)
);
CREATE INDEX cmdb_sync_items_status ON cmdb_sync_items (tenant_id, instance_id, status, item_id);

ALTER TABLE cmdb_sync_instances ENABLE ROW LEVEL SECURITY;
ALTER TABLE cmdb_sync_instances FORCE ROW LEVEL SECURITY;
CREATE POLICY cmdb_sync_instances_tenant ON cmdb_sync_instances
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
ALTER TABLE cmdb_sync_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE cmdb_sync_credentials FORCE ROW LEVEL SECURITY;
CREATE POLICY cmdb_sync_credentials_tenant ON cmdb_sync_credentials
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
ALTER TABLE cmdb_sync_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE cmdb_sync_items FORCE ROW LEVEL SECURITY;
CREATE POLICY cmdb_sync_items_tenant ON cmdb_sync_items
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE ON cmdb_sync_instances, cmdb_sync_credentials, cmdb_sync_items TO trstctl_app;
