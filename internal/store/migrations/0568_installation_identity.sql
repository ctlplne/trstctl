-- C0432 (owner decision 2026-12-05): the installation's own identity for offline licensing.
--
-- install_id is a random value minted at the control plane's first start. A license names installation IDs, so a
-- license file copied to another installation matches nothing there. clock_floor is the latest time this
-- installation has recorded seeing; the license clock never reads earlier, so setting the system clock back does
-- not revive an expired license.
--
-- One deployment-wide row, not tenant data: it carries no tenant_id, is not projected from the event log and is
-- never removed by a tenant's offboarding. A PostgreSQL backup carries it, so a restored installation keeps its
-- ID and its license.
CREATE TABLE IF NOT EXISTS installation_identity (
    singleton   boolean     PRIMARY KEY DEFAULT true CHECK (singleton),
    install_id  text        NOT NULL CHECK (install_id ~ '^tci-[0-9a-f]{32}$'),
    created_at  timestamptz NOT NULL DEFAULT now(),
    clock_floor timestamptz NOT NULL DEFAULT now()
);

-- The application role mints the row once and afterwards only raises clock_floor; it never deletes it.
GRANT SELECT, INSERT, UPDATE ON installation_identity TO trstctl_app;
