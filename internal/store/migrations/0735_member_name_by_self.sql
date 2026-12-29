-- A member who entered their own name or address is marked, so that whoever reads the name beside an ID knows who
-- chose it. Projected from who made tenant.member.upserted. Empty means no.
ALTER TABLE tenant_members ADD COLUMN IF NOT EXISTS name_by_self boolean;
