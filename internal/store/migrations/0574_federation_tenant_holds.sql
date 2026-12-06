-- SPDX-License-Identifier: BUSL-1.1

-- C0428: a peer event this cluster cannot open (its tenant seals its events at
-- the source) used to stop that peer's import for every tenant. The import now
-- holds that one tenant and carries on. The holds live beside the peer cursor
-- they qualify, so a backup always restores the two together: a JSON object
-- keyed by source tenant, each value naming the source sequence that tenant's
-- import resumes from, why it is held and since when. Existing peers start
-- with no holds.
ALTER TABLE federation_peer_checkpoints
    ADD COLUMN IF NOT EXISTS tenant_holds jsonb NOT NULL DEFAULT '{}'::jsonb;
