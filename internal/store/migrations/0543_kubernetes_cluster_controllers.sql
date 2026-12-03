-- A Kubernetes cluster is reported by exactly one controller agent, and one
-- agent controls exactly one cluster. The binding is trust-on-first-use, is
-- written only by the kubernetes.controller.posture_reported projection, and
-- moves to a new agent only after the bound agent is offboarded. Without it,
-- any enrolled agent in a tenant could report for any cluster.

CREATE TABLE kubernetes_cluster_controllers (
    tenant_id           uuid NOT NULL,
    cluster_id          text NOT NULL CHECK (cluster_id ~ '^sha256:[0-9a-f]{64}$'),
    agent_id            text NOT NULL,
    bound_at            timestamptz NOT NULL,
    last_event_sequence bigint NOT NULL DEFAULT 0 CHECK (last_event_sequence >= 0),
    PRIMARY KEY (tenant_id, cluster_id),
    UNIQUE (tenant_id, agent_id)
);

-- Backfill from existing posture rows where unambiguous: one controller agent
-- reported the cluster and that agent reported only that cluster. Ambiguous
-- clusters stay unbound, so the next authenticated report binds them. This runs
-- before row security is forced so the migration role can write the rows.
INSERT INTO kubernetes_cluster_controllers (tenant_id, cluster_id, agent_id, bound_at, last_event_sequence)
SELECT p.tenant_id, p.cluster_id, min(p.controller_id::text), max(p.reported_at), max(p.event_sequence)
  FROM kubernetes_controller_posture p
 GROUP BY p.tenant_id, p.cluster_id
HAVING count(DISTINCT p.controller_id) = 1
   AND NOT EXISTS (
       SELECT 1 FROM kubernetes_controller_posture o
        WHERE o.tenant_id = p.tenant_id
          AND o.controller_id = min(p.controller_id::text)::uuid
          AND o.cluster_id <> p.cluster_id);

ALTER TABLE kubernetes_cluster_controllers ENABLE ROW LEVEL SECURITY;
ALTER TABLE kubernetes_cluster_controllers FORCE ROW LEVEL SECURITY;
CREATE POLICY kubernetes_cluster_controllers_isolation ON kubernetes_cluster_controllers
    USING (tenant_id = current_setting('trstctl.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('trstctl.tenant_id', true)::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON kubernetes_cluster_controllers TO trstctl_app;
