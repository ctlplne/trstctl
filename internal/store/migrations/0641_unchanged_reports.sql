-- SPDX-License-Identifier: BUSL-1.1
-- What the newest recorded report of an agent or a Kubernetes controller said, as a
-- digest, and when it was recorded. Agents report every 30 seconds and a controller as
-- often, and each report was a permanent event: 1,000 agents wrote 3 million events a
-- day, about 20 GB of log, nearly all of them saying what the one before had said. A
-- report that says nothing new now updates only the row it is shown from, and is
-- recorded again once a day.
--
-- Both columns are projected from the recorded report, so a rebuild restores them. What
-- an unrecorded report moved (when the agent was last seen, its counters) goes back to
-- the recorded one in a rebuild and is current again after the next report.
--
-- online-safe: nullable columns with no default are added as catalog metadata only,
-- without rewriting or scanning the tables.
ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS heartbeat_digest text,
    ADD COLUMN IF NOT EXISTS heartbeat_recorded_at timestamptz;

ALTER TABLE kubernetes_cluster_controllers
    ADD COLUMN IF NOT EXISTS report_digest text,
    ADD COLUMN IF NOT EXISTS report_recorded_at timestamptz;
