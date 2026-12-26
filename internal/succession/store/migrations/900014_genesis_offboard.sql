-- Offboarding a customer erases its genesis anchors like every other row of
-- that customer. Row-level security keeps the delete inside the one tenant.
GRANT DELETE ON pcas_genesis TO trstctl_app;
