-- Allow the tenant-scoped ACME source limiter to discard idle token buckets.
-- The rate_limits RLS policy still confines deletion to the active tenant.
GRANT DELETE ON rate_limits TO trstctl_app;
