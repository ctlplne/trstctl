// The statuses that make an operation need somebody, or mean it is under way.
// The server's attention lists use the same two sets (internal/store/attention.go);
// a Go test keeps them equal.
export const failureStatuses = ["failed", "verify_failed", "rollback_refused", "rollback_failed", "dry_run_blocked"];
export const activeStatuses = ["queued", "running", "rollback_queued", "dry_run_queued"];
