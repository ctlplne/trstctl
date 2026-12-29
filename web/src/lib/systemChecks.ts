import type { MessageKey } from "@/i18n/messages";

// The words for each check of the readiness answer. The server holds the same
// sentences for the API and the command line, and a test compares the two.
export const systemChecks: Record<string, { titleKey: MessageKey; stopsKey: MessageKey; adviceKey: MessageKey }> = {
  db: { titleKey: "admin.check.Db.title", stopsKey: "admin.check.Db.stops", adviceKey: "admin.check.Db.advice" },
  nats: { titleKey: "admin.check.Nats.title", stopsKey: "admin.check.Nats.stops", adviceKey: "admin.check.Nats.advice" },
  projection: { titleKey: "admin.check.Projection.title", stopsKey: "admin.check.Projection.stops", adviceKey: "admin.check.Projection.advice" },
  signer: { titleKey: "admin.check.Signer.title", stopsKey: "admin.check.Signer.stops", adviceKey: "admin.check.Signer.advice" },
  federation_import: {
    titleKey: "admin.check.FederationImport.title",
    stopsKey: "admin.check.FederationImport.stops",
    adviceKey: "admin.check.FederationImport.advice",
  },
  audit_read: { titleKey: "admin.check.AuditRead.title", stopsKey: "admin.check.AuditRead.stops", adviceKey: "admin.check.AuditRead.advice" },
  ssh_krl: { titleKey: "admin.check.SshKrl.title", stopsKey: "admin.check.SshKrl.stops", adviceKey: "admin.check.SshKrl.advice" },
  organizations: { titleKey: "admin.check.Organizations.title", stopsKey: "admin.check.Organizations.stops", adviceKey: "admin.check.Organizations.advice" },
  event_key_custody: {
    titleKey: "admin.check.EventKeyCustody.title",
    stopsKey: "admin.check.EventKeyCustody.stops",
    adviceKey: "admin.check.EventKeyCustody.advice",
  },
  application_secret_reconciliation: {
    titleKey: "admin.check.ApplicationSecretReconciliation.title",
    stopsKey: "admin.check.ApplicationSecretReconciliation.stops",
    adviceKey: "admin.check.ApplicationSecretReconciliation.advice",
  },
  secret_sync_recovery_authority: {
    titleKey: "admin.check.SecretSyncRecoveryAuthority.title",
    stopsKey: "admin.check.SecretSyncRecoveryAuthority.stops",
    adviceKey: "admin.check.SecretSyncRecoveryAuthority.advice",
  },
  managed_key_providers: {
    titleKey: "admin.check.ManagedKeyProviders.title",
    stopsKey: "admin.check.ManagedKeyProviders.stops",
    adviceKey: "admin.check.ManagedKeyProviders.advice",
  },
  approval_authority: {
    titleKey: "admin.check.ApprovalAuthority.title",
    stopsKey: "admin.check.ApprovalAuthority.stops",
    adviceKey: "admin.check.ApprovalAuthority.advice",
  },
};
