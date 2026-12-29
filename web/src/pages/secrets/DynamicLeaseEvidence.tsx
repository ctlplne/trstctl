import { ErrorState } from "@/components/StatePrimitives";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import type { DynamicLease } from "@/lib/api";
import { DynamicLeaseMetadata, RevealPanel, hasRemovalReceipt, nativeExpiryKind } from "./SecretsPageParts";

// sshLeaseCredential reads an SSH certificate lease's credential (A239-L11).
// Its private key and its certificate are saved as two files beside each
// other, so each gets a reveal of its own rather than one JSON blob.
function sshLeaseCredential(value: string): { privateKey: string; certificate: string; principals: string[] } | null {
  try {
    const parsed = JSON.parse(value) as { private_key?: unknown; certificate?: unknown; principals?: unknown };
    if (typeof parsed.private_key !== "string" || typeof parsed.certificate !== "string" || !parsed.certificate.includes("-cert-v01@openssh.com")) {
      return null;
    }
    const principals = Array.isArray(parsed.principals) ? parsed.principals.filter((p): p is string => typeof p === "string") : [];
    return { privateKey: parsed.private_key, certificate: parsed.certificate, principals };
  } catch {
    return null;
  }
}

export function DynamicLeaseEvidence({
  lease,
  active,
  error,
  refresh,
  credential,
  dismiss,
}: {
  lease: DynamicLease;
  active: boolean;
  error: string | null;
  refresh: () => void;
  credential: { leaseID: string; value: string } | null;
  dismiss: () => void;
}) {
  const { t, formatNumber } = useTranslation();
  const ssh = credential ? sshLeaseCredential(credential.value) : null;
  const complete = hasRemovalReceipt(lease);
  // Whose own expiry the lease can wait for (OD-5): an AWS session, or an
  // OAuth or GitHub App token.
  const kind = nativeExpiryKind(lease);
  const awsSession = kind === "aws_session";
  const token = kind === "oauth_token" || kind === "github_app_token";
  // Compare the control plane's two recorded instants. The client may lose
  // access before the worker records confirmation. Never infer a live session
  // from this delay or conflate a native token expiry with provider removal.
  const confirmed = !error && complete && !awsSession && !token;
  const deadline = Date.parse(lease.expires_at);
  const delay = confirmed && new Date(deadline).getUTCFullYear() > 1 ? Date.parse(lease.revocation_completed_at ?? "") - deadline : NaN;
  const completed = (): MessageKey => {
    switch (lease.revocation_method) {
      case "deny_policy":
        return "secrets.dynamic.awsDenied";
      case "token_revoked":
        return "secrets.dynamic.tokenRevoked";
      case "native_expiry":
        return awsSession ? "secrets.dynamic.awsExpired" : "secrets.dynamic.tokenExpired";
      default:
        return awsSession ? "secrets.dynamic.awsExpired" : "secrets.dynamic.providerRemoved";
    }
  };
  const pending: MessageKey = awsSession
    ? "secrets.dynamic.awsPendingExpiry"
    : token
      ? "secrets.dynamic.tokenPendingExpiry"
      : "secrets.dynamic.providerRevokePending";
  const status = error
    ? t("secrets.dynamic.statusUnavailable")
    : lease.state === "pending"
      ? t("secrets.history.pending")
      : lease.state === "failed"
        ? t("secrets.history.failed")
        : complete
          ? t(completed())
          : lease.revocation_status === "failed"
            ? t("secrets.dynamic.providerRevokeFailed")
            : lease.revocation_status === "pending"
              ? t(pending)
              : active
                ? t("secrets.dynamic.issuedTitle")
                : t("secrets.dynamic.providerRemovalUnconfirmed");
  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div role="status">
          <h3 className="font-semibold">{status}</h3>
          {!error && !token && lease.state !== "pending" && lease.state !== "failed" ? (
            <p className="mt-1 text-sm text-muted-foreground">
              {t(
                awsSession
                  ? lease.role_chaining
                    ? "secrets.dynamic.awsChainingRevocationTiming"
                    : "secrets.dynamic.awsRevocationTiming"
                  : confirmed
                    ? "secrets.dynamic.checkRemoval"
                    : lease.state === "revoked"
                      ? "secrets.dynamic.checkSessions"
                      : "secrets.dynamic.revocationTiming",
              )}
            </p>
          ) : null}
          {delay > 0 && (
            <p className="mt-1 text-sm text-status-warning">
              {t("secrets.dynamic.confirmedLate", {
                interval: formatNumber(delay / 1000, undefined, { style: "unit", unit: "second", unitDisplay: "long", maximumFractionDigits: 3 }),
              })}
            </p>
          )}
        </div>
        <Button type="button" variant="outline" onClick={refresh}>
          {t("secrets.dynamic.refreshStatus")}
        </Button>
      </div>
      {error ? <ErrorState title={t("secrets.dynamic.statusUnavailable")}>{error}</ErrorState> : null}
      <DynamicLeaseMetadata lease={lease} />
      {credential && active && credential.leaseID === lease.id ? (
        ssh ? (
          <>
            <RevealPanel title={t("secrets.dynamic.sshKeyTitle", { id: credential.leaseID })} onDismiss={dismiss} value={ssh.privateKey}>
              {t("secrets.dynamic.sshKeyHelp")}
            </RevealPanel>
            <RevealPanel title={t("secrets.dynamic.sshCertificateTitle")} onDismiss={dismiss} value={ssh.certificate}>
              {t("secrets.dynamic.sshCertificateHelp", { principals: ssh.principals.join(", ") })}
            </RevealPanel>
          </>
        ) : (
          <RevealPanel title={t("secrets.dynamic.credentialTitle", { id: credential.leaseID })} onDismiss={dismiss} value={credential.value}>
            {t("secrets.dynamic.credentialHelp")}
          </RevealPanel>
        )
      ) : null}
    </div>
  );
}
