import type { Certificate, Identity } from "@/lib/api";
import type { MessageKey } from "@/i18n/messages";
import { replaceFoundCertificateHref } from "@/lib/foundCertificate";

// One way to write a subject in the certificate list: the name, without "CN=". The detail
// view keeps the full subject.
export function subjectName(subject: string): string {
  const match = /(?:^|[,/]\s*)CN=([^,/]+)/i.exec(subject);
  return match ? match[1].trim() : subject;
}

// Display only: never use this fallback to match an identity or authorize a
// renewal. SPIFFE certificates legitimately have an empty X.509 subject.
export function certificateDisplayName(certificate: Pick<Certificate, "id" | "subject" | "sans">): string {
  const subject = certificate.subject.trim();
  if (subject) return subject;
  const sans = certificate.sans?.map((value) => value.trim()).filter(Boolean) ?? [];
  return sans.find((value) => value.startsWith("spiffe://")) ?? sans[0] ?? certificate.id;
}

export function certificateDeadline(value: string | undefined, now: number, t: (key: MessageKey, values?: Record<string, string>) => string): string {
  const expiry = value ? Date.parse(value) : NaN;
  if (!Number.isFinite(expiry)) return t("certificateCockpit.deadline.unknown");
  const remaining = expiry - now;
  const day = 86_400_000;
  if (remaining <= 0) {
    if (remaining > -day) return t("certificateCockpit.deadline.expiredNow");
    const days = Math.floor(-remaining / day);
    return t(days === 1 ? "certificateCockpit.deadline.expiredOne" : "certificateCockpit.deadline.expiredMany", { count: String(days) });
  }
  if (remaining < 60_000) return t("certificateCockpit.deadline.underMinute");
  if (remaining < 3_600_000) return t("certificateCockpit.deadline.minutes", { count: String(Math.ceil(remaining / 60_000)) });
  if (remaining < day)
    return t("certificateCockpit.deadline.hours", {
      count: String(Math.floor(remaining / 3_600_000)),
      minutes: String(Math.floor((remaining % 3_600_000) / 60_000)),
    });
  const days = Math.ceil(remaining / day);
  return t(days === 1 ? "certificateCockpit.deadline.one" : "certificateCockpit.deadline.many", { count: String(days) });
}

export function certificateReplacementPath(certificate: Pick<Certificate, "id" | "source">): string {
  return certificate.source?.startsWith("attested:") ? "/workloads?workflow=attested" : replaceFoundCertificateHref(certificate);
}

/** Only the server's retained issuance/delivery evidence can select a managing
 * identity. A shared certificate requires explicit operator selection. */
export function certificateIdentity(certificate: Certificate, identities: readonly Identity[]): Identity | undefined {
  if (certificate.identity_ids?.length !== 1) return undefined;
  return identities.find((identity) => identity.id === certificate.identity_ids![0] && identity.kind === "x509_certificate");
}

export function certificateIdentityPath(certificate: Certificate): string {
  return certificate.identity_ids?.length === 1 ? `/identities?identity=${encodeURIComponent(certificate.identity_ids[0]!)}` : "/identities";
}

/** A serial number in whole bytes, as openssl and a CRL print it. The API leaves out a
 * leading zero, so one in sixteen did not look like the one on the server. */
export function certificateSerial(serial: string): string {
  return serial.length % 2 === 1 && /^[0-9a-f]+$/i.test(serial) ? `0${serial}` : serial;
}

/** Date boundaries change inventory labels without retiring the lifecycle.
 * An expired managed leaf can still need replacement. Never restore an
 * action on a revoked or superseded row, even with conflicting metadata. */
export function certificateLifecycleActive(c: Certificate): boolean {
  if (c.lifecycle_status !== undefined && c.lifecycle_status !== "active") return false;
  return c.status === "active" || ((c.status === "expired" || c.status === "not_yet_valid") && c.lifecycle_status === "active");
}

/** Use the health snapshot clock to update a cached row without fetching
 * every page again. A date alone can never change the recorded lifecycle. */
export function certificateAtSnapshot(c: Certificate, asOf?: string): Certificate {
  if (!asOf || !certificateLifecycleActive(c) || c.status === "expired") return c;
  const at = Date.parse(asOf);
  if (c.not_after && Date.parse(c.not_after) < at) return { ...c, status: "expired", lifecycle_status: "active" };
  if (c.status === "not_yet_valid" && c.not_before && Date.parse(c.not_before) <= at) return { ...c, status: "active" };
  return c;
}

export function certificateCanRenew(certificate: Certificate, identity: Identity | undefined): boolean {
  return (
    certificateLifecycleActive(certificate) &&
    !certificate.source?.startsWith("attested:") &&
    Boolean(identity && ["deployed", "renewal_failed"].includes(identity.status))
  );
}
