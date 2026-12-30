import { translateNow } from "@/i18n/I18nProvider";
import { daysUntil } from "@/lib/expiry";
import type { ConnectorDelivery } from "@/lib/api";

// A host can install the files and report a failed TLS readback on the
// same attempt. Preserve the raw receipt for audit and retry binding.
// A later, separate probe is not required to surface that failure.
export function connectorReceiptStatus(receipt: Pick<ConnectorDelivery, "destination" | "status" | "reason">): ConnectorDelivery["status"] {
  if (receipt.destination === "connector.deploy" && receipt.reason === "agent_delivered_verification_failed") return "verify_failed";
  return receipt.status;
}

export type StatusTone = "operate" | "observe" | "disclose" | "success" | "warning" | "critical" | "high" | "medium" | "low" | "neutral" | "info";

export type StatusVocabulary =
  | "agent"
  | "certificate"
  | "delivery"
  | "discovery"
  | "expiry"
  | "honesty"
  | "inventory"
  | "lifecycle"
  | "health"
  | "operation"
  | "revocation"
  | "risk";

export type StatusDescriptor = {
  label: string;
  tone: StatusTone;
  order?: number;
};

const issuanceStatus = {
  issuing: {
    get label() {
      return translateNow("identities.issuance.issuing");
    },
    tone: "observe",
    order: 2,
  },
  issuance_failed: {
    get label() {
      return translateNow("identities.issuance.failed");
    },
    tone: "critical",
    order: 2,
  },
  issuance_unconfirmed: {
    get label() {
      return translateNow("identities.issuance.unconfirmed");
    },
    tone: "warning",
    order: 2,
  },
} satisfies Record<string, StatusDescriptor>;

export const lifecycleStatus: Record<string, StatusDescriptor> = {
  ...issuanceStatus,
  requested: {
    get label() {
      return translateNow("source.requested.c6a91ee7f9");
    },
    tone: "observe",
    order: 1,
  },
  approved: {
    get label() {
      return translateNow("source.approved.2687f86ed6");
    },
    tone: "operate",
    order: 2,
  },
  issued: {
    get label() {
      return translateNow("source.issued.c91a3cc769");
    },
    tone: "success",
    order: 3,
  },
  deployed: {
    get label() {
      return translateNow("source.deployed.c1fa83ed9f");
    },
    tone: "success",
    order: 4,
  },
  renewing: {
    get label() {
      return translateNow("source.renewing.7c0bdbad43");
    },
    tone: "warning",
    order: 5,
  },
  revoked: {
    get label() {
      return translateNow("source.revoked.4bb47f186d");
    },
    tone: "critical",
    order: 6,
  },
  retired: {
    get label() {
      return translateNow("source.retired.5b720147b6");
    },
    tone: "neutral",
    order: 7,
  },
  cancelled: {
    get label() {
      return translateNow("lifecycle.status.cancelled");
    },
    tone: "neutral",
    order: 8,
  },
  cancellation_pending: {
    get label() {
      return translateNow("lifecycle.status.cancellationPending");
    },
    tone: "warning",
    order: 8,
  },
  not_delivered: {
    get label() {
      return translateNow("lifecycle.status.notDelivered");
    },
    tone: "warning",
    order: 9,
  },
};

const failedCheck: StatusDescriptor = {
  get label() {
    return translateNow("operations.status.verificationFailed");
  },
  tone: "critical",
  order: 3,
};

/** What the certificate inventory says a certificate is: issued is not
 * delivered, and delivered is not seen in use at an endpoint. */
export const inventoryStatus: Record<string, StatusDescriptor> = {
  verify_failed: failedCheck,
  ...issuanceStatus,
  requested: {
    get label() {
      return translateNow("source.requested.c6a91ee7f9");
    },
    tone: "observe",
    order: 1,
  },
  issued: {
    get label() {
      return translateNow("source.issued.c91a3cc769");
    },
    tone: "operate",
    order: 2,
  },
  delivering: {
    get label() {
      return translateNow("identities.inventory.delivering");
    },
    tone: "observe",
    order: 2,
  },
  delivery_failed: {
    get label() {
      return translateNow("identities.inventory.deliveryFailed");
    },
    tone: "critical",
    order: 0,
  },
  delivered: {
    get label() {
      return translateNow("identities.inventory.delivered");
    },
    tone: "info",
    order: 3,
  },
  served: {
    get label() {
      return translateNow("identities.inventory.served");
    },
    tone: "success",
    order: 4,
  },
  revoked: {
    get label() {
      return translateNow("source.revoked.4bb47f186d");
    },
    tone: "critical",
    order: 5,
  },
  retired: {
    get label() {
      return translateNow("source.retired.5b720147b6");
    },
    tone: "neutral",
    order: 6,
  },
};

/** One operation's normalized state (A245): verified needs consumer evidence. */
export const operationStatus: Record<string, StatusDescriptor> = {
  reviewed: {
    get label() {
      return translateNow("operations.state.reviewed");
    },
    tone: "operate",
    order: 1,
  },
  awaiting_approval: {
    get label() {
      return translateNow("operations.state.awaitingApproval");
    },
    tone: "warning",
    order: 2,
  },
  queued: {
    get label() {
      return translateNow("operations.state.queued");
    },
    tone: "observe",
    order: 3,
  },
  executing: {
    get label() {
      return translateNow("operations.state.executing");
    },
    tone: "operate",
    order: 4,
  },
  delivered: {
    get label() {
      return translateNow("operations.state.delivered");
    },
    tone: "info",
    order: 5,
  },
  verified: {
    get label() {
      return translateNow("operations.state.verified");
    },
    tone: "success",
    order: 6,
  },
  failed: {
    get label() {
      return translateNow("operations.state.failed");
    },
    tone: "critical",
    order: 7,
  },
  uncertain: {
    get label() {
      return translateNow("operations.state.uncertain");
    },
    tone: "high",
    order: 8,
  },
  recovered: {
    get label() {
      return translateNow("operations.state.recovered");
    },
    tone: "neutral",
    order: 9,
  },
};

/** One revocation facet (A245): confirmed needs evidence that facet took hold. */
export const revocationStatus: Record<string, StatusDescriptor> = {
  confirmed: {
    get label() {
      return translateNow("identities.revocation.state.confirmed");
    },
    tone: "success",
    order: 1,
  },
  pending: {
    get label() {
      return translateNow("identities.revocation.state.pending");
    },
    tone: "warning",
    order: 2,
  },
  failed: {
    get label() {
      return translateNow("identities.revocation.state.failed");
    },
    tone: "critical",
    order: 3,
  },
  not_observed: {
    get label() {
      return translateNow("identities.revocation.state.notObserved");
    },
    tone: "neutral",
    order: 4,
  },
};

/** A dashboard tile's state (A246): ok needs the numbers behind it. */
export const healthStatus: Record<string, StatusDescriptor> = {
  ok: {
    get label() {
      return translateNow("operations.dashboard.state.ok");
    },
    tone: "success",
    order: 1,
  },
  warning: {
    get label() {
      return translateNow("operations.dashboard.state.warning");
    },
    tone: "warning",
    order: 2,
  },
  critical: {
    get label() {
      return translateNow("operations.dashboard.state.critical");
    },
    tone: "critical",
    order: 3,
  },
  unknown: {
    get label() {
      return translateNow("operations.dashboard.state.unknown");
    },
    tone: "neutral",
    order: 4,
  },
};

export const certificateStatus: Record<string, StatusDescriptor> = {
  get expired() {
    return expiryBands.expired!;
  },
  get not_yet_valid() {
    return expiryBands.pending!;
  },
  active: {
    get label() {
      return translateNow("source.active.9687961165");
    },
    tone: "success",
    order: 1,
  },
  superseded: {
    get label() {
      return translateNow("source.superseded.444bd9c51d");
    },
    tone: "neutral",
    order: 2,
  },
  revoked: {
    get label() {
      return translateNow("source.revoked.4bb47f186d");
    },
    tone: "critical",
    order: 3,
  },
};

export const riskBands: Record<string, StatusDescriptor> = {
  critical: {
    get label() {
      return translateNow("source.critical.427dd2969b");
    },
    tone: "critical",
    order: 1,
  },
  high: {
    get label() {
      return translateNow("source.high.c4ebc6d4a5");
    },
    tone: "high",
    order: 2,
  },
  medium: {
    get label() {
      return translateNow("source.medium.8e588cd187");
    },
    tone: "medium",
    order: 3,
  },
  low: {
    get label() {
      return translateNow("source.low.f793de205e");
    },
    tone: "low",
    order: 4,
  },
  none: {
    get label() {
      return translateNow("source.none.dc937b5989");
    },
    tone: "neutral",
    order: 5,
  },
};

export const expiryBands: Record<string, StatusDescriptor> = {
  pending: {
    get label() {
      return translateNow("certificateCockpit.expiry.notYetValid");
    },
    tone: "warning",
    order: 0,
  },
  expired: {
    get label() {
      return translateNow("source.expired.424a2551d3");
    },
    tone: "critical",
    order: 1,
  },
  critical: {
    get label() {
      return translateNow("source.7d.critical.b43c284b63");
    },
    tone: "critical",
    order: 2,
  },
  watch: {
    get label() {
      return translateNow("source.7.30d.watch.7ecf4fbde2");
    },
    tone: "warning",
    order: 3,
  },
  planned: {
    get label() {
      return translateNow("source.30.90d.planned.be92bb89d8");
    },
    tone: "info",
    order: 4,
  },
  healthy: {
    get label() {
      return translateNow("source.90d.healthy.af665501c4");
    },
    tone: "success",
    order: 5,
  },
  unknown: {
    get label() {
      return translateNow("source.no.expiry.fe06351db8");
    },
    tone: "neutral",
    order: 6,
  },
};

export const honestyModes: Record<string, StatusDescriptor> = {
  operate: {
    get label() {
      return translateNow("source.operate.58c3939c4c");
    },
    tone: "operate",
    order: 1,
  },
  observe: {
    get label() {
      return translateNow("source.observe.744ea732e2");
    },
    tone: "observe",
    order: 2,
  },
  disclose: {
    get label() {
      return translateNow("source.disclose.5e663b5c89");
    },
    tone: "disclose",
    order: 3,
  },
  real: {
    get label() {
      return translateNow("source.operate.58c3939c4c");
    },
    tone: "operate",
    order: 1,
  },
  disclosure: {
    get label() {
      return translateNow("source.disclose.5e663b5c89");
    },
    tone: "disclose",
    order: 3,
  },
};

export const featureMaturityLabels: Record<string, string> = {
  served: "Served",
  conditional: "Conditional",
  partial: "Partial",
  library: "Library-only",
  roadmap: "Roadmap",
};

export const agentStatus: Record<string, StatusDescriptor> = {
  online: {
    get label() {
      return translateNow("source.online.f6fc84c9f2");
    },
    tone: "success",
    order: 1,
  },
  degraded: {
    get label() {
      return translateNow("source.degraded.3c8cab8b47");
    },
    tone: "warning",
    order: 2,
  },
  offline: {
    get label() {
      return translateNow("source.offline.8e2c7ac508");
    },
    tone: "neutral",
    order: 3,
  },
  offboarded: {
    get label() {
      return translateNow("source.offboarded.1e493e6cf3");
    },
    tone: "neutral",
    order: 4,
  },
};

export const discoveryStatus: Record<string, StatusDescriptor> = {
  unmanaged: {
    get label() {
      return translateNow("discovery.findings.statusUnmanaged");
    },
    tone: "critical",
    order: 1,
  },
  investigating: {
    get label() {
      return translateNow("discovery.findings.statusInvestigating");
    },
    tone: "warning",
    order: 2,
  },
  managed: {
    get label() {
      return translateNow("discovery.findings.statusManaged");
    },
    tone: "success",
    order: 3,
  },
  dismissed: {
    get label() {
      return translateNow("discovery.findings.statusDismissed");
    },
    tone: "neutral",
    order: 4,
  },
};

export const deliveryStatus: Record<string, StatusDescriptor> = {
  closed: {
    get label() {
      return translateNow("notifications.siteClosedBadge");
    },
    tone: "neutral",
  },
  verify_failed: failedCheck,
  evidence_unavailable: {
    get label() {
      return translateNow("certificates.revocation.compromiseCAEvidenceBadge");
    },
    tone: "warning",
    order: 0,
  },
  pending: {
    get label() {
      return translateNow("source.pending.62a2fed3d6");
    },
    tone: "observe",
    order: 1,
  },
  processing: {
    get label() {
      return translateNow("source.processing.0a63dd9aa0");
    },
    tone: "operate",
    order: 2,
  },
  delivered: {
    get label() {
      return translateNow("source.delivered.373e0712c8");
    },
    tone: "success",
    order: 3,
  },
  failed: {
    get label() {
      return translateNow("source.failed.5d28a90f44");
    },
    tone: "critical",
    order: 4,
  },
  // Connector delivery receipt statuses. These labels are the operator-facing
  // half of the served status vocabulary in internal/servedstatus: a status is a
  // claim, so the badge says exactly what the code did. config_validated and
  // rollback_recorded deliberately are not success tones — nothing reached the
  // target on either path (truth-integrity 3 and 4). They turn green when epics
  // D5 and D4 make them a real dry-run and a real executed restore.
  queued: {
    get label() {
      return translateNow("source.queued.661ff40a07");
    },
    tone: "observe",
    order: 1,
  },
  config_validated: {
    get label() {
      return translateNow("source.config.validated.target.not.contacted.983573f318");
    },
    tone: "info",
    order: 5,
  },
  // D5 dry-run statuses. dry_run_planned is the first of these that may read as
  // success, and it earns it honestly: a relay reached the target, resolved
  // every credential a deploy needs, and returned the mutation plan. It still
  // says "would" rather than "did", because nothing was changed.
  dry_run_queued: {
    get label() {
      return translateNow("source.dry.run.queued.d5dry00001");
    },
    tone: "observe",
    order: 2,
  },
  dry_run_planned: {
    get label() {
      return translateNow("source.dry.run.planned.d5dry00002");
    },
    tone: "success",
    order: 6,
  },
  dry_run_blocked: {
    get label() {
      return translateNow("source.dry.run.blocked.d5dry00003");
    },
    tone: "critical",
    order: 7,
  },
  // Retired spelling, still stored on receipts written before the rename, so the
  // console must keep rendering it rather than falling back to a raw string.
  test_succeeded: {
    get label() {
      return translateNow("source.config.validated.legacy.label.2387440f43");
    },
    tone: "info",
    order: 5,
  },
  rollback_recorded: {
    get label() {
      return translateNow("source.rollback.attested.not.executed.7bf8b3ca82");
    },
    tone: "warning",
    order: 6,
  },
  // D4: a rollback that will actually execute. Queued is deliberately NOT a
  // success tone — no agent has reported, so the listener is unchanged so far
  // as this control plane knows.
  rollback_queued: {
    get label() {
      return translateNow("source.rollback.queued.d4rb000001");
    },
    tone: "info",
    order: 7,
  },
  // Success, and the only rollback state that earns it: an agent performed the
  // family-specific predecessor restore. The receipt detail says separately
  // whether the configured listener was reverified.
  rolled_back: {
    get label() {
      return translateNow("source.rolled.back.d4rb000002");
    },
    tone: "success",
    order: 8,
  },
  containment_queued: {
    get label() {
      return translateNow("connectors.containment.queued");
    },
    tone: "info",
    order: 7,
  },
  containment_stopped: {
    get label() {
      return translateNow("connectors.containment.stopped");
    },
    tone: "success",
    order: 8,
  },
  containment_different_leaf: {
    get label() {
      return translateNow("connectors.containment.differentLeaf");
    },
    tone: "warning",
    order: 8,
  },
  containment_unverified: {
    get label() {
      return translateNow("connectors.containment.unverified");
    },
    tone: "warning",
    order: 8,
  },
  containment_failed: {
    get label() {
      return translateNow("connectors.containment.failed");
    },
    tone: "critical",
    order: 8,
  },
  // A48: an operator withdrew a queued command or recalled a leased one. It
  // claims nothing about the target; a recalled agent may already have acted.
  cancelled: {
    get label() {
      return translateNow("connectors.cancelled");
    },
    tone: "neutral",
    order: 9,
  },
  // A49: host material removal. Only purged claims files removed and the
  // ledger wiped; the receipt detail says whether the listener was stopped.
  purge_queued: {
    get label() {
      return translateNow("connectors.purge.queued");
    },
    tone: "info",
    order: 7,
  },
  purged: {
    get label() {
      return translateNow("connectors.purge.purged");
    },
    tone: "success",
    order: 8,
  },
  purge_different_leaf: {
    get label() {
      return translateNow("connectors.purge.differentLeaf");
    },
    tone: "warning",
    order: 8,
  },
  purge_absent: {
    get label() {
      return translateNow("connectors.purge.absent");
    },
    tone: "warning",
    order: 8,
  },
  purge_failed: {
    get label() {
      return translateNow("connectors.purge.failed");
    },
    tone: "critical",
    order: 8,
  },
  // A43: appliance object takedown by a network relay. Only taken_down
  // claims a deleted object; bound means the listener still serves it.
  takedown_queued: {
    get label() {
      return translateNow("connectors.takedown.queued");
    },
    tone: "info",
    order: 7,
  },
  taken_down: {
    get label() {
      return translateNow("connectors.takedown.takenDown");
    },
    tone: "success",
    order: 8,
  },
  takedown_bound: {
    get label() {
      return translateNow("connectors.takedown.bound");
    },
    tone: "warning",
    order: 8,
  },
  takedown_absent: {
    get label() {
      return translateNow("connectors.takedown.absent");
    },
    tone: "warning",
    order: 8,
  },
  takedown_failed: {
    get label() {
      return translateNow("connectors.takedown.failed");
    },
    tone: "critical",
    order: 8,
  },
  takedown_refused: {
    get label() {
      return translateNow("connectors.takedown.refused");
    },
    tone: "critical",
    order: 8,
  },
};

export const statusVocabulary: Record<StatusVocabulary, Record<string, StatusDescriptor>> = {
  agent: agentStatus,
  certificate: certificateStatus,
  delivery: deliveryStatus,
  discovery: discoveryStatus,
  expiry: expiryBands,
  honesty: honestyModes,
  inventory: inventoryStatus,
  health: healthStatus,
  lifecycle: lifecycleStatus,
  operation: operationStatus,
  revocation: revocationStatus,
  risk: riskBands,
};

export function describeStatus(vocabulary: StatusVocabulary, value: string): StatusDescriptor {
  const normalized = value.toLowerCase();
  return (
    statusVocabulary[vocabulary][normalized] ?? {
      label: humanizeStatus(value),
      tone: "neutral",
    }
  );
}

export function riskBand(score: number): keyof typeof riskBands {
  if (score >= 90) return "critical";
  if (score >= 70) return "high";
  if (score >= 40) return "medium";
  if (score > 0) return "low";
  return "none";
}

export function expiryBandForDate(value?: string): keyof typeof expiryBands {
  const days = daysUntil(value, Date.now());
  if (days === null) return "unknown";
  if (days < 0) return "expired";
  if (days < 7) return "critical";
  if (days <= 30) return "watch";
  if (days <= 90) return "planned";
  return "healthy";
}

/**
 * The band for a certificate's whole validity window. A certificate whose
 * notBefore is still in the future is not "healthy" for any number of days:
 * nothing can present it yet, and a pre-dated certificate in a rotation review
 * must read as waiting, not as the best row on the page (DP2-033).
 */
export function validityBandForDates(notBefore?: string, notAfter?: string): keyof typeof expiryBands {
  if (notBefore) {
    const starts = new Date(notBefore).getTime();
    if (!Number.isNaN(starts) && starts > Date.now()) return "pending";
  }
  return expiryBandForDate(notAfter);
}

/**
 * The badge of an active certificate in a list of what needs attention. The server decides what a person has
 * to act on. A certificate that needs nothing is healthy, but only one that lives for more than 90 days more may
 * say so: a certificate that ends in 19 minutes needs no action either, and says that instead.
 */
export function expiryBadgeFor(needsAction: boolean | undefined, notBefore?: string, notAfter?: string): { value: string; label?: string } {
  const band = validityBandForDates(notBefore, notAfter);
  if (needsAction !== false) return { value: band };
  if (band === "healthy") return { value: "healthy" };
  return { value: "healthy", label: translateNow("certificates.noActionNeeded") };
}

export function humanizeStatus(value: string): string {
  return value.replace(/[_-]+/g, " ").replace(/\b\w/g, (char) => char.toUpperCase());
}
