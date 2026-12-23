import type { MessageKey } from "@/i18n/messages";
import type { RehearsalCandidateKind, RehearsalKind, RehearsalMode } from "@/lib/rehearsalsApi";
import type { RehearsalRun } from "@/lib/api-types.gen";

export const kindName: Record<RehearsalKind, MessageKey> = {
  approval_resumption: "incidents.rehearsal.kind.approval_resumption",
  target_outage: "incidents.rehearsal.kind.target_outage",
  renewal_failure: "incidents.rehearsal.kind.renewal_failure",
  revoked_credential: "incidents.rehearsal.kind.revoked_credential",
  stale_policy: "incidents.rehearsal.kind.stale_policy",
  restore: "incidents.rehearsal.kind.restore",
  retry: "incidents.rehearsal.kind.retry",
};

export const kindHelp: Record<RehearsalKind, MessageKey> = {
  approval_resumption: "incidents.rehearsal.kindHelp.approval_resumption",
  target_outage: "incidents.rehearsal.kindHelp.target_outage",
  renewal_failure: "incidents.rehearsal.kindHelp.renewal_failure",
  revoked_credential: "incidents.rehearsal.kindHelp.revoked_credential",
  stale_policy: "incidents.rehearsal.kindHelp.stale_policy",
  restore: "incidents.rehearsal.kindHelp.restore",
  retry: "incidents.rehearsal.kindHelp.retry",
};

export const candidateName: Record<RehearsalCandidateKind, MessageKey> = {
  identity: "incidents.rehearsal.candidate.identity",
  issuer: "incidents.rehearsal.candidate.issuer",
  profile: "incidents.rehearsal.candidate.profile",
  target: "incidents.rehearsal.candidate.target",
  binary: "incidents.rehearsal.candidate.binary",
};

export const modeName: Record<RehearsalMode, MessageKey> = {
  static_preview: "incidents.rehearsal.mode.static_preview",
  mocked_rehearsal: "incidents.rehearsal.mode.mocked_rehearsal",
  sandbox_execution: "incidents.rehearsal.mode.sandbox_execution",
  live_observation: "incidents.rehearsal.mode.live_observation",
};

export const modeHelp: Record<RehearsalMode, MessageKey> = {
  static_preview: "incidents.rehearsal.modeHelp.static_preview",
  mocked_rehearsal: "incidents.rehearsal.modeHelp.mocked_rehearsal",
  sandbox_execution: "incidents.rehearsal.modeHelp.sandbox_execution",
  live_observation: "incidents.rehearsal.modeHelp.live_observation",
};

export const sourceName: Record<RehearsalRun["observations"][number]["source"], MessageKey> = {
  preview: "incidents.rehearsal.source.preview",
  mock: "incidents.rehearsal.source.mock",
  sandbox_receipt: "incidents.rehearsal.source.sandbox_receipt",
  live_receipt: "incidents.rehearsal.source.live_receipt",
};
