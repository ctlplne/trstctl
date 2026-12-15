// SPDX-License-Identifier: BUSL-1.1

import type { ReactNode } from "react";
import { PermissionDeniedState, UnavailableState } from "@/components/StatePrimitives";
import { useTranslation } from "@/i18n/I18nProvider";
import { useCapabilities, useRuntimeOperationExecution } from "@/lib/capabilities";

const reads = {
  listMisuseFindings: ["risk.misuse.title", "risk.misuse.noFindingsAccess"],
  listMisuseIncidents: ["risk.misuseIncidents.title", "risk.misuse.noIncidentAccess"],
  getMisusePolicy: ["risk.misusePolicy.title", "risk.misuse.noPolicyAccess"],
} as const;

// Keep unauthorized query observers unmounted. A disabled query can still
// return a previous result from the cache when an operator loses permission.
export function MisuseAccess({ operation, children }: { operation: keyof typeof reads; children: ReactNode }) {
  const { t } = useTranslation();
  const { error, view } = useCapabilities();
  const access = useRuntimeOperationExecution(operation);
  const primary = operation === "listMisuseFindings";
  const [title, denied] = reads[operation];
  if (access.checking) return primary ? <p role="status">{t("capabilities.loading")}</p> : null;
  if (error || (access.enforced && access.state === "unknown")) {
    return primary ? <UnavailableState title={t("risk.misuse.unknown")} /> : null;
  }
  if (access.runnable) return children;
  if (access.state === "denied") return <PermissionDeniedState>{t(denied)}</PermissionDeniedState>;
  if (access.unavailable?.code === "not_attached" && !view?.operations.some((item) => Object.prototype.hasOwnProperty.call(reads, item.operation_id))) {
    return primary ? <UnavailableState title={t(title)}>{t("risk.misuse.governance")}</UnavailableState> : null;
  }
  return <UnavailableState title={t(title)}>{access.unavailable?.detail}</UnavailableState>;
}
