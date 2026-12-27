import type { MessageKey } from "@/i18n/messages";
import type { Certificate } from "@/lib/api";

/** Who a queued or running renewal waits for, and since when, in one sentence. */
export function renewalWaitText(
  t: (key: MessageKey, values?: Record<string, string | number>) => string,
  formatDateTime: (value?: string) => string,
  wait: NonNullable<Certificate["renewal_waits"]>,
): string {
  // An agent that answers and will not install says why, and what repairs it.
  if (wait.reason && wait.reason !== "agent_absent") return wait.detail;
  if (!wait.agent_name) return t("renewalWaits.someAgent");
  return wait.since
    ? t("renewalWaits.since", { agent: wait.agent_name, date: formatDateTime(wait.since) })
    : t("renewalWaits.never", { agent: wait.agent_name });
}
