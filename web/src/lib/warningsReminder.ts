import type { NotificationChannel } from "@/lib/api";

const prefix = "trstctl.warnings-reminder-dismissed.";

/** The storage key of a tenant. The browser's storage never holds a tenant id, so the key carries a
 * short checksum of it; two tenants that share one share only this dismissal. */
function storageKey(tenantId: string | undefined): string {
  let sum = 0x811c9dc5;
  for (const character of tenantId ?? "") sum = Math.imul(sum ^ character.charCodeAt(0), 0x01000193) >>> 0;
  return prefix + sum.toString(16);
}

/** True once a person dismissed the reminder about where warnings go, for this installation and tenant. */
export function warningsReminderDismissed(tenantId: string | undefined): boolean {
  try {
    return window.localStorage.getItem(storageKey(tenantId)) === "1";
  } catch {
    return false;
  }
}

export function dismissWarningsReminder(tenantId: string | undefined): void {
  try {
    window.localStorage.setItem(storageKey(tenantId), "1");
  } catch {
    // A browser that keeps nothing shows the reminder again, which does no harm.
  }
}

/** A channel that can deliver a warning now: set up and switched on. */
export function warningChannelReady(channels: NotificationChannel[] | undefined): boolean {
  return (channels ?? []).some((channel) => channel.configured && channel.enabled);
}
