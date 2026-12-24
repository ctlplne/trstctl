import type { NotificationChannel } from "@/lib/api";

const prefix = "trstctl.warnings-reminder-dismissed.";

/** True once a person dismissed the reminder about where warnings go, for this installation and tenant. */
export function warningsReminderDismissed(tenantId: string | undefined): boolean {
  try {
    return window.localStorage.getItem(prefix + (tenantId ?? "")) === "1";
  } catch {
    return false;
  }
}

export function dismissWarningsReminder(tenantId: string | undefined): void {
  try {
    window.localStorage.setItem(prefix + (tenantId ?? ""), "1");
  } catch {
    // A browser that keeps nothing shows the reminder again, which does no harm.
  }
}

/** A channel that can deliver a warning now: set up and switched on. */
export function warningChannelReady(channels: NotificationChannel[] | undefined): boolean {
  return (channels ?? []).some((channel) => channel.configured && channel.enabled);
}
