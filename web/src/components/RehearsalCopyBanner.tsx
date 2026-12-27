import { translateNow } from "@/i18n/I18nProvider";

/** A restored copy that is only looked at says so on every page, the sign-in
 * page included: it has the original's data and name, and nothing done here
 * reaches the original. The server marks its own page. */
export function RehearsalCopyBanner() {
  if (!document.querySelector('meta[name="trstctl-rehearsal-copy"]')) return null;
  return (
    <div
      role="status"
      data-testid="rehearsal-copy-banner"
      className="border-b border-status-warning/40 bg-status-warning/10 px-4 py-2 text-center text-sm font-medium text-foreground"
    >
      {translateNow("rehearsalCopy.text")}
    </div>
  );
}
