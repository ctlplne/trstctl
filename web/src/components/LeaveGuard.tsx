import { useEffect } from "react";
import { translateNow } from "@/i18n/I18nProvider";
import { forgetUnsavedInput, hasUnsavedInput, noteInput } from "@/lib/leaveGuard";

const here = () => window.location.pathname + window.location.search;

/** Asks before a link, the Back button or closing the tab drops typed input. A step back inside
 * the same page is not leaving it. */
export function LeaveGuard() {
  useEffect(() => {
    let shownPage = here();
    let shownIndex = (window.history.state as { idx?: number } | null)?.idx ?? 0;
    let restoring = false;
    const push = window.history.pushState.bind(window.history);
    const leave = () => {
      if (!hasUnsavedInput()) return true;
      if (!window.confirm(translateNow("leave.confirm"))) return false;
      forgetUnsavedInput();
      return true;
    };
    const remember = () => {
      shownPage = here();
      shownIndex = (window.history.state as { idx?: number } | null)?.idx ?? 0;
    };
    window.history.pushState = (state: unknown, unused: string, url?: string | URL | null) => {
      const next = url ? new URL(url, window.location.href) : null;
      if (next && next.pathname !== window.location.pathname && !leave()) return;
      push(state, unused, url);
      remember();
    };
    const replace = window.history.replaceState.bind(window.history);
    window.history.replaceState = (state: unknown, unused: string, url?: string | URL | null) => {
      replace(state, unused, url);
      remember();
    };
    // Runs before the router's own listener, so that a refused step back never reaches it.
    function onPop(event: PopStateEvent) {
      if (restoring) {
        restoring = false;
        event.stopImmediatePropagation();
        return;
      }
      const index = (event.state as { idx?: number } | null)?.idx ?? 0;
      if (here() !== shownPage && !leave()) {
        event.stopImmediatePropagation();
        restoring = true;
        window.history.go(shownIndex - index);
        return;
      }
      remember();
    }
    function onUnload(event: BeforeUnloadEvent) {
      if (!hasUnsavedInput()) return;
      event.preventDefault();
      event.returnValue = "";
    }
    window.addEventListener("popstate", onPop, true);
    window.addEventListener("beforeunload", onUnload);
    document.addEventListener("input", noteInput, true);
    document.addEventListener("change", noteInput, true);
    return () => {
      window.history.pushState = push;
      window.history.replaceState = replace;
      window.removeEventListener("popstate", onPop, true);
      window.removeEventListener("beforeunload", onUnload);
      document.removeEventListener("input", noteInput, true);
      document.removeEventListener("change", noteInput, true);
    };
  }, []);
  return null;
}
