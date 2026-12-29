// Input that has not been saved must not be dropped without a question. A container marked
// data-leave-guard (every dialog, and each wizard) counts as unsaved once a person types or
// chooses in it, until it closes or a change is saved.

const guarded = new Set<Element>();

export const leaveGuardAttribute = "data-leave-guard";

export function noteInput(event: Event): void {
  const target = event.target;
  if (!(target instanceof Element) || target.matches("input[type=search], [role=combobox][type=search]")) return;
  const container = target.closest(`[${leaveGuardAttribute}]`);
  if (container) guarded.add(container);
}

export function hasUnsavedInput(within?: Element): boolean {
  for (const element of guarded) {
    if (!element.isConnected) guarded.delete(element);
    else if (!within || within === element || within.contains(element)) return true;
  }
  return false;
}

export function forgetUnsavedInput(): void {
  guarded.clear();
}

/** A request that only checks or previews leaves the typed input unsaved. */
export function savesInput(method: string, path: string): boolean {
  return method !== "GET" && !/(\/|-)(preview|previews|plan|check|validate|test|review|search|resolve)(\?|$)/.test(path);
}
