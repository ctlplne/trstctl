import { ApiError } from "./apiTransport";

/** A command that has no answer yet keeps its Idempotency-Key in this tab, so
 * that the same request asked again after a reload is answered once. Only the
 * key and, for a reviewed command, the digest of its review are kept, never the
 * request: that may hold a whole file. */
export type OpenCommand = { key: string; digest?: string };
type Kept = OpenCommand & { savedAt: number };

// Long enough to reload and ask again, short enough that a later, separate
// decision is a new command.
const keptForMs = 15 * 60_000;

function slot(scope: string, request: unknown): string {
  const text = `${scope}|${JSON.stringify(request)}`;
  let low = 0x811c9dc5;
  let high = 0x01000193;
  for (let index = 0; index < text.length; index++) {
    low = Math.imul(low ^ text.charCodeAt(index), 0x01000193) >>> 0;
    high = Math.imul(high ^ text.charCodeAt(text.length - 1 - index), 0x01000193) >>> 0;
  }
  return `trstctl.open-command.${high.toString(16)}-${low.toString(16)}-${text.length}`;
}

export function recallCommand(scope: string, request: unknown): OpenCommand | undefined {
  try {
    const kept = JSON.parse(window.sessionStorage.getItem(slot(scope, request)) ?? "null") as Kept | null;
    if (typeof kept?.key !== "string" || Date.now() - kept.savedAt > keptForMs) return undefined;
    return { key: kept.key, digest: kept.digest };
  } catch {
    return undefined;
  }
}

export function rememberCommand(scope: string, request: unknown, command: OpenCommand): void {
  try {
    window.sessionStorage.setItem(slot(scope, request), JSON.stringify({ ...command, savedAt: Date.now() }));
  } catch {
    // A browser that keeps nothing asks again with a new key after a reload.
  }
}

export function forgetCommand(scope: string, request: unknown): void {
  try {
    window.sessionStorage.removeItem(slot(scope, request));
  } catch {
    // Nothing was kept.
  }
}

/** Forgets the command when the server refused it for good. A lost answer, a
 * wait for approval, or a request to come back later keeps it. */
export function settleRefused(scope: string, request: unknown, failure: unknown): void {
  if (failure instanceof ApiError && failure.status >= 400 && failure.status < 500 && ![403, 408, 409, 425, 429].includes(failure.status)) {
    forgetCommand(scope, request);
  }
}
