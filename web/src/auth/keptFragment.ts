// The part of an address after "#" never goes to a server, so a share link carries its token
// there. A sign-in names the page to return to in a request, which every proxy may log: only the
// path goes into it. The fragment waits here, in memory, for a sign-in on the page itself. It is
// never written to the browser's storage, where it would outlive the page. A sign-in that leaves
// the console loses it, and the address then carries a mark that says so.
const lostMark = "link";
const lostValue = "again";

interface KeptFragment {
  page: string;
  hash: string;
}

let kept: KeptFragment | null = null;

function split(page: string): { path: string; query: URLSearchParams } {
  const at = page.indexOf("?");
  return at < 0 ? { path: page, query: new URLSearchParams() } : { path: page.slice(0, at), query: new URLSearchParams(page.slice(at + 1)) };
}

function join(path: string, query: URLSearchParams): string {
  const text = query.toString();
  return text ? `${path}?${text}` : path;
}

/** withLostMark is the page to return to after a sign-in that may lose the fragment. */
export function withLostMark(page: string): string {
  const { path, query } = split(page);
  query.set(lostMark, lostValue);
  return join(path, query);
}

/** withoutLostMark is the page as the person opened it. */
export function withoutLostMark(page: string): string {
  const { path, query } = split(page);
  if (query.get(lostMark) !== lostValue) return page;
  query.delete(lostMark);
  return join(path, query);
}

/** fragmentWasLost says whether a sign-in brought the person back without the fragment. */
export function fragmentWasLost(query: URLSearchParams): boolean {
  return query.get(lostMark) === lostValue;
}

export function keepFragment(page: string, hash: string) {
  kept = { page: withoutLostMark(page), hash };
}

/** keptFragment is what a sign-in left aside for this page, or "". */
export function keptFragment(page: string): string {
  return kept?.page === withoutLostMark(page) && kept.hash.startsWith("#") ? kept.hash : "";
}

export function forgetFragment() {
  kept = null;
}
