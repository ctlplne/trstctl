// The part of an address after "#" never goes to a server, so a share link carries its token
// there. A sign-in names the page to return to in a request, which every proxy may log: only the
// path goes into it, and the fragment waits here, in this browser tab, until the person is back.
const storageKey = "trstctl.signin.fragment";

interface KeptFragment {
  page: string;
  hash: string;
}

// Used where the browser gives the console no storage. It outlives a sign-in on the page itself,
// not one that leaves the console.
let inMemory: KeptFragment | null = null;

export function keepFragment(page: string, hash: string) {
  inMemory = { page, hash };
  try {
    window.sessionStorage.setItem(storageKey, JSON.stringify(inMemory));
  } catch {
    // Storage is closed; the copy in memory has to do.
  }
}

/** keptFragment is what a sign-in left aside for this page, or "". */
export function keptFragment(page: string): string {
  let kept = inMemory;
  try {
    kept = (JSON.parse(window.sessionStorage.getItem(storageKey) ?? "null") as KeptFragment | null) ?? inMemory;
  } catch {
    // Storage is closed or holds something else.
  }
  return kept?.page === page && kept.hash.startsWith("#") ? kept.hash : "";
}

export function forgetFragment() {
  inMemory = null;
  try {
    window.sessionStorage.removeItem(storageKey);
  } catch {
    // Storage is closed, so it holds nothing.
  }
}
