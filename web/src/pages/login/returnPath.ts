/** returnPath validates a post-sign-in destination: same-origin, absolute, never the
 * login or auth routes. Anything else lands on the home page. */
export function returnPath(value?: string): string {
  if (
    !value ||
    new TextEncoder().encode(value).length > 4096 ||
    !value.startsWith("/") ||
    value.startsWith("//") ||
    value.includes("\\") ||
    Array.from(value).some((character) => character.charCodeAt(0) <= 0x20)
  )
    return "/";
  try {
    // Validate escaped bytes too: URL.pathname alone leaves %61uth and
    // encoded separators untouched. Preserve the original query and fragment.
    const decoded = decodeURIComponent(value);
    if (Array.from(decoded).some((character) => character.charCodeAt(0) < 0x20 || character.charCodeAt(0) === 0x7f)) return "/";
    const url = new URL(value, window.location.origin);
    const path = decodeURIComponent(url.pathname);
    if (url.origin !== window.location.origin || path.startsWith("//") || path.includes("\\")) return "/";
    const normalized: string[] = [];
    for (const segment of new URL(path, window.location.origin).pathname.split("/")) {
      if (segment === "..") normalized.pop();
      else if (segment && segment !== ".") normalized.push(segment);
    }
    const destination = "/" + normalized.join("/").toLowerCase();
    if (destination === "/login" || destination === "/auth" || destination.startsWith("/auth/")) return "/";
    return url.pathname + url.search + url.hash;
  } catch {
    // Malformed percent escapes must not strand an authenticated operator.
    return "/";
  }
}
