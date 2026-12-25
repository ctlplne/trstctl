// The page the link opens. The token follows the "#", which the browser never
// sends to a server, so it stays out of every request line and access log.
const shareLinkPath = "/secrets/sharing";
const shareLinkKey = "share=";

export function shareLink(token: string): string {
  return `${window.location.origin}${shareLinkPath}#${shareLinkKey}${encodeURIComponent(token)}`;
}

/** hasShareToken says whether the fragment of an address is that of a share link. */
export function hasShareToken(hash: string): boolean {
  return hash.startsWith(`#${shareLinkKey}`);
}

// shareTokenFrom takes the token out of a pasted link, or returns what was pasted.
export function shareTokenFrom(input: string): string {
  const at = input.indexOf(`#${shareLinkKey}`);
  if (at < 0) return input.trim();
  try {
    return decodeURIComponent(input.slice(at + 1 + shareLinkKey.length)).trim();
  } catch {
    return input.trim();
  }
}
