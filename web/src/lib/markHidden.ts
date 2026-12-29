// Names come from certificates, hosts and people. A right-to-left override, another direction
// mark or a control character in one changes how the text around it reads, so that two
// different names can look alike. The console shows each such character as a marker with its
// code, in every list and detail, because it marks the page's text and not one component. The
// value itself stays as it is, also in a form field.

// Control characters, direction marks and embeddings, zero-width space and byte order mark.
// Tab and line breaks are controls too and stay.
const HIDDEN = /[\p{Cc}\u061C\u200B\u200E\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]/gu;
const KEPT = new Set(["\t", "\n", "\r"]);

export function visibleText(text: string): string {
  return text.replace(HIDDEN, (hidden) => (KEPT.has(hidden) ? hidden : `⟨U+${hidden.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}⟩`));
}

function markNode(node: Node): void {
  if (node.nodeType === Node.TEXT_NODE) {
    const text = node.nodeValue ?? "";
    const visible = visibleText(text);
    // Written only when it changes, so the observer does not answer its own write.
    if (visible !== text) node.nodeValue = visible;
    return;
  }
  node.childNodes.forEach(markNode);
}

export function markHiddenCharacters(root: Node): MutationObserver {
  markNode(root);
  const observer = new MutationObserver((changes) => {
    for (const change of changes) {
      if (change.type === "characterData") markNode(change.target);
      else change.addedNodes.forEach(markNode);
    }
  });
  observer.observe(root, { childList: true, characterData: true, subtree: true });
  return observer;
}
