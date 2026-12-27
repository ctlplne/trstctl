import { req } from "./apiTransport";

/** An answer that is signed or hashed: the parsed document, and the text the server sent. A
 * signature covers bytes, so a saved copy is that text and never a second rendering of the
 * parsed document. */
export type Received<T> = T & { received: string };

/** A read of a signed or hashed document, which is saved as the server sent it. */
export function reqReceived<T>(path: string, init?: RequestInit): Promise<Received<T>> {
  return req<Received<T>>(path, init, true);
}

/** The text the server sent: the whole answer, or one member of it (`"bom"`, `"items", 2`). */
export function receivedText(answer: unknown, ...path: (string | number)[]): string {
  const text = (answer as { received?: unknown } | null | undefined)?.received;
  if (typeof text !== "string") throw new Error("The server's copy of this document is not at hand. Load it again.");
  return path.reduce((document: string, step) => member(document, step), text);
}

// Positions only: each helper returns where the next token starts or ends, so the slice keeps
// the server's own spelling of every number, escape and space.
const space = (s: string, at: number) => {
  while (at < s.length && " \t\n\r".includes(s[at])) at++;
  return at;
};

const stringEnd = (s: string, at: number) => {
  for (at++; at < s.length && s[at] !== '"'; at++) if (s[at] === "\\") at++;
  return at + 1;
};

const valueEnd = (s: string, at: number) => {
  if (s[at] === '"') return stringEnd(s, at);
  if (s[at] !== "{" && s[at] !== "[") {
    while (at < s.length && !",}] \t\n\r".includes(s[at])) at++;
    return at;
  }
  let depth = 0;
  while (at < s.length) {
    if (s[at] === '"') {
      at = stringEnd(s, at);
      continue;
    }
    if (s[at] === "{" || s[at] === "[") depth++;
    if (s[at] === "}" || s[at] === "]") depth--;
    at++;
    if (depth === 0) return at;
  }
  return at;
};

function member(document: string, step: string | number): string {
  let at = space(document, 0);
  const object = document[at] === "{";
  if (!object && document[at] !== "[") throw new Error("The server's copy does not hold that part.");
  at = space(document, at + 1);
  for (let index = 0; at < document.length && document[at] !== "}" && document[at] !== "]"; index++) {
    let name: unknown = index;
    if (object) {
      const nameEnd = stringEnd(document, at);
      name = JSON.parse(document.slice(at, nameEnd));
      at = space(document, space(document, nameEnd) + 1);
    }
    const end = valueEnd(document, at);
    if (name === step) return document.slice(at, end);
    at = space(document, end);
    if (document[at] === ",") at = space(document, at + 1);
  }
  throw new Error("The server's copy does not hold that part.");
}
