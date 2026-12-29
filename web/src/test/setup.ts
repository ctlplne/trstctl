import "@testing-library/jest-dom/vitest";
import { configure } from "@testing-library/react";
import * as axeMatchers from "vitest-axe/matchers";
import { afterEach, expect } from "vitest";
import { loadPaidMessages } from "@/edition/paidMessages";

// Tests render paid screens directly, without the loader that brings their sentences.
await loadPaidMessages();

expect.extend(axeMatchers);

// A page's first render can take over a second on a loaded CI runner with
// coverage instrumentation. findBy and waitFor keep polling for up to five
// seconds; what they assert is unchanged.
configure({ asyncUtilTimeout: 5_000 });

// React warns about elements that HTML does not allow inside each other, such as a form
// within a form. A browser drops them or submits the page; here everything seems to work.
const misplaced: string[] = [];
const reportError = console.error;
console.error = (...args: unknown[]) => {
  const text = String(args[0]);
  if (/cannot be a (descendant|child) of|cannot contain a nested/.test(text)) misplaced.push(args.slice(0, 3).map(String).join(" "));
  reportError(...args);
};
afterEach(() => {
  const found = misplaced.splice(0);
  if (found.length > 0) throw new Error("The page puts elements where HTML does not allow them:\n" + found.join("\n"));
});

function memoryStorage(): Storage {
  const data = new Map<string, string>();
  return {
    get length() {
      return data.size;
    },
    clear: () => data.clear(),
    getItem: (key: string) => data.get(key) ?? null,
    key: (index: number) => Array.from(data.keys())[index] ?? null,
    removeItem: (key: string) => {
      data.delete(key);
    },
    setItem: (key: string, value: string) => {
      data.set(key, String(value));
    },
  };
}

function ensureStorage(name: "localStorage" | "sessionStorage") {
  // Always install the deterministic test store. Newer Node versions expose their
  // own experimental storage globals, which can warn or disappear depending on
  // runtime flags; the UI tests need browser storage semantics, not Node's process
  // storage feature.
  const store = memoryStorage();
  Object.defineProperty(window, name, { configurable: true, value: store });
  Object.defineProperty(globalThis, name, { configurable: true, value: store });
}

ensureStorage("localStorage");
ensureStorage("sessionStorage");

Object.defineProperty(HTMLCanvasElement.prototype, "getContext", {
  configurable: true,
  value: () => ({
    measureText: (text: string) => ({ width: text.length * 8 }),
  }),
});

// jsdom does not implement matchMedia; the theme provider needs it.
Object.defineProperty(window, "matchMedia", {
  writable: true,
  value: (query: string) => ({
    matches: false,
    media: query,
    onchange: null,
    addListener: () => {},
    removeListener: () => {},
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => false,
  }),
});
