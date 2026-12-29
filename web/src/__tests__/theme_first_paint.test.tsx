import { readFileSync } from "node:fs";
import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider, useTheme } from "@/components/ThemeProvider";

// The script in index.html paints before the application loads. It and ThemeProvider
// must choose the same theme, or the first opening flashes the other one.
const script = /<script>([\s\S]*?)<\/script>/.exec(readFileSync("index.html", "utf8"))![1];

function Resolved() {
  return <p>resolved {useTheme().resolved}</p>;
}

afterEach(() => {
  localStorage.clear();
  document.documentElement.classList.remove("dark");
  vi.unstubAllGlobals();
});

describe("theme of the first paint", () => {
  for (const stored of [null, "light", "dark", "system"]) {
    for (const systemDark of [false, true]) {
      it(`agrees with ThemeProvider for ${stored ?? "no"} choice and a ${systemDark ? "dark" : "light"} system`, () => {
        const matchMedia = () => ({ matches: systemDark });
        vi.stubGlobal("matchMedia", matchMedia);
        window.matchMedia = matchMedia as unknown as typeof window.matchMedia;
        if (stored) localStorage.setItem("trstctl-theme", stored);
        new Function(script)();
        const painted = document.documentElement.classList.contains("dark") ? "dark" : "light";
        render(
          <ThemeProvider>
            <Resolved />
          </ThemeProvider>,
        );
        expect(screen.getByText(`resolved ${painted}`)).toBeTruthy();
      });
    }
  }
});
