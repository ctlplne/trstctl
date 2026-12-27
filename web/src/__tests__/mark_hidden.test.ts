import { describe, expect, it, vi } from "vitest";
import { markHiddenCharacters, visibleText } from "@/lib/markHidden";

describe("hidden characters in names", () => {
  it("shows direction marks and controls as their codes and keeps other text", () => {
    expect(visibleText("CN=evil\u202Etxt.example")).toBe("CN=evil⟨U+202E⟩txt.example");
    expect(visibleText("a\u200Bb\u0007c")).toBe("a⟨U+200B⟩b⟨U+0007⟩c");
    expect(visibleText("Zoë\n\tשלום")).toBe("Zoë\n\tשלום");
  });

  it("marks text that a list adds later, and text that changes", async () => {
    const root = document.createElement("div");
    const observer = markHiddenCharacters(root);
    const cell = document.createElement("td");
    cell.textContent = "pay\u202Eexe";
    root.appendChild(cell);
    await vi.waitFor(() => expect(cell.textContent).toBe("pay⟨U+202E⟩exe"));
    cell.firstChild!.nodeValue = "x\u2066y";
    await vi.waitFor(() => expect(cell.textContent).toBe("x⟨U+2066⟩y"));
    observer.disconnect();
  });
});
