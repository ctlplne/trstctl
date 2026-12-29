import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { RehearsalCopyBanner } from "@/components/RehearsalCopyBanner";

describe("rehearsal copy banner", () => {
  afterEach(() => document.querySelector('meta[name="trstctl-rehearsal-copy"]')?.remove());

  it("says nothing on an ordinary installation", () => {
    render(<RehearsalCopyBanner />);
    expect(screen.queryByTestId("rehearsal-copy-banner")).toBeNull();
  });

  it("says that the page shows a copy when the server marks it", () => {
    const mark = document.createElement("meta");
    mark.name = "trstctl-rehearsal-copy";
    document.head.append(mark);
    render(<RehearsalCopyBanner />);
    expect(screen.getByTestId("rehearsal-copy-banner")).toHaveTextContent("rehearsal copy");
  });
});
