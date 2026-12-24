import { describe, expect, it } from "vitest";
import { shareLink, shareTokenFrom } from "@/pages/secrets/SecretSharingWorkflow";

describe("one-time share link", () => {
  it("carries the token after the hash, so no request line holds it", () => {
    const link = shareLink("tok en/1");
    expect(link).toContain("/secrets/sharing#share=");
    expect(new URL(link).search).toBe("");
    expect(new URL(link).pathname).toBe("/secrets/sharing");
    expect(shareTokenFrom(link)).toBe("tok en/1");
  });

  it("takes a pasted token as it is", () => {
    expect(shareTokenFrom("  plain-token ")).toBe("plain-token");
  });
});
