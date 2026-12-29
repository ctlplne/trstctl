import { describe, expect, it } from "vitest";
import type { CAAuthority } from "@/lib/api";
import { endpointIssuers } from "@/lib/endpointIssuers";

describe("endpointIssuers", () => {
  it("leaves out an offline root, which cannot sign here", () => {
    const authority = (id: string, kind: string, signer_handle: string) => ({ id, kind, signer_handle, common_name: id, status: "active" }) as CAAuthority;
    const ids = endpointIssuers([], [authority("offline", "root", ""), authority("issuing", "intermediate", "h")]).map((issuer) => issuer.id);
    expect(ids).toContain("issuing");
    expect(ids).not.toContain("offline");
  });
});
