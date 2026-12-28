import { describe, expect, it } from "vitest";

import { approvalActionText } from "@/lib/approvalActions";

// Saving, ending and leaving a unit out of an ordered rollout all wait for a
// second person as "approve ordered_rollout". The Approvals page offers no
// approve button for an action it has no words for.
describe("approving an ordered rollout", () => {
  it("has words for what the approver decides", () => {
    expect(approvalActionText({ resource_kind: "ordered_rollout", action: "approve" })).toBeDefined();
  });
});
