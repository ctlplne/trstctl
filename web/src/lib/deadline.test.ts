import { describe, expect, it } from "vitest";
import { deadlineTime } from "@/lib/deadline";

describe("a deadline from the server", () => {
  it("has no time when the server sent none", () => {
    for (const none of [undefined, null, "", "soon", "0001-01-01T00:00:00Z"]) expect(deadlineTime(none)).toBeNull();
    expect(deadlineTime("2027-03-14T00:00:00Z")).toBe(Date.UTC(2027, 2, 14));
  });
});
