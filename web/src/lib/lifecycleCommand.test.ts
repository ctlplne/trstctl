import { expect, it } from "vitest";
import { compromiseRetryKey, reviewedCommandKey } from "./lifecycleCommand";

it("keeps an exact retry stable but starts a distinct command after a terminal approval", () => {
  const fingerprint = "f".repeat(64);
  const closed = "77777777-7777-4777-8777-777777777777";
  const keys = new Set<string>();
  for (const action of ["identity-transition", "identity-compromise"] as const) {
    const initial = reviewedCommandKey(action, fingerprint);
    const restart = reviewedCommandKey(action, fingerprint, closed);
    expect(initial).toBe(`${action}-${fingerprint}`);
    expect(restart).toBe(`${initial}-${closed}`);
    expect(reviewedCommandKey(action, fingerprint, closed)).toBe(restart);
    keys.add(initial);
    keys.add(restart);
  }
  expect(keys.size).toBe(4);
});

it("binds a recovery key to the original incident, receiver, job and failed attempt", () => {
  const inputs = [
    compromiseRetryKey("host", "old:review", 41, 2),
    compromiseRetryKey("ca", "old:review", 41, 2),
    compromiseRetryKey("host", "old:review", 42, 2),
    compromiseRetryKey("host", "old:review", 41, 3),
    compromiseRetryKey("host", "old%3Areview", 41, 2),
    compromiseRetryKey("host", "old:review", undefined, 2),
  ];
  expect(new Set(inputs).size).toBe(inputs.length);
  expect(inputs[0]).toBe(compromiseRetryKey("host", "old:review", 41, 2));
  for (const key of inputs) expect(key).not.toContain(":");
});
