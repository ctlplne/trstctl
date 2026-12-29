import { describe, expect, it } from "vitest";
import { onboardingSteps } from "@/pages/Wizard";
import { onboardingStepCount } from "@/lib/onboardingSteps";

describe("the first-run guide", () => {
  it("has as many steps as the home page says", () => {
    expect(onboardingSteps(((key: string) => key) as never)).toHaveLength(onboardingStepCount);
  });
});
