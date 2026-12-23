import { render } from "@testing-library/react";
import { expect, it } from "vitest";
import { StackedTimeBarChart } from "@/components/charts";

it("gives every week label the room it needs so neighbors do not overlap", () => {
  const data = ["Nov 25 – Dec 1", "Dec 2 – Dec 8", "Dec 9 – Dec 15"].map((label) => ({
    label,
    segments: [{ label: "Succeeded", value: 3, tone: "success" as const }],
  }));
  const { container } = render(<StackedTimeBarChart ariaLabel="Outcomes" data={data} />);
  const viewBox = container.querySelector("svg")!.getAttribute("viewBox")!.split(" ").map(Number);
  const perLabel = (viewBox[2]! - 36) / data.length;
  // Eleven-pixel text of 14 characters needs about 80 pixels.
  expect(perLabel).toBeGreaterThanOrEqual(80);
});
