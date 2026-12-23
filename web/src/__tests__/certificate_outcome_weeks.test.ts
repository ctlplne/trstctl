import { describe, expect, it } from "vitest";
import { outcomeData } from "@/components/certs/LifecycleCockpit";
import type { ConnectorDelivery, RotationRun } from "@/lib/api";

const now = Date.parse("2026-12-23T17:39:00Z");

function run(completed: string, status = "succeeded"): RotationRun {
  return { id: completed, status, completed_at: completed } as RotationRun;
}

function chart(runs: RotationRun[], deliveries: ConnectorDelivery[] = [], at = now, zone = "UTC") {
  return outcomeData(runs, deliveries, "en-US", zone, "Succeeded", "Failed", at).map((bar) => ({
    label: bar.label.replace(/\s/g, " "),
    succeeded: bar.segments[0]?.value,
    failed: bar.segments[1]?.value,
  }));
}

describe("weekly outcomes", () => {
  it("puts today's results in the last bar, which names the days it covers", () => {
    const bars = chart(Array.from({ length: 37 }, (_, i) => run(`2026-12-23T0${i % 10}:00:00Z`)));
    expect(bars.map((bar) => bar.label)).toEqual(["Nov 12 – 18", "Nov 19 – 25", "Nov 26 – Dec 2", "Dec 3 – 9", "Dec 10 – 16", "Dec 17 – 23"]);
    expect(bars[5]).toEqual({ label: "Dec 17 – 23", succeeded: 37, failed: 0 });
    expect(bars[4]?.succeeded).toBe(0);
  });

  it("splits at calendar days: the 17th starts the last bar, the 16th ends the one before", () => {
    const bars = chart([run("2026-12-16T23:59:00Z"), run("2026-12-17T00:00:00Z"), run("2026-12-16T00:00:00Z", "failed")]);
    expect(bars[4]).toMatchObject({ succeeded: 1, failed: 1 });
    expect(bars[5]).toMatchObject({ succeeded: 1, failed: 0 });
  });

  it("leaves out results older than six periods and counts a moment slightly ahead as today", () => {
    const bars = chart([run("2026-11-12T12:00:00Z"), run("2026-11-11T12:00:00Z"), run("2026-12-23T18:30:00Z")]);
    expect(bars[0]).toMatchObject({ label: "Nov 12 – 18", succeeded: 1 });
    expect(bars.reduce((sum, bar) => sum + (bar.succeeded ?? 0), 0)).toBe(2);
    expect(bars[5]?.succeeded).toBe(1);
  });

  it("follows the reader's time zone", () => {
    const late = Date.parse("2026-12-23T16:00:00Z");
    expect(chart([], [], late, "UTC")[5]?.label).toBe("Dec 17 – 23");
    expect(chart([], [], late, "Asia/Tokyo")[5]?.label).toBe("Dec 18 – 24");
    const early = Date.parse("2026-12-23T03:00:00Z");
    expect(chart([], [], early, "America/New_York")[5]?.label).toBe("Dec 16 – 22");
  });
});
