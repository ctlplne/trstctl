import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import { ReadinessPanel } from "@/components/certs";

describe("U1-2 47-day renewal readiness panel", () => {
  it("shows the server's counts of automatic and manual renewal and flags manual certs at risk", () => {
    render(<ReadinessPanel renewal={{ automatic: 2000, manual: 1000, manual_expiring_47d: 1, needs_action: 0 }} />);

    expect(screen.getByText("67%")).toBeInTheDocument();
    expect(screen.getByText(/1 manual certs expiring within 47 days/)).toHaveClass("text-status-warning");
    expect(screen.getByRole("img", { name: "Auto-renew vs manual" })).toBeInTheDocument();
  });

  it("says 100% only when no certificate is left to renew by hand", () => {
    const { rerender } = render(<ReadinessPanel renewal={{ automatic: 9999, manual: 1, manual_expiring_47d: 0, needs_action: 0 }} />);
    expect(screen.getByText("99%")).toBeInTheDocument();
    rerender(<ReadinessPanel renewal={{ automatic: 9999, manual: 0, manual_expiring_47d: 0, needs_action: 0 }} />);
    expect(screen.getByText("100%")).toBeInTheDocument();
  });

  it("counts what a device renews apart from what trstctl renews", () => {
    render(<ReadinessPanel renewal={{ automatic: 100, client_renewed: 100, manual: 0, manual_expiring_47d: 0, needs_action: 0 }} />);
    expect(screen.getByText("50%")).toBeInTheDocument();
  });

  it("shows no number while the counts are missing", () => {
    render(<ReadinessPanel />);
    expect(screen.queryByText("0%")).not.toBeInTheDocument();
  });
});
