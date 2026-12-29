import { describe, it, expect } from "vitest";
import { render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { NotificationCenter, deriveAlerts } from "@/components/notifications";
import type { CredentialRisk, Certificate } from "@/lib/api";

const risks = [
  { credential_id: "c1", subject: "payments-api", kind: "certificate", score: 95, owner_active: true },
  { credential_id: "c2", subject: "worker", kind: "certificate", score: 75, owner_active: true },
] as unknown as CredentialRisk[];
const certs = [{ id: "x1", subject: "edge-tls", not_after: new Date(Date.now() + 3 * 86_400_000).toISOString() }] as unknown as Certificate[];

describe("U8-1 notification & alert center", () => {
  it("ranks alerts by severity from served risk and expiry events", () => {
    const alerts = deriveAlerts(risks, certs);
    expect(alerts[0].severity).toBe("critical"); // critical sorts first
    expect(alerts.some((a) => a.severity === "high")).toBe(true);

    render(<NotificationCenter risks={risks} certs={certs} />);
    expect(screen.getByRole("heading", { name: "Alert center" })).toBeInTheDocument();
    const list = screen.getByRole("list", { name: "Active alerts" });
    expect(within(list).getByText("Critical risk: payments-api")).toBeInTheDocument();
    expect(within(list).getByText("Expiring now: edge-tls")).toBeInTheDocument();
    expect(within(list).getByText("High risk: worker")).toBeInTheDocument();
    expect(screen.queryByText(/^The first/)).not.toBeInTheDocument();
  });

  it("says that an expired certificate has expired", () => {
    const [alert] = deriveAlerts([], [{ id: "x2", subject: "old-tls", not_after: new Date(Date.now() - 5.5 * 86_400_000).toISOString() }]);
    expect(alert).toMatchObject({ severity: "critical", title: "Expired: old-tls", detail: "5 day(s) ago" });
  });

  it("counts all alerts of the tenant and lists the first ones", () => {
    const many = Array.from({ length: 25 }, (_, index) => ({ id: `x${index}`, subject: `edge-${index}`, not_after: certs[0].not_after }));
    render(
      <MemoryRouter>
        <NotificationCenter risks={risks} certs={many} totals={{ critical: 1204, high: 31, warning: 5000 }} />
      </MemoryRouter>,
    );
    expect(screen.getByText("1204")).toBeInTheDocument();
    expect(screen.getByText("5000")).toBeInTheDocument();
    expect(within(screen.getByRole("list", { name: "Active alerts" })).getAllByRole("listitem")).toHaveLength(10);
    expect(screen.getByText("The first 10 of 6,235.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Certificates" })).toHaveAttribute("href", "/certificates?expiry=30d");
  });
});
