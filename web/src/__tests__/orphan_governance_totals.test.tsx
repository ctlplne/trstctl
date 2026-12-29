import { describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { OrphanGovernance } from "@/components/nhi";

const { apiMock } = vi.hoisted(() => ({ apiMock: { risk: vi.fn(), riskRanking: vi.fn() } }));

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

describe("ownerless credential figures", () => {
  it("use the server's totals when the page lists only the first credentials", async () => {
    const row = (id: string, active: boolean) => ({ credential_id: id, subject: id, kind: "api_key", score: 50, owner_active: active });
    apiMock.risk.mockResolvedValue([row("a", false), row("b", true)]);
    apiMock.riskRanking.mockImplementation(async (options?: { owner?: string }) => ({
      credentials: [],
      critical: 0,
      high: 0,
      total: options?.owner === "inactive" ? 1200 : 8000,
    }));
    render(<OrphanGovernance owners={[]} />);

    await waitFor(() => expect(screen.getByText("8000")).toBeInTheDocument());
    expect(screen.getByText("1200")).toBeInTheDocument();
    expect(screen.getByText("85%")).toBeInTheDocument();
  });
});
