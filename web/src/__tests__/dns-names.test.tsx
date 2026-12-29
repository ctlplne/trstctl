// SPDX-License-Identifier: BUSL-1.1
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { MemoryRouter } from "react-router-dom";
import { TenantDNSNamesPanel } from "@/components/TenantDNSNamesPanel";
import { I18nProvider } from "@/i18n/I18nProvider";

vi.mock("@/auth/AuthProvider", () => ({
  useAuth: () => ({ user: { subject: "ada", tenant_id: "t1", permissions: ["certs:read", "provider-permissions:write"] }, preview: false }),
}));
vi.mock("@/components/rbac", () => ({ useCan: () => true }));
const sent = vi.hoisted(() => vi.fn(async () => ({})));
const answer = vi.hoisted(() => ({
  fixed_names: ["fixed.example"],
  names: ["held.example"],
  requested: [{ name: "asked.example", at: "2026-10-01T00:00:00Z" }],
  limited: true,
  can_request: true,
}));
vi.mock("@/lib/apiTransport", async (original) => ({ ...(await original<object>()), mutate: sent, req: vi.fn(async () => answer) }));
const show = (node: React.ReactNode) =>
  render(
    <QueryClientProvider client={new QueryClient()}>
      <I18nProvider>
        <MemoryRouter>{node}</MemoryRouter>
      </I18nProvider>
    </QueryClientProvider>,
  );

describe("DNS names of a provider's customer", () => {
  it("shows the organization its names and sends a request for one more", async () => {
    show(<TenantDNSNamesPanel />);
    expect(await screen.findByText("held.example")).toBeInTheDocument();
    expect(screen.getByText("fixed.example")).toBeInTheDocument();
    expect(screen.getByText(/waiting for your provider/)).toBeInTheDocument();
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "more.example" } });
    fireEvent.click(screen.getByRole("button", { name: "Ask your provider" }));
    await waitFor(() => expect(sent).toHaveBeenCalled());
    expect(sent.mock.calls[0]).toContainEqual({ name: "more.example" });
  });
});
