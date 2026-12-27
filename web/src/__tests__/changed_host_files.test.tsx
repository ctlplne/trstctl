import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { ChangedHostFiles } from "@/components/ChangedHostFiles";
import { I18nProvider } from "@/i18n/I18nProvider";
import { hostFilesApi } from "@/lib/hostFilesApi";

vi.mock("@/auth/AuthProvider", () => ({
  useAuth: () => ({ user: { tenant_id: "t", roles: ["admin"], permissions: ["connectors:read", "connectors:write"] }, preview: false }),
}));

describe("changed files on hosts", () => {
  it("says which file changed and what happens, and puts it back", async () => {
    vi.spyOn(hostFilesApi, "list").mockResolvedValue({
      items: [
        {
          id: "c1",
          agent_id: "a1",
          host: "web2",
          target_id: "t1",
          connector: "nginx",
          path: "/etc/nginx/tls/shop.key",
          fingerprint: "ab",
          private_key: true,
          differences: ["missing"],
          difference: "it is gone (deleted or moved)",
          consequence: "Its next reload or restart will fail.",
          put_back: "same_certificate",
          detected_at: "2026-01-02T03:04:05Z",
          status: "open",
        },
      ],
    });
    const putBack = vi.spyOn(hostFilesApi, "putBack").mockRejectedValue(new Error("agent is offline"));
    render(
      <QueryClientProvider client={new QueryClient()}>
        <I18nProvider>
          <MemoryRouter>
            <ChangedHostFiles />
          </MemoryRouter>
        </I18nProvider>
      </QueryClientProvider>,
    );
    expect(await screen.findByText("/etc/nginx/tls/shop.key on web2:")).toBeInTheDocument();
    expect(screen.getByText(/next reload or restart will fail/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Put it back" }));
    expect(putBack).toHaveBeenCalledWith("c1", expect.any(String));
    expect(await screen.findByRole("status")).toHaveTextContent("agent is offline");
  });
});
