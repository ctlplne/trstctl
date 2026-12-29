import { beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { AuthProvider, useAuth } from "@/auth/AuthProvider";
import { ThemeProvider } from "@/components/ThemeProvider";
import { ToastProvider } from "@/components/ToastProvider";
import { QueryClientProvider } from "@tanstack/react-query";
import { createAppQueryClient } from "@/lib/query";
import { OwnershipAssignmentDialog } from "@/components/ownership/OwnershipAssignmentDialog";

const { apiMock } = vi.hoisted(() => ({
  apiMock: { me: vi.fn(), authMethods: vi.fn(), assignOwnership: vi.fn(), getIdentity: vi.fn(), expiryCoverage: vi.fn() },
}));
vi.mock("@/lib/bootstrapApi", async (original) => {
  const actual = await original<typeof import("@/lib/bootstrapApi")>();
  return { ...actual, bootstrapApi: { ...actual.bootstrapApi, ...apiMock } };
});
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

function WhenSignedIn({ children }: { children: React.ReactNode }) {
  const { user } = useAuth();
  return user ? <>{children}</> : null;
}

describe("assigning an owner to a certificate", () => {
  beforeEach(() => {
    cleanup();
    for (const mock of Object.values(apiMock)) mock.mockReset();
    apiMock.authMethods.mockResolvedValue({ oidc: true, saml: false, ldap: false });
    apiMock.expiryCoverage.mockResolvedValue({ responder_id: "", revision: "" });
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "operator", tenant_id: "tenant-1" });
  });

  it("lists the identities that move along before the person confirms, ten at most", async () => {
    const ids = Array.from({ length: 12 }, (_, i) => `identity/id-${i}`);
    apiMock.assignOwnership.mockResolvedValue({ owner_id: "o1", assigned: ["certificate/c1", ...ids], also_assigned: ids, preview: true });
    apiMock.getIdentity.mockImplementation(async (id: string) => ({ id, name: `site-${id}`, kind: "x509_certificate" }));
    render(
      <ThemeProvider>
        <QueryClientProvider client={createAppQueryClient()}>
          <AuthProvider>
            <ToastProvider>
              <MemoryRouter>
                <WhenSignedIn>
                  <OwnershipAssignmentDialog
                    inventoryIDs={["certificate/c1"]}
                    owners={[{ id: "o1", tenant_id: "tenant-1", kind: "team", name: "Web", created_at: "2026-01-01T00:00:00Z" } as never]}
                    defaultOwnerID="o1"
                    onClose={() => undefined}
                    onAssigned={() => undefined}
                  />
                </WhenSignedIn>
              </MemoryRouter>
            </ToastProvider>
          </AuthProvider>
        </QueryClientProvider>
      </ThemeProvider>,
    );
    expect(await screen.findByText("and 2 more")).toBeInTheDocument();
    expect(apiMock.assignOwnership.mock.calls[0][0]).toMatchObject({ preview: true, inventory_ids: ["certificate/c1"] });
    expect(screen.getAllByText(/x509_certificate/)).toHaveLength(10);

    // Two different owners are possible, but only on purpose.
    const user = userEvent.setup();
    await user.click(screen.getByRole("checkbox", { name: /Give away the certificates only/ }));
    await user.type(screen.getByLabelText("Why is this ownership correct?"), "the web team keeps the renewals");
    await user.click(screen.getByRole("button", { name: /^Assign/ }));
    const sent = apiMock.assignOwnership.mock.calls.map((call) => call[0]).filter((body) => !body.preview);
    expect(sent).toEqual([{ owner_id: "o1", inventory_ids: ["certificate/c1"], reason: "the web team keeps the renewals", certificate_only: true }]);
  });
});
