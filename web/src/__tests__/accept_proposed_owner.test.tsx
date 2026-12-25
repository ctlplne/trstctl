import { beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { AuthProvider, useAuth } from "@/auth/AuthProvider";
import { ThemeProvider } from "@/components/ThemeProvider";
import { ToastProvider } from "@/components/ToastProvider";
import { AcceptProposedOwner } from "@/components/ownership/AcceptProposedOwner";

const { apiMock } = vi.hoisted(() => ({ apiMock: { me: vi.fn(), authMethods: vi.fn(), assignOwnership: vi.fn() } }));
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

describe("accepting proposed owners", () => {
  beforeEach(() => {
    cleanup();
    for (const mock of Object.values(apiMock)) mock.mockReset();
    apiMock.authMethods.mockResolvedValue({ oidc: true, saml: false, ldap: false });
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "operator", tenant_id: "tenant-1" });
  });

  it("gives every certificate to the owner that the page shows for it", async () => {
    apiMock.assignOwnership.mockResolvedValue({ assigned: [] });
    const done = vi.fn();
    render(
      <ThemeProvider>
        <AuthProvider>
          <ToastProvider>
            <WhenSignedIn>
              <AcceptProposedOwner
                proposals={[
                  { id: "a", owner: "web-ops" },
                  { id: "b", owner: "payments" },
                  { id: "c", owner: "web-ops" },
                ]}
                onAccepted={done}
              />
            </WhenSignedIn>
          </ToastProvider>
        </AuthProvider>
      </ThemeProvider>,
    );
    // The second owner's request fails once: a second press repeats the first with its key and finishes the rest.
    apiMock.assignOwnership.mockResolvedValueOnce({ assigned: [] }).mockRejectedValueOnce(new Error("the server is away"));
    await userEvent.click(await screen.findByRole("button", { name: "Accept proposed owners (3)" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("the server is away");
    expect(done).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole("button", { name: "Accept proposed owners (3)" }));
    await waitFor(() => expect(done).toHaveBeenCalled());
    const reason = "Accepted the owner of the certificate that this one replaced.";
    const [first, second, again, rest] = apiMock.assignOwnership.mock.calls;
    expect(first[0]).toEqual({ owner_id: "web-ops", inventory_ids: ["certificate/a", "certificate/c"], reason });
    expect(second[0]).toEqual({ owner_id: "payments", inventory_ids: ["certificate/b"], reason });
    expect([again[1], rest[1]]).toEqual([first[1], second[1]]);
  });
});
