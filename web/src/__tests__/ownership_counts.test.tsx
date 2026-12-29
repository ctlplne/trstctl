import { describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { ThemeProvider } from "@/components/ThemeProvider";
import { AuthProvider } from "@/auth/AuthProvider";
import { AppQueryProvider } from "@/lib/query";
import { ToastProvider } from "@/components/ToastProvider";
import { OwnershipCockpit } from "@/components/ownership/OwnershipCockpit";
import type { Owner, OwnershipAttribution } from "@/lib/api";

const { apiMock } = vi.hoisted(() => ({
  apiMock: { me: vi.fn(), authMethods: vi.fn(), ownerResponsibility: vi.fn(), owner: vi.fn() },
}));

vi.mock("@/lib/bootstrapApi", async (original) => {
  const actual = await original<typeof import("@/lib/bootstrapApi")>();
  return { ...actual, bootstrapApi: { ...actual.bootstrapApi, ...apiMock } };
});
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

const item = (id: string, kind: string, fingerprint: string | undefined, owner?: { id: string; name: string }) => ({
  id,
  tenant_id: "t",
  kind,
  source: "x",
  display_name: id,
  fingerprint,
  owner: owner && { ...owner, tenant_id: "t", kind: "user" },
  attribution_status: owner ? "attributed" : "orphaned",
  attribution_source: "",
  attribution_evidence: [],
  created_at: "2026-12-01T00:00:00Z",
});

function renderCockpit(items: ReturnType<typeof item>[], owners: Owner[] = []) {
  apiMock.authMethods.mockResolvedValue({ oidc: true, saml: false, ldap: false });
  apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "admin", tenant_id: "t" });
  const attribution = { generated_at: "2026-12-01T00:00:00Z", items, summary: {}, coverage: [], complete: true } as unknown as OwnershipAttribution;
  return render(
    <ThemeProvider>
      <AuthProvider>
        <AppQueryProvider>
          <ToastProvider>
            <MemoryRouter>
              <OwnershipCockpit
                canWrite
                owners={owners}
                attribution={attribution}
                onCreateOwner={() => undefined}
                onEditOwner={() => undefined}
                onAttestOwner={() => undefined}
                attestingID={null}
              />
            </MemoryRouter>
          </ToastProvider>
        </AppQueryProvider>
      </AuthProvider>
    </ThemeProvider>,
  );
}

describe("ownership speaks of certificates", () => {
  it("counts one certificate found in six places once", async () => {
    const fingerprint = "8cc7557c";
    renderCockpit([item("certificate/1", "certificate", fingerprint), ...[1, 2, 3, 4, 5].map((n) => item(`finding/${n}`, "x509_certificate", fingerprint))]);
    expect(await screen.findByRole("heading", { name: "1 certificate in 6 places without an owner" })).toBeInTheDocument();
  });

  it("counts other credentials apart from certificates", async () => {
    renderCockpit([item("certificate/1", "certificate", "aa"), item("finding/1", "x509_certificate", "aa"), item("token/1", "token", undefined)]);
    expect(await screen.findByRole("heading", { name: "1 certificate in 2 places, plus other credentials, without an owner" })).toBeInTheDocument();
  });

  // The inventory counts certificates without an owner; a scan's find that matches none is not one of them.
  it("does not count a certificate that only a scan found as one of the inventory's", async () => {
    renderCockpit([item("certificate/1", "certificate", "aa"), { ...item("finding/2", "certificate", "bb"), source: "discovery_finding" }]);
    expect(await screen.findByRole("heading", { name: "1 certificate, plus other credentials, without an owner" })).toBeInTheDocument();
  });

  it("lists a new owner that has no asset yet", async () => {
    const owner = { id: "o2", tenant_id: "t", kind: "team", name: "Network Operations", escalation_chain: [] } as unknown as Owner;
    renderCockpit([item("certificate/1", "certificate", "aa")], [owner]);
    const hierarchy = (await screen.findByRole("heading", { name: "Accountability hierarchy" })).closest("section")!;
    expect(within(hierarchy).getByText("Network Operations")).toBeInTheDocument();
  });

  it("says who is responsible now before an owner is changed", async () => {
    const user = userEvent.setup();
    const owner = {
      id: "o1",
      tenant_id: "t",
      kind: "user",
      name: "Ana",
      escalation_chain: [],
      ownership_complete: true,
      ownership_attested: true,
      ownership_current: true,
    } as unknown as Owner;
    renderCockpit([item("certificate/1", "certificate", "aa", { id: "o1", name: "Ana" })], [owner]);
    await user.click(await screen.findByRole("button", { name: "Change owner of its assets" }));
    expect(await screen.findByTestId("current-owners")).toHaveTextContent("Responsible now: Ana.");
  });
});
