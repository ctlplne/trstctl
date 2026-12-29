import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { AppRoutes } from "@/App";
import { AuthProvider } from "@/auth/AuthProvider";
import { ThemeProvider } from "@/components/ThemeProvider";
import { IntlProvider } from "@/i18n/I18nProvider";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    me: vi.fn(),
    authMethods: vi.fn().mockResolvedValue({ oidc: true, saml: false, ldap: false }),
    owners: vi.fn(),
    ownershipAttribution: vi.fn(),
    unownedIdentities: vi.fn(),
    createOwner: vi.fn(),
    updateOwner: vi.fn(),
    deleteOwner: vi.fn(),
    attestOwner: vi.fn(),
    ownershipExceptions: vi.fn(),
    grantOwnershipException: vi.fn(),
    revokeOwnershipException: vi.fn(),
  },
}));

vi.mock("@/lib/bootstrapApi", async (orig) => {
  const actual = await orig<typeof import("@/lib/bootstrapApi")>();
  return { ...actual, bootstrapApi: apiMock };
});

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: apiMock };
});

function renderOwners() {
  return render(
    <ThemeProvider>
      <AuthProvider>
        <IntlProvider initialTimeZone="UTC">
          <MemoryRouter initialEntries={["/owners"]}>
            <AppRoutes />
          </MemoryRouter>
        </IntlProvider>
      </AuthProvider>
    </ThemeProvider>,
  );
}

const owner = {
  tenant_id: "t1",
  id: "owner-payments",
  name: "Payments team",
  kind: "team" as const,
  email: "payments@example.test",
  application_id: "APP-0044",
  service: "payments-api",
  business_unit: "commerce",
  environment: "production",
  escalation_chain: ["oncall@example.test", "director@example.test"],
  ownership_complete: true,
  ownership_attested: false,
  ownership_current: false,
};

describe("AUD-44 ownership readiness console", () => {
  beforeEach(() => {
    for (const mock of Object.values(apiMock)) mock.mockReset();
    apiMock.authMethods.mockResolvedValue({ oidc: true, saml: false, ldap: false });
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "operator-44", tenant_id: "t1", email: "operator@example.test" });
    apiMock.owners.mockResolvedValue([owner]);
    apiMock.ownershipExceptions.mockResolvedValue([]);
    apiMock.ownershipAttribution.mockResolvedValue({
      generated_at: "2026-08-12T10:00:00Z",
      summary: {},
      coverage: [],
      items: [],
    });
    apiMock.unownedIdentities.mockResolvedValue({
      items: [],
      counts: {
        no_owner: 0,
        owner_missing_application_model: 0,
        ownership_never_attested: 0,
        ownership_attestation_stale: 0,
      },
      guidance: "",
    });
  });

  it("edits the full owner model and performs an explicit attestation", async () => {
    const user = userEvent.setup();
    apiMock.updateOwner.mockResolvedValue({ ...owner, service: "payments-control" });
    apiMock.attestOwner.mockResolvedValue({
      ...owner,
      ownership_attested: true,
      ownership_current: true,
      ownership_attestation_due_at: "2026-11-10T10:00:00Z",
    });
    renderOwners();

    expect(await screen.findByRole("heading", { level: 2, name: "No identities or credentials are known yet" })).toBeInTheDocument();
    await user.click(screen.getByText("Owner records, inheritance, and attestations"));
    const table = await screen.findByRole("table", { name: "Credential owners" });
    expect(screen.queryByText("Ownership coverage")).not.toBeInTheDocument();
    const row = within(table).getByRole("row", { name: /Payments team/ });
    expect(row).toHaveTextContent("APP-0044");
    expect(row).toHaveTextContent("Needs attestation");

    await user.click(within(row).getByRole("button", { name: "Edit" }));
    expect(screen.getByLabelText("Application ID")).toHaveValue("APP-0044");
    expect(screen.getByLabelText("Service")).toHaveValue("payments-api");
    expect(screen.getByLabelText("Business unit")).toHaveValue("commerce");
    expect(screen.getByLabelText("Environment")).toHaveValue("production");
    expect(screen.getByLabelText("Escalation recipients (one per line)")).toHaveValue("oncall@example.test\ndirector@example.test");
    await user.clear(screen.getByLabelText("Service"));
    await user.type(screen.getByLabelText("Service"), "payments-control");
    await user.click(screen.getByRole("button", { name: "Save owner" }));
    expect(apiMock.updateOwner).toHaveBeenCalledWith(
      "owner-payments",
      expect.objectContaining({
        application_id: "APP-0044",
        service: "payments-control",
        business_unit: "commerce",
        environment: "production",
        escalation_chain: ["oncall@example.test", "director@example.test"],
      }),
      expect.any(String),
      { tenant_id: "t1", subject: "operator-44" },
    );

    const updatedRow = within(table).getByRole("row", { name: /Payments team/ });
    await user.click(within(updatedRow).getByRole("button", { name: "Attest" }));
    expect(apiMock.attestOwner).toHaveBeenCalledWith("owner-payments", expect.any(String), { tenant_id: "t1", subject: "operator-44" });
    expect(apiMock.attestOwner.mock.calls[0][1]).not.toBe(apiMock.updateOwner.mock.calls[0][2]);
    expect(await within(updatedRow).findByText("Current until Nov 10, 2026")).toBeInTheDocument();
  });

  it("grants an attributed exception with an explicit bounded expiry", async () => {
    const user = userEvent.setup();
    apiMock.unownedIdentities.mockResolvedValue({
      items: [
        {
          identity_id: "identity-44",
          name: "payments-deployer",
          reason: "ownership_attestation_stale",
          detail: "Payments team must re-attest this application model.",
        },
      ],
      counts: {
        no_owner: 0,
        owner_missing_application_model: 0,
        ownership_never_attested: 0,
        ownership_attestation_stale: 1,
      },
      guidance: "Resolve the ownership record or grant a short-lived exception.",
    });
    apiMock.grantOwnershipException.mockResolvedValue({
      id: "exception-44",
      identity_id: "identity-44",
      reason: "Incident recovery",
      granted_by: "operator-44",
      granted_at: "2026-08-12T10:00:00Z",
      expires_at: "2026-08-13T10:00:00Z",
      active: true,
    });
    renderOwners();

    await user.click(await screen.findByText("Coverage gaps and temporary exceptions"));
    const exceptionButton = await screen.findByRole("button", { name: "Grant temporary exception" });
    expect(exceptionButton.closest("section")).toHaveTextContent("Stale attestations: 1.");
    await user.click(exceptionButton);
    await user.type(screen.getByLabelText("Reason"), "Incident recovery");
    await user.clear(screen.getByLabelText("Expires in hours (maximum 720)"));
    await user.type(screen.getByLabelText("Expires in hours (maximum 720)"), "12");
    await user.click(screen.getByRole("button", { name: "Grant exception" }));

    expect(apiMock.grantOwnershipException).toHaveBeenCalledWith("identity-44", {
      reason: "Incident recovery",
      expires_at: expect.any(String),
    });
  });

  it("shows an active exception and revokes it with an attributed reason", async () => {
    const user = userEvent.setup();
    apiMock.unownedIdentities.mockResolvedValue({
      items: [
        {
          identity_id: "identity-44",
          name: "payments-deployer",
          reason: "ownership_attestation_stale",
          detail: "Payments team must re-attest this application model.",
        },
      ],
      counts: { no_owner: 0, owner_missing_application_model: 0, ownership_never_attested: 0, ownership_attestation_stale: 1 },
      guidance: "Resolve the ownership record or grant a short-lived exception.",
    });
    apiMock.ownershipExceptions.mockResolvedValue([
      {
        id: "exception-44",
        identity_id: "identity-44",
        reason: "Incident recovery",
        granted_by: "operator-44",
        granted_at: "2026-08-12T10:00:00Z",
        expires_at: "2026-08-13T10:00:00Z",
        active: true,
      },
    ]);
    apiMock.revokeOwnershipException.mockResolvedValue({
      id: "exception-44",
      identity_id: "identity-44",
      reason: "Incident recovery",
      granted_by: "operator-44",
      granted_at: "2026-08-12T10:00:00Z",
      expires_at: "2026-08-13T10:00:00Z",
      active: false,
      revoked_by: "operator-44",
      revoked_at: "2026-08-12T11:00:00Z",
      revocation_reason: "Owner record repaired",
    });
    renderOwners();
    await user.click(await screen.findByText("Coverage gaps and temporary exceptions"));
    await user.click(await screen.findByRole("button", { name: "Grant temporary exception" }));

    expect(await screen.findByText("Incident recovery")).toBeInTheDocument();
    expect(apiMock.ownershipExceptions).toHaveBeenCalledWith("identity-44");
    await user.click(screen.getByRole("button", { name: "Revoke exception" }));
    await user.type(screen.getByLabelText("Revocation reason"), "Owner record repaired");
    await user.click(screen.getByRole("button", { name: "Confirm revocation" }));

    expect(apiMock.revokeOwnershipException).toHaveBeenCalledWith("identity-44", "exception-44", { reason: "Owner record repaired" });
  });

  it("reads a revoked exception by identity ID after the owner gap closes", async () => {
    const user = userEvent.setup();
    const identityID = "f33fe995-3b07-4d9a-8f35-766a07d63c02";
    apiMock.ownershipExceptions.mockResolvedValue([
      {
        id: "2fedc682-d5cc-43fd-be8e-3f93cfc8b9c7",
        identity_id: identityID,
        reason: "Urgent deployment",
        granted_by: "operator-44",
        granted_at: "2026-10-15T23:00:00Z",
        expires_at: "2026-10-16T23:00:00Z",
        active: false,
        revoked_by: "operator-44",
        revoked_at: "2026-10-16T00:19:46Z",
        revocation_reason: "Owner record repaired",
      },
    ]);
    renderOwners();

    await user.click(await screen.findByText("Coverage gaps and temporary exceptions"));
    await user.type(screen.getByRole("textbox", { name: "Identity ID" }), identityID);
    await user.click(screen.getByRole("button", { name: "Inspect exception history" }));

    expect(await screen.findByRole("region", { name: "Exception 2fedc682-d5cc-43fd-be8e-3f93cfc8b9c7" })).toHaveTextContent("Owner record repaired");
    expect(apiMock.ownershipExceptions).toHaveBeenCalledWith(identityID);
    expect(screen.queryByRole("button", { name: "Grant exception" })).not.toBeInTheDocument();
  });
});
