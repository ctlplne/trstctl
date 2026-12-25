import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { AuthProvider } from "@/auth/AuthProvider";
import { AppQueryProvider } from "@/lib/query";
import { RequestCredential } from "@/pages/RequestCredential";

const { mock } = vi.hoisted(() => ({
  mock: {
    me: vi.fn(),
    authMethods: vi.fn(),
    owners: vi.fn(),
    createOwner: vi.fn(),
    profiles: vi.fn(),
    createProfile: vi.fn(),
    issuanceRequests: vi.fn(),
    issuanceRequestIssuers: vi.fn(),
    previewIssuanceRequest: vi.fn(),
    createIssuanceRequest: vi.fn(),
    approveIssuanceRequest: vi.fn(),
    prepareIssuanceRequest: vi.fn(),
    transitionIdentity: vi.fn(),
    completeIssuanceRequest: vi.fn(),
    singleOperator: vi.fn(),
  },
}));
vi.mock("@/lib/bootstrapApi", async (orig) => ({ ...(await orig<typeof import("@/lib/bootstrapApi")>()), bootstrapApi: mock }));
vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...mock } };
});

const ownerId = "11111111-1111-4111-8111-111111111119";
const csr = "-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----";
const request = { id: "req-1", tenant_id: "t1", subject: "shop.example.test", status: "requested", created_at: "2030-01-01T00:00:00Z", requester: "dev-1" };

function setup(alone: boolean) {
  for (const fn of Object.values(mock)) fn.mockReset();
  mock.authMethods.mockResolvedValue({ oidc: true });
  mock.me.mockResolvedValue({ permissions: ["*"], subject: "dev-1", tenant_id: "t1", email: "dev@example.test" });
  mock.owners.mockImplementation(async () => (mock.createOwner.mock.calls.length ? [{ id: ownerId, name: "dev@example.test", kind: "user" }] : []));
  mock.profiles.mockImplementation(async () =>
    mock.createProfile.mock.calls.length ? [{ id: "p", name: "first-rule", version: 1, active: true, spec: {} }] : [],
  );
  mock.createOwner.mockResolvedValue({ id: ownerId });
  mock.createProfile.mockResolvedValue({ id: "p", name: "first-rule", version: 1, active: true, spec: {} });
  mock.issuanceRequests.mockResolvedValue({ items: [], open: 0, guidance: "" });
  mock.issuanceRequestIssuers.mockResolvedValue({ items: [{ source: "private", id: "ca1", name: "Our CA", type: "x509", availability: "active" }] });
  mock.previewIssuanceRequest.mockResolvedValue({
    ready: true,
    blockers: [],
    warnings: [],
    submission_effects: [],
    steps: [],
    guidance: "ready",
    issuer: { source: "private", id: "ca1", name: "Our CA" },
  });
  mock.createIssuanceRequest.mockResolvedValue(request);
  mock.approveIssuanceRequest.mockResolvedValue({ ...request, status: "approved" });
  mock.prepareIssuanceRequest.mockResolvedValue({ identity: { id: "i1", status: "requested" }, csr_pem: csr, issue_idempotency_key: "k" });
  mock.transitionIdentity.mockResolvedValue({});
  mock.completeIssuanceRequest.mockResolvedValue({ ...request, status: "issued" });
  mock.singleOperator.mockResolvedValue({
    enabled: alone,
    available: true,
    sole_operator_standing: true,
    kinds: [{ kind: "certificates", operations: ["identity/issue"], may_approve_alone: alone, others_who_decide: [] }],
  });
}

async function walkToSubmit() {
  render(
    <AuthProvider>
      <AppQueryProvider>
        <MemoryRouter initialEntries={["/request?setup_issuer=private:ca1"]}>
          <RequestCredential />
        </MemoryRouter>
      </AppQueryProvider>
    </AuthProvider>,
  );
  const user = userEvent.setup();
  await screen.findByText("Make a rule for this authority");
  await user.type(screen.getByLabelText(/Domains/), "example.test");
  await user.click(screen.getByRole("button", { name: "Make the rule and go on" }));
  await waitFor(() => expect(mock.createProfile).toHaveBeenCalled());
  await user.click(await screen.findByRole("button", { name: "Next: name it" }));
  await user.type(await screen.findByLabelText(/Credential name/i), "shop.example.test");
  await user.selectOptions(screen.getByLabelText(/^Owner/), ownerId);
  await user.type(screen.getByLabelText(/Certificate signing request|CSR/i), csr);
  await user.click(screen.getByRole("button", { name: "Next: review" }));
  const submit = await screen.findByRole("button", { name: /Submit request/ });
  await waitFor(() => expect(submit).toBeEnabled());
  return { user, submit };
}

describe("the way from the first rule to a certificate", () => {
  beforeEach(() => vi.useRealTimers());

  it("makes the rule and the owner, then a person who works alone approves and issues in the same place", async () => {
    setup(true);
    const { user, submit } = await walkToSubmit();
    expect(mock.createOwner).toHaveBeenCalledWith(expect.objectContaining({ kind: "user", email: "dev@example.test", application_id: "example.test" }));
    expect(mock.createProfile).toHaveBeenCalledWith(
      expect.objectContaining({
        name: "first-rule",
        spec: expect.objectContaining({ allowed_dns_suffixes: ["example.test"], allowed_ekus: ["serverAuth"], max_validity: "2160h", managed_ca_id: "ca1" }),
      }),
    );
    await user.click(submit);
    await screen.findByText(/Issued for shop\.example\.test/);
    expect(mock.approveIssuanceRequest).toHaveBeenCalledWith("req-1", { singleOperator: true });
    expect(mock.completeIssuanceRequest).toHaveBeenCalledWith("req-1");
  });

  it("leaves the approval to the second person when two people work here", async () => {
    setup(false);
    const { user, submit } = await walkToSubmit();
    await user.click(submit);
    await screen.findByText(/awaiting approval/);
    expect(mock.approveIssuanceRequest).not.toHaveBeenCalled();
  });
});
