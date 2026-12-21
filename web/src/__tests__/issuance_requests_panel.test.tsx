import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { MemoryRouter } from "react-router-dom";
import { ApiError } from "@/lib/api";
import { IssuanceRequestsPanel } from "@/components/IssuanceRequestsPanel";
import { AppQueryProvider, useApiQuery } from "@/lib/query";
import { approvalRequestsQueryKey } from "@/lib/approvalQueue";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    issuanceRequests: vi.fn(),
    identityIssuanceResult: vi.fn(),
    retryFirstIssuance: vi.fn(),
    approveIssuanceRequest: vi.fn(),
    denyIssuanceRequest: vi.fn(),
    cancelIssuanceRequest: vi.fn(),
    prepareIssuanceRequest: vi.fn(),
    transitionIdentity: vi.fn(),
    completeIssuanceRequest: vi.fn(),
    ticketIntakeSchedules: vi.fn(),
    putTicketIntakeSchedule: vi.fn(),
  },
}));

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

describe("ticket-intake relay visibility", () => {
  beforeEach(() => {
    apiMock.issuanceRequests.mockReset().mockResolvedValue({ items: [], open: 0, guidance: "" });
    apiMock.approveIssuanceRequest.mockReset();
    apiMock.denyIssuanceRequest.mockReset();
    apiMock.cancelIssuanceRequest.mockReset();
    apiMock.prepareIssuanceRequest.mockReset();
    apiMock.transitionIdentity.mockReset();
    apiMock.completeIssuanceRequest.mockReset();
    apiMock.ticketIntakeSchedules.mockReset().mockResolvedValue({
      items: [
        {
          configured: true,
          name: "default",
          enabled: true,
          system: "servicenow",
          sn_table: "sc_req_item",
          last_error: "a dispatched ticket.sync job is still waiting",
          guidance: "A network relay executes the durable read; the control plane never dials ServiceNow.",
        },
      ],
    });
    apiMock.putTicketIntakeSchedule.mockReset();
  });

  it("reviews a Jira relay binding and retries an uncertain save with one idempotency key", async () => {
    apiMock.ticketIntakeSchedules.mockResolvedValue({ items: [] });
    apiMock.putTicketIntakeSchedule
      .mockRejectedValueOnce(new Error("response lost after submit"))
      .mockResolvedValueOnce({ configured: true, system: "jira", enabled: false, jira_project: "QA", guidance: "" });
    const user = userEvent.setup();
    render(
      <AppQueryProvider>
        <IssuanceRequestsPanel currentPrincipal={{ permissions: ["certs:read", "certs:write", "secrets:read"] }} />
      </AppQueryProvider>,
    );

    await user.click(await screen.findByRole("button", { name: "Configure ticket intake" }));
    await user.type(screen.getByLabelText("Schedule name"), "qa-requests");
    await user.selectOptions(screen.getByLabelText("Provider"), "jira");
    await user.type(screen.getByLabelText("Provider HTTPS URL"), "https://127.0.0.1:19995");
    await user.type(screen.getByLabelText("Secret reference"), "secret://qa-ticket-intake");
    await user.type(screen.getByLabelText("Jira project key"), "QA");
    await user.click(screen.getByRole("button", { name: "Next" }));
    await user.type(screen.getByLabelText("Subject field"), "summary");
    await user.type(screen.getByLabelText("Profile field"), "customfield_profile");
    await user.type(screen.getByLabelText("Requester field"), "reporter");
    await user.type(screen.getByLabelText("Owner email field"), "assignee.emailAddress");
    await user.click(screen.getByRole("button", { name: "Review ticket intake schedule" }));
    expect(screen.getByText((_, node) => node?.tagName === "P" && node.textContent === "Jira project key: QA")).toBeInTheDocument();
    expect(screen.getByText(/Paused; no scheduled read will start/)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Save reviewed ticket intake schedule" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("response lost after submit");
    await user.click(screen.getByRole("button", { name: "Save reviewed ticket intake schedule" }));
    await waitFor(() => expect(apiMock.putTicketIntakeSchedule).toHaveBeenCalledTimes(2));
    const [firstBody, firstKey] = apiMock.putTicketIntakeSchedule.mock.calls[0];
    const [retryBody, retryKey] = apiMock.putTicketIntakeSchedule.mock.calls[1];
    expect(firstBody).toEqual({
      name: "qa-requests",
      system: "jira",
      owner_field: "assignee.emailAddress",
      instance_url: "https://127.0.0.1:19995",
      token_ref: "secret://qa-ticket-intake",
      jira_project: "QA",
      subject_field: "summary",
      profile_field: "customfield_profile",
      requester_field: "reporter",
      interval_seconds: 3600,
      enabled: false,
    });
    expect(retryBody).toEqual(firstBody);
    expect(retryKey).toBe(firstKey);
    expect(await screen.findByRole("status")).toHaveTextContent("Ticket intake schedule saved");
  });

  it("does not offer schedule setup to a certificate reader", async () => {
    apiMock.ticketIntakeSchedules.mockResolvedValue({ items: [{ configured: true, name: "default", system: "servicenow", enabled: false, guidance: "" }] });
    render(
      <AppQueryProvider>
        <IssuanceRequestsPanel currentPrincipal={{ permissions: ["certs:read"] }} />
      </AppQueryProvider>,
    );
    expect(await screen.findByText((_, node) => node?.tagName === "P" && node.textContent?.includes("servicenow · Disabled") === true)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Configure ticket intake" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Edit ticket intake schedule" })).not.toBeInTheDocument();
  });

  it("does not offer schedule setup to a certificate writer without secret reference access", async () => {
    apiMock.ticketIntakeSchedules.mockResolvedValue({ items: [{ configured: true, name: "default", system: "servicenow", enabled: false, guidance: "" }] });
    render(
      <AppQueryProvider>
        <IssuanceRequestsPanel currentPrincipal={{ permissions: ["certs:read", "certs:write"] }} />
      </AppQueryProvider>,
    );
    expect(await screen.findByText((_, node) => node?.tagName === "P" && node.textContent?.includes("servicenow · Disabled") === true)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Configure ticket intake" })).not.toBeInTheDocument();
  });

  it("reviews the closed ServiceNow table and field mapping before any write", async () => {
    apiMock.ticketIntakeSchedules.mockResolvedValue({ items: [] });
    const user = userEvent.setup();
    render(
      <AppQueryProvider>
        <IssuanceRequestsPanel currentPrincipal={{ permissions: ["certs:read", "certs:write", "secrets:read"] }} />
      </AppQueryProvider>,
    );
    await user.click(await screen.findByRole("button", { name: "Configure ticket intake" }));
    expect(screen.getByRole("option", { name: "sc_req_item" })).toBeInTheDocument();
    expect(screen.getByRole("option", { name: "change_request" })).toBeInTheDocument();
    expect(screen.queryByLabelText("Jira project key")).not.toBeInTheDocument();
    await user.type(screen.getByLabelText("Provider HTTPS URL"), "https://127.0.0.1:19995");
    await user.type(screen.getByLabelText("Secret reference"), "secret://qa-ticket-snow");
    await user.type(screen.getByLabelText("Schedule name"), "requests");
    await user.click(screen.getByRole("button", { name: "Next" }));
    await user.type(screen.getByLabelText("Subject field"), "short_description");
    await user.type(screen.getByLabelText("Profile field"), "u_certificate_profile");
    await user.type(screen.getByLabelText("Requester field"), "opened_by");
    await user.click(screen.getByRole("button", { name: "Review ticket intake schedule" }));
    expect(screen.getByText((_, node) => node?.tagName === "P" && node.textContent === "ServiceNow ticket table: sc_req_item")).toBeInTheDocument();
    expect(screen.getByText((_, node) => node?.tagName === "P" && node.textContent === "Subject field: short_description")).toBeInTheDocument();
    expect(apiMock.putTicketIntakeSchedule).not.toHaveBeenCalled();
  });

  it("shows the durable relay outcome even before a ticket opens a request", async () => {
    render(
      <AppQueryProvider>
        <IssuanceRequestsPanel />
      </AppQueryProvider>,
    );

    expect(await screen.findByRole("heading", { name: "Network relay" })).toBeInTheDocument();
    await screen.findByText("a dispatched ticket.sync job is still waiting");
    expect(apiMock.ticketIntakeSchedules).toHaveBeenCalledTimes(1);
    expect(screen.getByText((_, node) => node?.tagName === "P" && node.textContent === "servicenow · Enabled · Last run: —")).toBeInTheDocument();
    expect(screen.getByText("a dispatched ticket.sync job is still waiting")).toBeInTheDocument();
    expect(screen.getByText(/control plane never dials ServiceNow/)).toBeInTheDocument();
  });

  it("lets a distinct approver decide a real issuance request", async () => {
    const request = {
      id: "request-1",
      tenant_id: "tenant-1",
      subject: "qa-design-partner-mtls",
      owner_id: "owner-1",
      profile: "service-mtls-30d:1",
      issuer: { source: "external" as const, id: "request-external-ca", name: "Request test DigiCert" },
      csr_identifiers: {
        common_name: "service.prod.example.test",
        dns_names: ["service.prod.example.test"],
        ip_addresses: [],
        email_addresses: [],
        uris: [],
        requested_ekus: ["serverAuth"],
        key_algorithm: "ECDSA",
        spki_sha256: "public-key-digest",
        csr_sha256: "request-digest",
      },
      requester: "demo-admin",
      status: "requested" as const,
      expires_at: "2026-08-21T00:00:00Z",
      created_at: "2026-08-20T00:00:00Z",
    };
    apiMock.issuanceRequests.mockResolvedValue({ items: [request], open: 1, guidance: "Independent approval required." });
    apiMock.approveIssuanceRequest.mockResolvedValue({ ...request, status: "approved", decided_by: "se-demo-operator" });
    const user = userEvent.setup();

    render(
      <AppQueryProvider>
        <IssuanceRequestsPanel currentPrincipal={{ subject: "se-demo-operator", email: "se-demo-operator@trstctl.local", permissions: ["certs:issue"] }} />
      </AppQueryProvider>,
    );

    expect(await screen.findByText(/Certificate authority: Request test DigiCert \(external:request-external-ca\)/)).toBeInTheDocument();
    expect(screen.getAllByText("service.prod.example.test")).toHaveLength(2);
    expect(screen.getByText("request-digest")).toBeInTheDocument();

    await user.click(await screen.findByRole("button", { name: "Approve qa-design-partner-mtls" }));

    expect(apiMock.approveIssuanceRequest).toHaveBeenCalledWith("request-1");
    expect(await screen.findByRole("status")).toHaveTextContent("Approval recorded for qa-design-partner-mtls");
    expect(screen.queryByRole("button", { name: "Approve qa-design-partner-mtls" })).not.toBeInTheDocument();
  });

  it("keeps self-approval blocked while letting a requester withdraw their own request", async () => {
    const request = {
      id: "request-2",
      tenant_id: "tenant-1",
      subject: "own-request",
      owner_id: "owner-1",
      requester: "demo-admin",
      status: "requested" as const,
      expires_at: "2026-08-21T00:00:00Z",
      created_at: "2026-08-20T00:00:00Z",
    };
    apiMock.issuanceRequests.mockResolvedValue({ items: [request], open: 1, guidance: "Independent approval required." });
    apiMock.cancelIssuanceRequest.mockResolvedValue({ ...request, status: "cancelled" });
    const user = userEvent.setup();

    render(
      <AppQueryProvider>
        <IssuanceRequestsPanel currentPrincipal={{ subject: "demo-admin", email: "demo-admin@trstctl.local", permissions: ["certs:request"] }} />
      </AppQueryProvider>,
    );

    expect(await screen.findByText("own-request")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Approve own-request" })).not.toBeInTheDocument();
    expect(screen.getByText(/You opened this request, so a different person must approve or deny it/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Withdraw own-request" }));
    expect(apiMock.cancelIssuanceRequest).toHaveBeenCalledWith("request-2");
    expect(await screen.findByRole("status")).toHaveTextContent("Request withdrawn for own-request");
  });

  it("turns an approved request into signer-backed issued evidence through the guarded identity path", async () => {
    const request = {
      id: "request-issued",
      tenant_id: "tenant-1",
      subject: "qa-design-partner-mtls",
      owner_id: "owner-1",
      profile: "service-mtls-30d:1",
      requester: "demo-admin",
      decided_by: "security-reviewer",
      status: "approved" as const,
      expires_at: "2026-08-21T00:00:00Z",
      created_at: "2026-08-20T00:00:00Z",
    };
    apiMock.issuanceRequests.mockResolvedValue({ items: [request], open: 0, guidance: "Approval is not issuance." });
    apiMock.prepareIssuanceRequest.mockResolvedValue({
      request: { ...request, identity_id: "identity-issued" },
      identity: {
        id: "identity-issued",
        tenant_id: "tenant-1",
        kind: "x509_certificate",
        name: request.subject,
        owner_id: request.owner_id,
        status: "requested",
        attributes: {},
      },
      csr_pem: "-----BEGIN CERTIFICATE REQUEST-----\npublic-csr\n-----END CERTIFICATE REQUEST-----",
      issue_idempotency_key: "issuance-request-issue:request-issued",
    });
    apiMock.transitionIdentity.mockResolvedValue({ id: "identity-issued", status: "issued" });
    apiMock.completeIssuanceRequest.mockResolvedValue({
      ...request,
      identity_id: "identity-issued",
      status: "issued",
      issued_by: "se-demo-operator",
      issued_at: "2026-08-20T01:00:00Z",
    });
    const user = userEvent.setup();
    const readQueue = vi.fn().mockResolvedValueOnce(["pending-command"]).mockResolvedValue([]);
    function QueueCount() {
      const queue = useApiQuery<string[]>(approvalRequestsQueryKey, readQueue);
      return <span aria-label="Pending operation approvals">{queue.data?.length ?? "loading"}</span>;
    }

    render(
      <AppQueryProvider>
        <QueueCount />
        <IssuanceRequestsPanel currentPrincipal={{ subject: "se-demo-operator", permissions: ["certs:issue", "identities:write"] }} />
      </AppQueryProvider>,
    );

    await waitFor(() => expect(screen.getByLabelText("Pending operation approvals")).toHaveTextContent("1"));
    await user.click(await screen.findByRole("button", { name: "Issue certificate for qa-design-partner-mtls" }));

    expect(apiMock.prepareIssuanceRequest).toHaveBeenCalledWith("request-issued");
    expect(apiMock.transitionIdentity).toHaveBeenCalledWith(
      "identity-issued",
      "issued",
      "fulfill approved issuance request request-issued",
      expect.stringContaining("CERTIFICATE REQUEST"),
      "issuance-request-issue:request-issued",
    );
    expect(apiMock.completeIssuanceRequest).toHaveBeenCalledWith("request-issued");
    expect(await screen.findByRole("status")).toHaveTextContent("Certificate issued for qa-design-partner-mtls");
    expect(screen.getByText(/Issued by se-demo-operator/)).toBeInTheDocument();
    await waitFor(() => expect(screen.getByLabelText("Pending operation approvals")).toHaveTextContent("0"));
    expect(readQueue).toHaveBeenCalledTimes(2);
  });

  it.each([
    ["external_ca_profile_refused", "issuing", "Do not deploy it or submit another request"],
    ["external_ca_profile_refused", "issuance_failed", "verify revocation"],
    ["external_ca_vault_access_denied", "issuance_failed", "Vault denied access"],
    ["external_ca_vault_request_refused", "issuance_failed", "Vault rejected the request"],
    ["external_ca_vault_route_missing", "issuance_failed", "Vault could not find the signing route"],
    ["external_ca_vault_result_unconfirmed", "issuing", "Vault may already have signed"],
  ])("shows %s separately from approval and rechecks without signing", async (code, phase, detail) => {
    const request = {
      id: "vault-request",
      tenant_id: "tenant-1",
      subject: "orders.test",
      requester: "operator",
      status: "approved",
      identity_id: "identity-1",
      issuance_status: phase,
      issuance_failure_code: code,
      issuer: { source: "external", id: "orders", name: "Orders Vault" },
      expires_at: "2026-08-21T00:00:00Z",
      created_at: "2026-08-20T00:00:00Z",
    };
    apiMock.issuanceRequests.mockResolvedValue({ items: [request], open: 0, guidance: "" });
    const user = userEvent.setup();
    render(
      <MemoryRouter>
        <AppQueryProvider>
          <IssuanceRequestsPanel currentPrincipal={{ subject: "reviewer", permissions: ["certs:issue", "identities:write", "identities:read"] }} />
        </AppQueryProvider>
      </MemoryRouter>,
    );
    expect(await screen.findByText(detail, { exact: false })).toBeVisible();
    expect(screen.getByText("approved")).toBeVisible();
    expect(screen.queryByRole("button", { name: /issue certificate|retry issuance/i })).toBeNull();
    expect(screen.getByRole("link", { name: /open identity/i })).toHaveAttribute("href", "/identities?identity=identity-1");
    const reads = apiMock.issuanceRequests.mock.calls.length;
    const check = screen.getByRole("button", { name: "Check signing status for orders.test" });
    expect(check).toHaveClass("max-w-full", "h-auto", "whitespace-normal", "wrap-anywhere");
    expect(check).not.toHaveClass("whitespace-nowrap");
    await user.click(check);
    await waitFor(() => expect(apiMock.issuanceRequests.mock.calls.length).toBeGreaterThan(reads));
    expect(apiMock.prepareIssuanceRequest).not.toHaveBeenCalled();
    expect(apiMock.transitionIdentity).not.toHaveBeenCalled();
    expect(apiMock.completeIssuanceRequest).not.toHaveBeenCalled();
  });

  it.each([
    ["external_ca_vault_result_unconfirmed", "issuing", true],
    ["external_ca_vault_access_denied", "issuance_failed", true],
    ["external_ca_profile_refused", "issuance_failed", false],
    ["external_ca_provider_failed", "issuance_failed", false],
    ["external_ca_vault_route_missing", "issued", false],
  ])("binds an audit lookup to the Vault observation %s in %s", async (code, phase, visible) => {
    const ref = "trstctl-v1-" + "b".repeat(64);
    const request = {
      id: "vault-observed",
      tenant_id: "tenant-1",
      subject: "orders.test",
      requester: "operator",
      status: "approved",
      identity_id: "identity-1",
      issuance_status: phase,
      issuance_failure_code: code,
      issuer: { source: "external", id: "orders", name: "Orders Vault" },
      vault_audit_reference: ref,
      expires_at: "2026-08-21T00:00:00Z",
      created_at: "2026-08-20T00:00:00Z",
    };
    apiMock.issuanceRequests.mockResolvedValue({
      items: [request, { ...request, id: "bad-ref", subject: "other.test", vault_audit_reference: ref + " untrusted-detail" }],
      open: 0,
      guidance: "",
    });
    render(
      <MemoryRouter>
        <AppQueryProvider>
          <IssuanceRequestsPanel currentPrincipal={{ subject: "reviewer", permissions: ["certs:read"] }} />
        </AppQueryProvider>
      </MemoryRouter>,
    );
    expect((await screen.findAllByText("approved")).length).toBeGreaterThan(0);
    if (visible) {
      expect(screen.getByText(ref)).toBeVisible();
      expect(screen.getAllByRole("region", { name: "Approved certificate request" })).toHaveLength(2);
      const user = userEvent.setup();
      await user.click(screen.getByRole("button", { name: /copy vault audit reference/i }));
      expect(await navigator.clipboard.readText()).toBe(ref);
      expect(screen.getByText(/X-Correlation-Id/)).toBeVisible();
      expect(screen.getByText(/missing entry/i)).toBeVisible();
    } else {
      expect(screen.queryByText(ref)).toBeNull();
    }
    expect(screen.queryByText(/untrusted-detail/)).toBeNull();
    expect(apiMock.transitionIdentity).not.toHaveBeenCalled();
  });

  it.each(["verified", "changed", "malformed", "no-write", "unknown"])(
    "requires a separate decision for a Vault signing retry when the receipt is %s",
    async (mode) => {
      const user = userEvent.setup();
      const request = {
        id: "vault-refusal",
        tenant_id: "tenant-1",
        subject: "orders.test",
        requester: "app",
        status: "approved",
        identity_id: "order-id",
        issuer: { source: "external", id: "vault-1" },
        issuance_status: "issuance_failed",
        issuance_failure_code: mode === "unknown" ? "external_ca_vault_result_unconfirmed" : "external_ca_vault_request_refused",
        vault_audit_reference: "trstctl-v1-" + "2".repeat(64),
      };
      const key = "issuance-request-issue:vault-refusal";
      const pin = mode === "malformed" ? "invalid" : "f".repeat(64);
      const result = (digest: string) => ({
        identity_id: request.identity_id,
        request_key: key,
        state: "failed",
        issuance_failure_code: request.issuance_failure_code,
        delivery: { status: "failed", attempts: 10 },
        retry: { allowed: true, reason: "Vault refusal evidence is available", vault_refusal_sha256: digest },
      });
      apiMock.issuanceRequests.mockResolvedValue({ items: [request], open: 0, guidance: "" });
      apiMock.identityIssuanceResult
        .mockReset()
        .mockResolvedValueOnce(result(pin))
        .mockResolvedValue(result("e".repeat(64)));
      apiMock.retryFirstIssuance.mockReset().mockRejectedValueOnce(new Error("uncertain")).mockResolvedValue({
        identity_id: request.identity_id,
        request_key: key,
        attempts: 10,
        state: "pending",
        attempt_grant: 1,
        retry_event_id: "new-signature",
      });
      const permissions = ["certs:read", "certs:issue", ...(mode === "no-write" ? [] : ["identities:write"])];
      render(
        <MemoryRouter>
          <AppQueryProvider>
            <IssuanceRequestsPanel scope="signing" currentPrincipal={{ subject: "issuer", permissions }} />
          </AppQueryProvider>
        </MemoryRouter>,
      );
      const read = await screen.findByRole("button", { name: /check recovery evidence for orders.test/i });
      await user.click(read);
      expect(screen.queryByRole("button", { name: /Request one recovery attempt/i })).toBeNull();
      if (mode === "malformed" || mode === "unknown" || mode === "no-write") {
        expect(await screen.findByText(mode === "no-write" ? /identity write permission/i : /could not confirm recovery evidence/i)).toBeVisible();
        expect(screen.queryByRole("textbox", { name: /reason for recovery/i })).toBeNull();
        expect(apiMock.retryFirstIssuance).not.toHaveBeenCalled();
        return;
      }
      const submit = await screen.findByRole("button", { name: /Authorize one signing attempt/i });
      await user.type(screen.getByRole("textbox", { name: /Reason for recovery/i }), "Restored the approved EC role");
      expect(submit).toBeDisabled();
      expect(apiMock.retryFirstIssuance).not.toHaveBeenCalled();
      await user.click(screen.getByRole("checkbox", { name: /I confirmed the cause/i }));
      await user.click(submit);
      const repeat = await screen.findByRole("button", { name: /Repeat the same recovery request/i });
      expect(apiMock.retryFirstIssuance).toHaveBeenCalledTimes(1);
      if (mode === "changed") {
        await user.click(read);
        expect(await screen.findByText(/could not confirm recovery evidence/i)).toBeVisible();
        expect(screen.queryByRole("button", { name: /Authorize one signing attempt|Repeat the same recovery request/i })).toBeNull();
        expect(apiMock.retryFirstIssuance).toHaveBeenCalledTimes(1);
        return;
      }
      await user.click(repeat);
      expect(await screen.findByText(/Signing retry requested for orders.test/i)).toBeVisible();
      expect(apiMock.retryFirstIssuance).toHaveBeenCalledTimes(2);
      const [first, second] = apiMock.retryFirstIssuance.mock.calls;
      expect(first).toEqual([
        "order-id",
        { request_key: key, reason: "Restored the approved EC role", vault_refusal_sha256: pin },
        expect.any(String),
        { tenant_id: "tenant-1", subject: "issuer" },
      ]);
      expect(second).toEqual(first);
      expect(apiMock.transitionIdentity).not.toHaveBeenCalled();
    },
  );

  it.each(["verified", "mismatched", "missing", "reader"])("keeps Vault recovery tied to the failed approval when evidence is %s", async (mode) => {
    const user = userEvent.setup();
    const request = {
      id: "failed-order",
      tenant_id: "tenant-1",
      subject: "orders.test",
      requester: "app",
      status: "approved",
      identity_id: "order-id",
      issuer: { source: "external", id: "vault-1" },
      issuance_status: "issuance_failed",
      issuance_failure_code: "external_ca_vault_result_unconfirmed",
      vault_audit_reference: "trstctl-v1-" + "c".repeat(64),
    };
    const requestKey = "issuance-request-issue:failed-order";
    apiMock.issuanceRequests.mockResolvedValue({ items: [request], open: 0, guidance: "" });
    apiMock.identityIssuanceResult.mockReset().mockResolvedValue({
      identity_id: "order-id",
      request_key: mode === "mismatched" ? "other" : requestKey,
      state: "failed",
      issuance_failure_code: request.issuance_failure_code,
      delivery: { status: "failed", attempts: 10 },
      retry: { allowed: mode !== "missing", reason: "Original issuer receipt reviewed" },
    });
    apiMock.retryFirstIssuance
      .mockReset()
      .mockRejectedValueOnce(new Error("unavailable"))
      .mockResolvedValue({ identity_id: "order-id", request_key: requestKey, attempts: 10, state: "pending", attempt_grant: 1, retry_event_id: "grant-1" });
    const permissions = mode === "reader" ? ["certs:read"] : ["certs:read", "certs:issue", "identities:write"];
    render(
      <MemoryRouter>
        <AppQueryProvider>
          <IssuanceRequestsPanel scope="signing" currentPrincipal={{ subject: "issuer", permissions }} />
        </AppQueryProvider>
      </MemoryRouter>,
    );
    expect(await screen.findByText("approved")).toBeVisible();
    const button = { name: /check recovery evidence for orders.test/i };
    expect(apiMock.identityIssuanceResult).not.toHaveBeenCalled();
    if (mode === "reader") {
      expect(screen.queryByRole("button", button)).toBeNull();
      return;
    }
    await user.click(screen.getByRole("button", button));
    await waitFor(() => expect(apiMock.identityIssuanceResult).toHaveBeenCalledWith("order-id", requestKey));
    expect(apiMock.retryFirstIssuance).not.toHaveBeenCalled();
    if (mode === "mismatched") {
      expect(await screen.findByText(/could not confirm recovery evidence/i)).toBeVisible();
      expect(screen.queryByText(/Original issuer receipt reviewed/)).toBeNull();
      return;
    }
    expect(await screen.findByText(/Original issuer receipt reviewed/)).toBeVisible();
    if (mode === "missing") {
      expect(screen.queryByRole("button", { name: /Request one recovery attempt/i })).toBeNull();
      return;
    }
    await user.type(screen.getByRole("textbox", { name: /Reason for recovery/i }), "Checked original Vault certificate");
    await user.click(screen.getByRole("button", { name: /Request one recovery attempt/i }));
    const repeat = await screen.findByRole("button", { name: /Repeat the same recovery request/i });
    await user.click(repeat);
    expect(await screen.findByText(/Recovery requested for orders.test/i)).toBeVisible();
    expect(apiMock.retryFirstIssuance).toHaveBeenCalledTimes(2);
    const [first, second] = apiMock.retryFirstIssuance.mock.calls;
    expect(first).toEqual([
      "order-id",
      { reason: "Checked original Vault certificate", request_key: requestKey },
      expect.any(String),
      { tenant_id: "tenant-1", subject: "issuer" },
    ]);
    expect(second).toEqual(first);
    expect(apiMock.transitionIdentity).not.toHaveBeenCalled();
    expect(apiMock.completeIssuanceRequest).not.toHaveBeenCalled();
  });

  it("keeps a failed approved request recoverable and retries with the same issuance identity", async () => {
    const request = {
      id: "request-retry",
      tenant_id: "tenant-1",
      subject: "retry-safe-mtls",
      owner_id: "owner-1",
      profile: "service-mtls-30d:1",
      requester: "demo-admin",
      decided_by: "security-reviewer",
      status: "approved" as const,
      expires_at: "2026-08-21T00:00:00Z",
      created_at: "2026-08-20T00:00:00Z",
    };
    const preparation = {
      request: { ...request, identity_id: "identity-retry" },
      identity: {
        id: "identity-retry",
        tenant_id: "tenant-1",
        kind: "x509_certificate",
        name: request.subject,
        owner_id: request.owner_id,
        status: "requested",
        attributes: {},
      },
      csr_pem: "-----BEGIN CERTIFICATE REQUEST-----\npublic-csr\n-----END CERTIFICATE REQUEST-----",
      issue_idempotency_key: "issuance-request-issue:request-retry",
    };
    apiMock.issuanceRequests.mockResolvedValue({ items: [request], open: 0, guidance: "Approval is not issuance." });
    apiMock.prepareIssuanceRequest.mockResolvedValue(preparation);
    apiMock.transitionIdentity
      .mockRejectedValueOnce(new Error("signer temporarily unavailable"))
      .mockResolvedValueOnce({ id: "identity-retry", status: "issued" });
    apiMock.completeIssuanceRequest.mockResolvedValue({
      ...request,
      identity_id: "identity-retry",
      status: "issued",
      issued_by: "se-demo-operator",
      issued_at: "2026-08-20T01:00:00Z",
    });
    const user = userEvent.setup();

    render(
      <AppQueryProvider>
        <IssuanceRequestsPanel currentPrincipal={{ subject: "se-demo-operator", permissions: ["certs:issue", "identities:write"] }} />
      </AppQueryProvider>,
    );

    await user.click(await screen.findByRole("button", { name: "Issue certificate for retry-safe-mtls" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("signer temporarily unavailable");
    expect(screen.getByText(/request and approval are still saved/i)).toBeInTheDocument();
    expect(screen.getByText(/same request identity and issuance key/i)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Retry safely for retry-safe-mtls" }));

    expect(apiMock.prepareIssuanceRequest).toHaveBeenCalledTimes(2);
    expect(apiMock.transitionIdentity).toHaveBeenCalledTimes(2);
    expect(apiMock.transitionIdentity.mock.calls[0]).toEqual(apiMock.transitionIdentity.mock.calls[1]);
    expect(apiMock.transitionIdentity.mock.calls[1]?.[4]).toBe("issuance-request-issue:request-retry");
    expect(await screen.findByRole("status")).toHaveTextContent("Certificate issued for retry-safe-mtls");
  });

  it("does not offer certificate decisions to a read-only requester role", async () => {
    apiMock.issuanceRequests.mockResolvedValue({
      open: 1,
      guidance: "Independent approval required.",
      items: [
        {
          id: "request-3",
          tenant_id: "tenant-1",
          subject: "somebody-elses-request",
          owner_id: "owner-1",
          requester: "demo-admin",
          status: "requested",
          expires_at: "2026-08-21T00:00:00Z",
          created_at: "2026-08-20T00:00:00Z",
        },
      ],
    });

    render(
      <AppQueryProvider>
        <IssuanceRequestsPanel currentPrincipal={{ subject: "payments-bot", email: "payments-bot@trstctl.local", permissions: ["certs:request"] }} />
      </AppQueryProvider>,
    );

    expect(await screen.findByText("somebody-elses-request")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Approve somebody-elses-request/i })).not.toBeInTheDocument();
    expect(screen.getByText(/this session cannot approve or deny certificates/i)).toBeInTheDocument();
  });

  it("requires and records an actionable denial reason", async () => {
    const request = {
      id: "request-4",
      tenant_id: "tenant-1",
      subject: "unsafe-name",
      owner_id: "owner-1",
      requester: "demo-admin",
      status: "requested" as const,
      expires_at: "2026-08-21T00:00:00Z",
      created_at: "2026-08-20T00:00:00Z",
    };
    apiMock.issuanceRequests.mockResolvedValue({ items: [request], open: 1, guidance: "Independent approval required." });
    apiMock.denyIssuanceRequest.mockResolvedValue({
      ...request,
      status: "denied",
      decided_by: "se-demo-operator",
      decision_reason: "Name does not match the approved service inventory.",
    });
    const user = userEvent.setup();

    render(
      <AppQueryProvider>
        <IssuanceRequestsPanel currentPrincipal={{ subject: "se-demo-operator", permissions: ["certs:issue"] }} />
      </AppQueryProvider>,
    );

    await user.click(await screen.findByRole("button", { name: "Deny unsafe-name" }));
    const submit = screen.getByRole("button", { name: "Record denial" });
    expect(submit).toBeDisabled();
    await user.type(screen.getByLabelText("Why is this request denied?"), "Name does not match the approved service inventory.");
    await user.click(submit);

    expect(apiMock.denyIssuanceRequest).toHaveBeenCalledWith("request-4", "Name does not match the approved service inventory.");
    expect(await screen.findByRole("status")).toHaveTextContent("Request denied for unsafe-name");
  });
  it("replaces a permanently refused pinned profile instead of offering the same failed retry", async () => {
    const request = {
      id: "request-permanent",
      tenant_id: "tenant-1",
      subject: "permanent.example.test",
      owner_id: "owner-1",
      profile: "short:1",
      requester: "requester",
      decided_by: "reviewer",
      status: "approved" as const,
      expires_at: "2026-10-05T00:00:00Z",
      created_at: "2026-09-28T00:00:00Z",
    };
    apiMock.issuanceRequests.mockResolvedValue({ items: [request], open: 0, guidance: "Approval is not issuance." });
    apiMock.prepareIssuanceRequest.mockResolvedValue({
      request,
      identity: { id: "identity-permanent", status: "requested" },
      issue_idempotency_key: "fixed-key",
      csr_pem: "public CSR",
    });
    apiMock.transitionIdentity.mockRejectedValue(
      new ApiError(422, JSON.stringify({ detail: "The pinned rule has no usable lifetime.", retryable: false, recovery_required: "new_issuance_request" })),
    );
    apiMock.cancelIssuanceRequest.mockResolvedValue({ ...request, status: "cancelled" });
    const user = userEvent.setup();
    render(
      <MemoryRouter>
        <AppQueryProvider>
          <IssuanceRequestsPanel currentPrincipal={{ subject: "requester", permissions: ["certs:issue", "identities:write", "certs:request"] }} />
        </AppQueryProvider>
      </MemoryRouter>,
    );
    await user.click(await screen.findByRole("button", { name: "Issue certificate for permanent.example.test" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("The pinned rule has no usable lifetime.");
    expect(screen.queryByRole("button", { name: "Retry safely for permanent.example.test" })).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Start a new request for permanent.example.test" })).toHaveAttribute(
      "href",
      "/request?from_request=request-permanent",
    );
    expect(screen.getByRole("button", { name: "Withdraw permanent.example.test" })).toBeEnabled();
    expect(apiMock.transitionIdentity).toHaveBeenCalledTimes(1);
    expect(apiMock.completeIssuanceRequest).not.toHaveBeenCalled();
    expect(apiMock.cancelIssuanceRequest).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Withdraw permanent.example.test" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Request withdrawn for permanent.example.test");
    expect(screen.getByRole("link", { name: "Start a new request for permanent.example.test" })).toHaveAttribute(
      "href",
      "/request?from_request=request-permanent",
    );
    expect(screen.queryByRole("button", { name: "Issue certificate for permanent.example.test" })).not.toBeInTheDocument();
  });
  it("retains each refusal when another request succeeds and never copies another requester's approval", async () => {
    const rows = ["first", "second", "third"].map((id) => ({
      id,
      tenant_id: "tenant-1",
      subject: `${id}.example.test`,
      requester: id === "second" ? "other-person" : "requester",
      status: "approved" as const,
      decided_by: "reviewer",
      profile: "short:1",
      expires_at: "2026-10-05T00:00:00Z",
      created_at: "2026-09-28T00:00:00Z",
    }));
    apiMock.issuanceRequests.mockResolvedValue({ items: rows, open: 0, guidance: "" });
    apiMock.prepareIssuanceRequest.mockImplementation(async (id: string) => ({
      request: rows.find((row) => row.id === id),
      identity: { id, status: "requested" },
      issue_idempotency_key: `${id}-key`,
      csr_pem: "public CSR",
    }));
    apiMock.transitionIdentity
      .mockRejectedValueOnce(new ApiError(422, JSON.stringify({ retryable: false, recovery_required: "new_issuance_request" })))
      .mockRejectedValueOnce(new ApiError(422, JSON.stringify({ retryable: false, recovery_required: "new_issuance_request" })))
      .mockResolvedValueOnce({ id: "third", status: "issued" });
    apiMock.completeIssuanceRequest.mockResolvedValue({ ...rows[2], status: "issued" });
    const user = userEvent.setup();
    render(
      <MemoryRouter>
        <AppQueryProvider>
          <IssuanceRequestsPanel currentPrincipal={{ subject: "requester", permissions: ["certs:issue", "identities:write", "certs:request"] }} />
        </AppQueryProvider>
      </MemoryRouter>,
    );
    await user.click(await screen.findByRole("button", { name: "Issue certificate for first.example.test" }));
    await screen.findByRole("link", { name: "Start a new request for first.example.test" });
    await user.click(screen.getByRole("button", { name: "Issue certificate for second.example.test" }));
    expect(await screen.findByText(/Ask the original requester/)).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Start a new request for second.example.test" })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Issue certificate for third.example.test" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Certificate issued for third.example.test");
    expect(screen.getByRole("link", { name: "Start a new request for first.example.test" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /(?:Issue certificate|Retry safely) for (?:first|second)/ })).not.toBeInTheDocument();
    expect(apiMock.completeIssuanceRequest).toHaveBeenCalledExactlyOnceWith("third");
  });
});

describe("approved requests waiting for their certificate", () => {
  const approved = {
    id: "e3e96990-3b03-4ea8-a7f3-89887f5fa1f9",
    tenant_id: "b224b2e5-ad5c-4583-93fb-3d80b856de72",
    subject: "payments.svc",
    owner_id: "72c8608b-d6c7-42d7-a48a-20dbe832b8c5",
    profile: "payments-tls:1",
    requester: "pki-admin",
    justification: "TLS for the payments service listener",
    origin: "console",
    status: "approved" as const,
    decided_by: "pki-admin",
    sole_operator: true,
    created_at: "2026-12-21T03:47:50Z",
    expires_at: "2026-12-28T03:47:50Z",
  };

  it("counts an approved request that was never issued as needing the signing step", async () => {
    const { signingNeedsAttention } = await import("@/components/IssuanceRequestsPanel");
    expect(signingNeedsAttention(approved)).toBe(true);
    expect(signingNeedsAttention({ ...approved, status: "requested" })).toBe(false);
    expect(signingNeedsAttention({ ...approved, status: "issued", issuance_status: "issued" })).toBe(false);
    expect(signingNeedsAttention({ ...approved, issuance_status: "issuing" })).toBe(false);
    expect(signingNeedsAttention({ ...approved, issuance_status: "issuance_failed" })).toBe(true);
  });

  it("shows the issue action at the top of Approvals instead of only in history", async () => {
    apiMock.issuanceRequests.mockReset().mockResolvedValue({ items: [approved], open: 0, guidance: "" });
    render(
      <MemoryRouter>
        <AppQueryProvider>
          <IssuanceRequestsPanel scope="signing" currentPrincipal={{ subject: "pki-admin", permissions: ["certs:read", "certs:issue", "identities:write"] }} />
        </AppQueryProvider>
      </MemoryRouter>,
    );
    expect(await screen.findByRole("heading", { name: "Approved requests to issue" })).toBeVisible();
    expect(await screen.findByRole("button", { name: "Issue certificate for payments.svc" })).toBeEnabled();
  });
});
