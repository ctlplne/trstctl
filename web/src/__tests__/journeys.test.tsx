import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { axe } from "vitest-axe";
import { MemoryRouter } from "react-router-dom";
import type { CapabilityView, CapabilityViewItem } from "@/lib/api-types.gen";
import { CapabilityFixtureProvider } from "@/lib/capabilities";
import { appRoutePaths } from "@/lib/navigation";
import { journeyDocUrl, journeys } from "@/lib/journeys";
import { journeyCensus, journeyCensusProof } from "@/lib/journeyCensus.gen";
import { AppQueryProvider } from "@/lib/query";
import { everyMessage } from "@/test/everyMessage";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    issuers: vi.fn(),
    tenantSetupChecklist: vi.fn(),
    identities: vi.fn(),
    certificatePage: vi.fn(),
    discoverySources: vi.fn(),
    discoveryRuns: vi.fn(),
    discoveryFindings: vi.fn(),
    profiles: vi.fn(),
    incidentExecutions: vi.fn(),
    agents: vi.fn(),
    secretPage: vi.fn(),
    members: vi.fn(),
    auditEvents: vi.fn(),
    issuanceRequest: vi.fn(),
    identityIssuanceResult: vi.fn(),
    getCertificate: vi.fn(),
  },
}));

vi.mock("@/lib/bootstrapApi", async (orig) => {
  const actual = await orig<typeof import("@/lib/bootstrapApi")>();
  return { ...actual, bootstrapApi: { ...actual.bootstrapApi, ...apiMock } };
});

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

const operator = vi.hoisted(() => ({ tenant_id: "qa", permissions: [] as string[] }));
vi.mock("@/auth/AuthProvider", async (orig) => ({
  ...(await orig<typeof import("@/auth/AuthProvider")>()),
  useAuth: () => ({ user: operator, preview: false }),
}));

import { Journeys } from "@/pages/Journeys";

/** The workspace tabs each recomposed page actually registers. A journey deep
 * link with an unknown ?tab silently lands on the default tab, which breaks
 * the "one click to the right place" promise — so the map is pinned here. */
const workspaceTabs: Record<string, string[]> = {
  "/certificates": ["inventory", "health", "crlct", "renewal"],
  "/secrets": ["store", "access", "sharing", "engines", "scanning", "sync"],
  "/discovery": ["findings", "sources", "schedules", "runs"],
};

const unavailableIncidentDetail = "This operation is not mounted because its runtime dependency is not configured.";

function capabilityItem(
  capabilityId: CapabilityViewItem["capability_id"],
  allowed: string[],
  unavailable: CapabilityViewItem["actions"]["unavailable"] = [],
): CapabilityViewItem {
  return {
    capability_id: capabilityId,
    name: `Fixture ${capabilityId}`,
    purpose: "Verify journey progress from served tenant state.",
    tool: "operations",
    classification: "primary",
    console_route: "/journeys",
    maturity: "partial_workflow",
    release_blocking: true,
    edition: "core",
    runtime_state: allowed.length > 0 ? (unavailable.length > 0 ? "partially_available" : "available") : "unavailable",
    authorization_state: allowed.length > 0 ? (unavailable.length > 0 ? "partial" : "full") : "none",
    dependency_state: "none",
    dependencies: [],
    stages: [{ name: "observe", completion: "complete" }],
    actions: { allowed, scoped: [], denied: [], unavailable },
  };
}

const journeyRuntime: CapabilityView = {
  schema_version: 2,
  contract_schema_version: 3,
  license: { tier: "community", state: "community" },
  enforcement_note: "The server checks every operation again when it executes.",
  operations: [],
  items: [
    capabilityItem("F4", ["listIssuers"]),
    capabilityItem("F59", ["listIdentities"]),
    capabilityItem("F1", ["listCertificates"]),
    capabilityItem("F2", ["listDiscoverySources", "listDiscoveryRuns", "listDiscoveryFindings"]),
    capabilityItem("F53", ["listProfiles"]),
    capabilityItem("F31", [], [{ operation_id: "listIncidentExecutions", code: "dependency_not_configured", detail: unavailableIncidentDetail }]),
    capabilityItem("F3", ["listAgents"]),
    capabilityItem("F63", ["listSecrets"]),
    capabilityItem("F8", ["listMembers"]),
    capabilityItem("F9", ["searchAudit"]),
  ],
};

function basePath(to: string): string {
  return to.split("?")[0] || "/";
}

describe("journey definitions stay wired end to end", () => {
  it("keeps every journey id a doc slug and every step key in the catalog", () => {
    const ids = journeys.map((journey) => journey.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect([...ids].sort()).toEqual(Object.keys(journeyCensus.journeys).sort());
    for (const journey of journeys) {
      expect(journey.id).toMatch(/^[a-z0-9-]+$/);
      expect(journeyDocUrl(journey)).toBe(`https://docs.trstctl.com/journeys/${journey.id}/`);
      expect(everyMessage[journey.titleKey], `missing ${journey.titleKey}`).toBeDefined();
      expect(everyMessage[journey.descriptionKey], `missing ${journey.descriptionKey}`).toBeDefined();
      const census = journeyCensusProof.journeys[journey.id];
      expect(census.status).toBe("served");
      for (const row of census.census_rows) {
        expect(row.status, `${journey.id}/${row.id} is not served`).toBe("served");
        expect(row.enforcement, `${journey.id}/${row.id} is not required`).toBe("required");
      }
      for (const step of journey.steps) {
        expect(everyMessage[step.titleKey], `missing ${step.titleKey}`).toBeDefined();
        expect(everyMessage[step.bodyMessage], `missing ${step.bodyMessage}`).toBeDefined();
        // Every step guides somewhere: a console page, a command, or both.
        expect(Boolean(step.to || step.command), `${journey.id}/${step.id} has neither a link nor a command`).toBe(true);
      }
    }
  });

  it("deep-links every console step to a registered route and a real workspace tab", () => {
    const registered = new Set<string>(appRoutePaths);
    for (const journey of journeys) {
      for (const step of journey.steps) {
        if (!step.to) continue;
        const path = basePath(step.to);
        expect(registered.has(path), `${journey.id}/${step.id} links to unregistered ${path}`).toBe(true);
        const tab = new URLSearchParams(step.to.split("?")[1] ?? "").get("tab");
        if (tab) {
          expect(workspaceTabs[path], `${journey.id}/${step.id} uses ?tab on a page without workspace tabs`).toBeDefined();
          expect(workspaceTabs[path], `${journey.id}/${step.id} links to unknown tab ${tab}`).toContain(tab);
        }
      }
    }
  });
});

describe("journeys hub", () => {
  beforeEach(() => {
    localStorage.clear();
    for (const mock of Object.values(apiMock)) mock.mockReset();
    operator.permissions = [];
    apiMock.issuers.mockResolvedValue([{ id: "iss-1", name: "Internal CA" }]);
    apiMock.identities.mockResolvedValue([]);
    apiMock.certificatePage.mockResolvedValue({ items: [] });
    apiMock.discoverySources.mockResolvedValue({ items: [] });
    apiMock.discoveryRuns.mockResolvedValue({ items: [] });
    apiMock.discoveryFindings.mockResolvedValue({ items: [] });
    apiMock.profiles.mockResolvedValue([]);
    apiMock.incidentExecutions.mockResolvedValue({ items: [] });
    apiMock.agents.mockResolvedValue([]);
    apiMock.secretPage.mockResolvedValue({ items: [] });
    apiMock.members.mockResolvedValue({ items: [] });
    apiMock.auditEvents.mockResolvedValue([]);
    apiMock.issuanceRequest.mockRejectedValue(new Error("Request not found"));
    apiMock.identityIssuanceResult.mockRejectedValue(new Error("No issuance result"));
    apiMock.getCertificate.mockRejectedValue(new Error("Certificate not found"));
  });

  function renderJourneys(initialEntry = "/journeys") {
    return render(
      <AppQueryProvider>
        <MemoryRouter initialEntries={[initialEntry]}>
          <Journeys />
        </MemoryRouter>
      </AppQueryProvider>,
    );
  }

  function renderJourneysWithRuntime(initialEntry = "/journeys") {
    return render(
      <AppQueryProvider>
        <CapabilityFixtureProvider view={journeyRuntime}>
          <MemoryRouter initialEntries={[initialEntry]}>
            <Journeys />
          </MemoryRouter>
        </CapabilityFixtureProvider>
      </AppQueryProvider>,
    );
  }

  it("counts completed setup separately from an independently approved certificate", async () => {
    const user = userEvent.setup();
    operator.permissions = ["access:read"];
    apiMock.tenantSetupChecklist.mockResolvedValue({ guide_complete: true, first_workload_certificate: true });
    renderJourneys();
    const card = screen.getByRole("button", { name: /First certificate/ });
    expect(await within(card).findByText("1 of 4 steps checked")).toBeInTheDocument();
    expect(await screen.findByText(/This workspace has issued its first workload certificate/)).toBeVisible();
    expect(screen.getByRole("heading", { name: "Request the credential" })).toBeVisible();
    expect(apiMock.issuanceRequest).not.toHaveBeenCalled();
    expect(apiMock.getCertificate).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Previous" }));
    expect(screen.getByText(/The server confirms that the setup guide is complete/)).toBeVisible();
    expect(screen.queryByRole("button", { name: /Undo/ })).not.toBeInTheDocument();
    apiMock.tenantSetupChecklist.mockRejectedValue(new Error("Unavailable"));
    await user.click(screen.getByRole("button", { name: "Refresh status" }));
    expect(await within(card).findByText("0 of 4 steps checked")).toBeInTheDocument();
    expect(screen.queryByText(/This workspace has issued its first workload certificate/)).not.toBeInTheDocument();
    expect(screen.queryByText(/The server confirms that the setup guide is complete/)).not.toBeInTheDocument();
  });

  it("distinguishes an issued workload certificate from completing the setup guide", async () => {
    operator.permissions = ["*"];
    apiMock.tenantSetupChecklist.mockResolvedValue({ guide_complete: false, first_workload_certificate: true });
    renderJourneys();
    expect(await screen.findByText(/This workspace has issued its first workload certificate/)).toBeVisible();
    expect(within(screen.getByRole("button", { name: /First certificate/ })).getByText("0 of 4 steps checked")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Complete the first-use guide" })).toBeVisible();
  });

  it("keeps workspace setup private when the viewer lacks permission", async () => {
    apiMock.tenantSetupChecklist.mockResolvedValue({ guide_complete: true, first_workload_certificate: true });
    renderJourneys();
    await waitFor(() => expect(screen.getByRole("button", { name: "Refresh status" })).toBeEnabled());
    expect(apiMock.tenantSetupChecklist).not.toHaveBeenCalled();
    expect(screen.queryByText(/This workspace has issued its first workload certificate/)).not.toBeInTheDocument();
  });

  it("refreshes evidence without resetting the operator's selected step", async () => {
    const user = userEvent.setup();
    renderJourneysWithRuntime("/journeys?j=automate-fleet-tls");
    await waitFor(() => expect(screen.getByRole("button", { name: "Refresh status" })).toBeEnabled());
    for (let i = 0; i < 6; i++) await user.click(screen.getByRole("button", { name: "Next" }));
    expect(screen.getByRole("heading", { name: "Revoke and retire" })).toBeInTheDocument();
    apiMock.certificatePage.mockResolvedValue({ items: [{ id: "new-certificate" }] });
    await user.click(screen.getByRole("button", { name: "Refresh status" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Refresh status" })).toBeEnabled());
    expect(screen.getByRole("heading", { name: "Revoke and retire" })).toBeInTheDocument();
    expect(within(screen.getByRole("button", { name: /First certificate/ })).getByText("0 of 4 steps checked")).toBeInTheDocument();
    expect(within(screen.getByRole("button", { name: /Automate fleet TLS/ })).getByText("0 of 7 steps checked")).toBeInTheDocument();
    // Switching journeys still starts at the first incomplete step, including
    // when returning to a journey that was navigated earlier.
    await user.click(screen.getByRole("button", { name: /First certificate/ }));
    expect(screen.getByRole("link", { name: /Take me there/ })).toHaveAttribute("href", "/wizard");
    await user.click(screen.getByRole("button", { name: /Automate fleet TLS/ }));
    expect(screen.getByRole("heading", { name: "Inspect the ACME surface" })).toBeInTheDocument();
  });

  it("keeps navigation made before the initial status response arrives", async () => {
    const user = userEvent.setup();
    let resolveCertificates!: (page: { items: { id: string }[] }) => void;
    apiMock.certificatePage.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveCertificates = resolve;
        }),
    );
    renderJourneysWithRuntime("/journeys?j=automate-fleet-tls");
    await screen.findByRole("heading", { name: "Inspect the ACME surface" });
    await user.click(screen.getByRole("button", { name: "Next" }));
    await act(async () => {
      resolveCertificates({ items: [{ id: "late-certificate" }] });
    });
    await waitFor(() => expect(screen.getByRole("button", { name: "Refresh status" })).toBeEnabled());
    expect(screen.getByRole("heading", { name: "Configure the DNS authenticator" })).toBeInTheDocument();
  });

  it("keeps a manually marked current step open during status refresh", async () => {
    const user = userEvent.setup();
    renderJourneysWithRuntime("/journeys?j=automate-fleet-tls");
    await waitFor(() => expect(screen.getByRole("button", { name: "Refresh status" })).toBeEnabled());
    await user.click(screen.getByRole("button", { name: "Mark reviewed locally" }));
    await user.click(screen.getByRole("button", { name: "Refresh status" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Refresh status" })).toBeEnabled());
    expect(screen.getByRole("heading", { name: "Inspect the ACME surface" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Clear local mark" })).toBeInTheDocument();
  });

  it("counts every step, detects served progress, and lets manual steps be marked done", async () => {
    const user = userEvent.setup();
    const { container } = renderJourneys();

    expect(await screen.findByRole("heading", { name: "Guided setup" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Previous" }));
    expect(screen.getByRole("heading", { name: "Complete the first-use guide" })).toBeInTheDocument();
    expect(screen.getAllByText(/an agent only when needed/i).length).toBeGreaterThan(0);
    await user.click(screen.getByRole("button", { name: "Next" }));

    // Engineering proof stays reachable once, without repeating a bright
    // shipped-wiring badge on all twelve outcome choices.
    // The count comes from the generated census, so match its shape (all passed)
    // instead of pinning a number that goes stale when a journey is added.
    const allPassed = /Verified path · shipped wiring (\d+)\/\1$/;
    expect(screen.getAllByText(allPassed)).toHaveLength(1);
    const proof = screen.getByText("How we tested this").closest("details");
    expect(proof).not.toHaveAttribute("open");
    expect(proof).toHaveTextContent(/Verified path · shipped wiring (\d+)\/\1/);
    expect(screen.getByRole("button", { name: /First certificate/ }).querySelector("[data-journey-census]")).not.toBeInTheDocument();

    // An issuer row alone is not proof that the wizard issued anything. The
    // first-use path stays open until a real certificate appears.
    const firstCert = screen.getByRole("button", { name: /First certificate/ });
    expect(await within(firstCert).findByText("0 of 4 steps checked")).toBeInTheDocument();
    expect(screen.getByText("Start here")).toBeInTheDocument();
    const morePaths = screen.getByText(`More guided paths (${journeys.length - 3})`).closest("details");
    expect(morePaths).not.toHaveAttribute("open");
    expect(morePaths).toContainElement(screen.getByRole("button", { name: /Automate fleet TLS/ }));
    expect(firstCert.querySelector(".line-clamp-2")).not.toBeInTheDocument();
    expect(screen.getByTestId("compact-step-progress").querySelector(".truncate")).not.toBeInTheDocument();
    expect(screen.getByTestId("full-step-progress").querySelector(".truncate")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Continue journey" }));
    expect(document.activeElement).toHaveAttribute("id", "journey-workspace");

    // Command-heavy journeys count all steps too (no more "0 of 0").
    await user.click(screen.getByText(`More guided paths (${journeys.length - 3})`));
    expect(morePaths).toHaveAttribute("open");
    const fleet = screen.getByRole("button", { name: /Automate fleet TLS/ });
    expect(within(fleet).getByText("0 of 7 steps checked")).toBeInTheDocument();

    await user.click(fleet);
    expect(screen.getByRole("heading", { name: "Inspect the ACME surface" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Take me there/ })).toHaveAttribute("href", "/protocols");

    // Walk to the certbot command step: copy-ready command, no console link.
    await user.click(screen.getByRole("button", { name: "Next" }));
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(screen.getByRole("heading", { name: "Point an ACME client at the directory" })).toBeInTheDocument();
    expect(screen.getByText(/certbot certonly/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Copy command/ })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /Take me there/ })).not.toBeInTheDocument();

    // Manual completion updates the card's progress and persists locally.
    await user.click(screen.getByRole("button", { name: "Mark reviewed locally" }));
    expect(within(screen.getByRole("button", { name: /Automate fleet TLS/ })).getByText("1 of 7 steps checked")).toBeInTheDocument();
    expect(localStorage.getItem("trstctl-journey-progress")).toContain("automate-fleet-tls:certbot");

    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(screen.getByRole("heading", { name: "Install the client certificate" })).toBeInTheDocument();
    expect(screen.getByText(/sudo nginx -t/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(screen.getByRole("heading", { name: "Verify the actual endpoint" })).toBeInTheDocument();
    expect(screen.getByText(/openssl s_client/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(screen.getByRole("heading", { name: "Schedule and observe renewal" })).toBeInTheDocument();
    expect(screen.getByText(/certbot renew --cert-name/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(screen.getByRole("heading", { name: "Revoke and retire" })).toBeInTheDocument();
    expect(screen.getByText(/--reason cessationofoperation/)).toBeInTheDocument();
    expect(within(screen.getByRole("button", { name: /Automate fleet TLS/ })).getByText("1 of 7 steps checked")).toBeInTheDocument();

    // Every journey links to its published walkthrough on the docs site.
    const docLink = screen.getByRole("link", { name: "https://docs.trstctl.com/journeys/automate-fleet-tls/" });
    expect(docLink).toHaveAttribute("href", "https://docs.trstctl.com/journeys/automate-fleet-tls/");
    expect(docLink).toHaveAttribute("target", "_blank");

    expect(await axe(container)).toHaveNoViolations();
  });

  it("does not count an unrelated identity and certificate as an approved first-certificate request", async () => {
    apiMock.issuers.mockResolvedValue([]);
    apiMock.identities.mockResolvedValue([{ id: "identity-1", name: "first-service" }]);
    apiMock.certificatePage.mockResolvedValue({ items: [{ id: "certificate-1", subject: "first-service" }] });

    renderJourneys();

    const firstCert = screen.getByRole("button", { name: /First certificate/ });
    expect(await within(firstCert).findByText("0 of 4 steps checked")).toBeInTheDocument();
    expect(apiMock.issuanceRequest).not.toHaveBeenCalled();
  });

  it("labels a submitted request without claiming its decision or certificate already exists", async () => {
    const user = userEvent.setup();
    const id = "11111111-1111-4111-8111-111111111113";
    apiMock.issuanceRequest.mockResolvedValue({ id, status: "requested", requester: "eval-admin" });
    renderJourneys(`/journeys?j=first-certificate&request=${id}`);
    expect(await within(screen.getByRole("button", { name: /First certificate/ })).findByText("1 of 4 steps checked")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Previous" }));
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(screen.getByRole("heading", { name: "Request the credential" })).toBeInTheDocument();
    expect(screen.getByText("Checked against this request's recorded evidence for this step.")).toBeInTheDocument();
    expect(apiMock.identityIssuanceResult).not.toHaveBeenCalled();
    expect(apiMock.getCertificate).not.toHaveBeenCalled();
  });

  it("tracks one request through independent approval and its exact inventoried certificate", async () => {
    const user = userEvent.setup();
    const id = "11111111-1111-4111-8111-111111111111";
    apiMock.issuanceRequest.mockResolvedValue({
      id,
      status: "issued",
      requester: "requester@example.test",
      decided_by: "approver@example.test",
      decided_at: "2026-10-07T00:00:00Z",
      identity_id: "identity-1",
    });
    apiMock.identityIssuanceResult.mockResolvedValue({
      state: "issued",
      identity_id: "identity-1",
      request_key: `issuance-request-issue:${id}`,
      certificate: { id: "certificate-1" },
    });
    apiMock.getCertificate.mockResolvedValue({ id: "certificate-1", identity_ids: ["identity-1"], status: "active" });
    renderJourneys(`/journeys?j=first-certificate&request=${id}`);
    const card = screen.getByRole("button", { name: /First certificate/ });
    expect(await within(card).findByText("3 of 4 steps checked")).toBeInTheDocument();
    expect(apiMock.issuanceRequest).toHaveBeenCalledWith(id);
    expect(apiMock.identityIssuanceResult).toHaveBeenCalledWith("identity-1", `issuance-request-issue:${id}`);
    expect(apiMock.getCertificate).toHaveBeenCalledWith("certificate-1");
    await user.click(screen.getByRole("button", { name: "Previous" }));
    expect(screen.getByRole("heading", { name: "Complete the first-use guide" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Mark reviewed locally" }));
    expect(within(card).getByText("4 of 4 steps checked")).toBeInTheDocument();
  });

  const tracked = "11111111-1111-4111-8111-111111111114";
  const leaf = { id: "leaf-1", identity_ids: ["identity-1"], status: "active", fingerprint: "a".repeat(64) };
  function trackIssued() {
    apiMock.issuanceRequest.mockResolvedValue({
      id: tracked,
      status: "issued",
      requester: "alice",
      decided_by: "bob",
      decided_at: "2026-10-07T00:00:00Z",
      identity_id: "identity-1",
    });
    apiMock.identityIssuanceResult.mockResolvedValue({
      state: "issued",
      identity_id: "identity-1",
      request_key: `issuance-request-issue:${tracked}`,
      certificate: leaf,
    });
    apiMock.getCertificate.mockResolvedValue(leaf);
  }

  it.each([
    [{ status: "revoked" }, "This certificate was revoked."],
    [{ lifecycle_status: "revoked", status: "expired" }, "This certificate was revoked."],
    [{ status: "expired" }, "This certificate has expired."],
    [{ status: "superseded" }, "This certificate was replaced."],
    [{ status: "not_yet_valid" }, "This certificate is not valid yet."],
    [{ revocation_pending: true }, "Revocation is pending."],
  ] as const)("keeps issuance history and warns about the current certificate for %o", async (details, text) => {
    trackIssued();
    apiMock.getCertificate.mockResolvedValue({ ...leaf, ...details });
    renderJourneys(`/journeys?j=first-certificate&request=${tracked}`);
    expect(await screen.findByText(text, { exact: false })).toBeVisible();
    expect(screen.getByRole("link", { name: "Inspect this certificate" })).toHaveAttribute("href", "/certificates?fingerprint=" + leaf.fingerprint);
    expect(within(screen.getByRole("button", { name: /First certificate/ })).getByText("3 of 4 steps checked")).toBeVisible();
    expect(screen.queryByText(/Inventory lists this certificate as active/)).not.toBeInTheDocument();
  });

  it("shows a pending request instead of zero progress and lets the operator switch IDs before the first reply", async () => {
    const user = userEvent.setup();
    trackIssued();
    let finish!: (value: unknown) => void;
    apiMock.issuanceRequest.mockReturnValueOnce(
      new Promise((resolve) => {
        finish = resolve;
      }),
    );
    const other = "11111111-1111-4111-8111-111111111115";
    renderJourneys(`/journeys?j=first-certificate&request=${other}`);
    const card = screen.getByRole("button", { name: /First certificate/ });
    const button = screen.getByRole("button", { name: "Track request" });
    await waitFor(() => expect(apiMock.issuanceRequest).toHaveBeenCalledWith(other));
    expect(button).toBeDisabled();
    expect(button).toHaveAttribute("aria-busy", "true");
    expect(await screen.findByText(/Checking this request and its certificate/)).toHaveAttribute("role", "status");
    expect(within(card).queryByText("0 of 4 steps checked")).not.toBeInTheDocument();
    const field = screen.getByLabelText("Track one issuance request");
    await user.clear(field);
    await user.type(field, tracked);
    expect(button).toBeEnabled();
    expect(screen.queryByText(/Checking this request and its certificate/)).not.toBeInTheDocument();
    await user.click(button);
    expect(await screen.findByText(/Inventory lists this certificate as active/)).toBeVisible();
    await act(async () => finish({ id: other, status: "requested", requester: "prior" }));
    expect(await within(card).findByText("3 of 4 steps checked")).toBeVisible();
    expect(field).toHaveValue(tracked);
    expect(screen.getByRole("link", { name: "Inspect this certificate" })).toHaveAttribute("href", `/certificates?fingerprint=${leaf.fingerprint}`);
    expect(apiMock.issuanceRequest).toHaveBeenCalledTimes(2);
  });

  it.each(["Track request", "Refresh status"])("withdraws stale active status until the inventory read finishes via %s", async (action) => {
    const user = userEvent.setup();
    trackIssued();
    renderJourneys(`/journeys?j=first-certificate&request=${tracked}`);
    expect(await screen.findByText(/Inventory lists this certificate as active/)).toBeVisible();
    let finish!: (value: unknown) => void;
    apiMock.getCertificate.mockReturnValueOnce(
      new Promise((resolve) => {
        finish = resolve;
      }),
    );
    await user.click(screen.getByRole("button", { name: action }));
    await waitFor(() => expect(apiMock.getCertificate).toHaveBeenCalledTimes(2));
    const button = screen.getByRole("button", { name: "Track request" });
    expect(screen.queryByText(/Inventory lists this certificate as active/)).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Inspect this certificate" })).not.toBeInTheDocument();
    expect(button).toBeDisabled();
    expect(button).toHaveAttribute("aria-busy", "true");
    expect(await screen.findByText(/Checking this request and its certificate/)).toHaveAttribute("role", "status");
    await act(async () => finish({ ...leaf, status: "revoked" }));
    expect(await screen.findByText(/This certificate was revoked/)).toBeVisible();
    expect(screen.queryByText(/Checking this request and its certificate/)).not.toBeInTheDocument();
    expect(button).toBeEnabled();
    expect(button).not.toHaveAttribute("aria-busy");
    expect(apiMock.issuanceRequest).toHaveBeenCalledTimes(2);
  });

  it("refreshes a tracked leaf after revocation and clears stale evidence if a request read fails", async () => {
    const user = userEvent.setup();
    trackIssued();
    renderJourneys(`/journeys?j=first-certificate&request=${tracked}`);
    expect(await screen.findByText(/Inventory lists this certificate as active/)).toBeVisible();
    apiMock.getCertificate.mockResolvedValue({ ...leaf, status: "revoked" });
    await user.click(screen.getByRole("button", { name: "Refresh status" }));
    expect(await screen.findByText(/This certificate was revoked/)).toBeVisible();
    apiMock.issuanceRequest.mockRejectedValue(new Error("temporarily unavailable"));
    await user.click(screen.getByRole("button", { name: "Refresh status" }));
    expect(await screen.findByText(/This request could not be read/)).toBeVisible();
    expect(screen.queryByText(/This certificate was revoked/)).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Inspect this certificate" })).not.toBeInTheDocument();
    expect(within(screen.getByRole("button", { name: /First certificate/ })).getByText("0 of 4 steps checked")).toBeVisible();
  });

  it("refuses to send an operator to another certificate if the fingerprint changed", async () => {
    trackIssued();
    apiMock.getCertificate.mockResolvedValue({ ...leaf, fingerprint: "b".repeat(64) });
    renderJourneys(`/journeys?j=first-certificate&request=${tracked}`);
    expect(await screen.findByText(/Could not match this request to a certificate/)).toBeVisible();
    expect(screen.queryByRole("link", { name: "Inspect this certificate" })).not.toBeInTheDocument();
    expect(within(screen.getByRole("button", { name: /First certificate/ })).getByText("2 of 4 steps checked")).toBeVisible();
  });

  it("does not count a response naming a different request", async () => {
    trackIssued();
    apiMock.issuanceRequest.mockResolvedValue({ id: "different", status: "issued", identity_id: "identity-1" });
    renderJourneys(`/journeys?j=first-certificate&request=${tracked}`);
    expect(await screen.findByText(/This request could not be read/)).toBeVisible();
    expect(apiMock.identityIssuanceResult).not.toHaveBeenCalled();
    expect(within(screen.getByRole("button", { name: /First certificate/ })).getByText("0 of 4 steps checked")).toBeVisible();
  });

  it("rejects a response from another tenant before reading its issuance", async () => {
    trackIssued();
    apiMock.issuanceRequest.mockResolvedValue({ id: tracked, tenant_id: "another-company", status: "issued", identity_id: "identity-1" });
    renderJourneys(`/journeys?j=first-certificate&request=${tracked}`);
    expect(await screen.findByText(/This request could not be read/)).toBeVisible();
    expect(apiMock.identityIssuanceResult).not.toHaveBeenCalled();
  });
  it.each([{ request_key: "another-command" }, { identity_id: "another-identity" }, { certificate: { ...leaf, tenant_id: "other" } }])(
    "rejects a conflicting result before reading inventory for %o",
    async (details) => {
      trackIssued();
      apiMock.identityIssuanceResult.mockResolvedValue({
        state: "issued",
        identity_id: "identity-1",
        request_key: `issuance-request-issue:${tracked}`,
        certificate: leaf,
        ...details,
      });
      renderJourneys(`/journeys?j=first-certificate&request=${tracked}`);
      expect(await screen.findByText(/Could not match this request to a certificate/)).toBeVisible();
      expect(apiMock.getCertificate).not.toHaveBeenCalled();
      expect(screen.queryByRole("link", { name: "Inspect this certificate" })).not.toBeInTheDocument();
    },
  );

  it("does not offer an old certificate link while entering a different ID and rechecks a repeated ID", async () => {
    const user = userEvent.setup();
    trackIssued();
    renderJourneys(`/journeys?j=first-certificate&request=${tracked}`);
    const field = screen.getByLabelText("Track one issuance request");
    expect(await screen.findByText(/Inventory lists this certificate as active/)).toBeVisible();
    await user.clear(field);
    expect(screen.queryByRole("link", { name: "Inspect this certificate" })).not.toBeInTheDocument();
    await user.type(field, tracked);
    apiMock.getCertificate.mockRejectedValue(new Error("could not read inventory"));
    await user.click(screen.getByRole("button", { name: "Track request" }));
    expect(await screen.findByText(/Could not match this request to a certificate/)).toBeVisible();
    expect(screen.queryByRole("link", { name: "Inspect this certificate" })).not.toBeInTheDocument();
    expect(within(screen.getByRole("button", { name: /First certificate/ })).getByText("2 of 4 steps checked")).toBeVisible();
  });

  it("refuses to count self approval or an unrelated inventory certificate", async () => {
    const id = "11111111-1111-4111-8111-111111111112";
    apiMock.issuanceRequest.mockResolvedValue({
      id,
      status: "issued",
      requester: "same@example.test",
      decided_by: "same@example.test",
      decided_at: "2026-10-07T00:00:00Z",
      identity_id: "identity-1",
    });
    apiMock.identityIssuanceResult.mockResolvedValue({
      state: "issued",
      identity_id: "identity-1",
      request_key: `issuance-request-issue:${id}`,
      certificate: { id: "certificate-1" },
    });
    apiMock.getCertificate.mockResolvedValue({ id: "different-certificate", identity_ids: ["identity-1"], status: "active" });
    renderJourneys(`/journeys?j=first-certificate&request=${id}`);
    expect(await within(screen.getByRole("button", { name: /First certificate/ })).findByText("1 of 4 steps checked")).toBeInTheDocument();
  });

  it("shows an unavailable detector as blocked without calling it or fabricating carousel progress", async () => {
    const user = userEvent.setup();
    renderJourneysWithRuntime("/journeys?j=respond-to-compromise");

    expect(await screen.findByRole("heading", { name: "Guided setup" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Next" }));

    expect(await screen.findByText("Unavailable")).toBeInTheDocument();
    expect(screen.getByText("This step cannot be checked yet")).toBeInTheDocument();
    expect(screen.getByText(unavailableIncidentDetail)).toBeInTheDocument();
    expect(apiMock.incidentExecutions).not.toHaveBeenCalled();
    expect(screen.getByRole("progressbar", { name: "Journey checklist progress" })).toHaveAttribute("aria-valuenow", "0");
    expect(screen.getByTestId("compact-step-progress")).not.toHaveTextContent("✓");
  });
});
