import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { axe } from "vitest-axe";
import { AppQueryProvider } from "@/lib/query";
import { ApiError } from "@/lib/apiTransport";
import { AuditReportsPanel, evidenceWindowFor } from "@/pages/audit/AuditReportsPanel";

const { auth, mocks } = vi.hoisted(() => ({
  auth: {
    user: { subject: "auditor", tenant_id: "t1", permissions: ["audit:read", "risk:read"] } as {
      subject: string;
      tenant_id: string;
      permissions: string[];
    } | null,
  },
  mocks: {
    customerAssuranceReport: vi.fn(),
    cryptoRiskReport: vi.fn(),
    cryptoRiskExport: vi.fn(),
    evidenceReport: vi.fn(),
  },
}));

vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => auth }));
vi.mock("@/lib/reportsApi", async (original) => ({ ...(await original<typeof import("@/lib/reportsApi")>()), ...mocks }));

const htmlMarker = "<h1>Branded rendering marker</h1>";

const assurance = {
  format: "trstctl.customer-assurance/v1",
  tenant_id: "11111111-1111-4111-8111-111111111111",
  tenant_name: "Acme Payments",
  brand: { product_name: "Acme Trust", accent: "#174f42", custom: true },
  period_from: "2026-11-01T00:00:00Z",
  period_through: "2026-12-01T00:00:00Z",
  generated_at: "2026-12-01T00:00:05Z",
  summary: ["You have 120 active certificates.", "Three expire within 30 days."],
  inventory: {
    active_certificates: 120,
    owned_certificates: 100,
    ownership_coverage_percent: 83,
    crypto_assets: 14,
    crypto_assets_unknown_algorithm: 1,
    discovery_inventory_rows: 77,
    unowned: [{ id: "c1", subject: "orphan.example.test", not_after: "2026-12-20T00:00:00Z" }],
  },
  credentials: {
    expiring_within_days: 30,
    expiring: 3,
    expiring_soonest: [{ id: "c2", subject: "soon.example.test", owner: "payments", not_after: "2026-12-05T00:00:00Z" }],
    expired_active: 1,
    added: 5,
    renewed: 9,
    replaced: 1,
    replacements: [
      { id: "r1", subject: "moved.example.test", site: "10.0.0.5:443", from: "Old CA, RSA 2048", to: "New CA, ECDSA 256", at: "2026-11-21T00:00:00Z" },
    ],
    revoked: 2,
    failed_renewals: 1,
    failed_deliveries: 0,
    failures: [{ kind: "renewal", id: "f1", subject: "api.example.test", status: "failed", at: "2026-11-20T00:00:00Z", reason: "issuer refused" }],
  },
  verification: {
    verified_deliveries: 8,
    endpoint_observations: 10,
    endpoints_matching: 9,
    endpoints_mismatched: 1,
    endpoints_unreachable: 0,
    endpoints_checked_in_period: 10,
    changed_credentials: 50,
    changed_credentials_truncated: true,
    independently_verified: 30,
    recorded_only: 15,
    not_verified: 5,
  },
  incidents: { in_period: 0, opened_in_period: 0, open: 0, items: [] },
  changes: { comparable: false, metrics: [], note: "No earlier scheduled report exists." },
  limits: ["The report does not establish what runs outside trstctl."],
  html: `<html><body>${htmlMarker}</body></html>`,
  html_sha256: "a".repeat(64),
};

const riskItem = {
  key: "certificate:abc",
  kind: "certificate",
  subject: "legacy.example.test",
  algorithm: "RSA",
  key_bits: 1024,
  exposures: ["weak", "quantum_vulnerable"],
  dependents: { count: 4, by_kind: { endpoint: 4 }, names: ["a"], source: "blast_radius" },
  owners: [],
  deadline: { source: "NIST IR 8547", rule: "rsa", status: "replace_now" },
  plan: { actions: [] },
  priority: 1,
  priority_reason: "Weak key with the most dependents",
  evidence_ids: [],
};

const risk = {
  format: "trstctl.crypto-risk/v1",
  tenant_id: "t1",
  generated_at: "2026-12-10T09:00:00Z",
  sources: [],
  coverage: "Covers certificates and discovered keys only.",
  cnsa_2_0: "National security systems need separate controls.",
  summary: {
    items: 1200,
    distrusted: 0,
    weak: 3,
    quantum_vulnerable: 1100,
    unknown_algorithm: 0,
    replace_now: 3,
    deprecated: 0,
    upcoming: 1097,
    with_plan: 0,
    without_plan: 1200,
  },
  items: [riskItem],
  changes: { comparable: true, added: ["a"], resolved: [], priority_changed: [], deadline_changed: [], plan_changed: [] },
  truncated: true,
};

const evidence = {
  format: "trstctl.evidence/v1",
  kind: "access_evidence",
  title: "Access evidence",
  window_from: "2026-12-14T00:00:00Z",
  window_through: "2026-12-20T10:00:00Z",
  source_head_sequence: 912,
  scope: ["member.added", "role.granted"],
  sections: [
    { name: "Members", events: 4, by_type: [{ type: "member.added", count: 4 }], outcomes: { completed: 4 }, subject_ids: ["u1", "u2"], truncated: true },
  ],
  current_state: { members_active: 7 },
  unobserved: ["Access outside trstctl is not observed."],
};

function renderPanel() {
  return render(
    <AppQueryProvider>
      <AuditReportsPanel />
    </AppQueryProvider>,
  );
}

// jsdom has no download manager: capture what is handed to it.
function captureDownloads() {
  const files: Array<{ name: string; type: string; blob: Blob }> = [];
  const blobs: Blob[] = [];
  vi.stubGlobal("URL", { ...URL, createObjectURL: vi.fn((blob: Blob) => `blob:${blobs.push(blob)}`), revokeObjectURL: vi.fn() });
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
    const blob = blobs[Number(this.href.replace("blob:", "")) - 1];
    files.push({ name: this.download, type: blob.type, blob });
  });
  return files;
}

function readBlob(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = reject;
    reader.onload = () => resolve(String(reader.result));
    reader.readAsText(blob);
  });
}

describe("on-demand reports panel", () => {
  beforeEach(() => {
    auth.user = { subject: "auditor", tenant_id: "t1", permissions: ["audit:read", "risk:read"] };
    for (const mock of Object.values(mocks)) mock.mockReset();
  });
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    vi.useRealTimers();
  });

  it("reads the customer assurance report in words and saves JSON and HTML without rendering the HTML", async () => {
    mocks.customerAssuranceReport.mockResolvedValue(assurance);
    const files = captureDownloads();
    const user = userEvent.setup();
    const { container } = renderPanel();
    await user.click(screen.getByRole("button", { name: "Show report" }));
    expect(await screen.findByRole("heading", { name: "Customer assurance report for Acme Payments" })).toBeInTheDocument();
    expect(mocks.customerAssuranceReport).toHaveBeenCalledWith(30, expect.anything());
    expect(screen.getByText("Three expire within 30 days.")).toBeInTheDocument();
    expect(screen.getByText("83%")).toBeInTheDocument();
    expect(screen.getByText("orphan.example.test")).toBeInTheDocument();
    expect(screen.getByText("issuer refused")).toBeInTheDocument();
    expect(screen.getByText("The report does not establish what runs outside trstctl.")).toBeInTheDocument();
    expect(screen.getByRole("note")).toHaveTextContent("only the first 50 credentials");
    expect(screen.getByText("No earlier scheduled report exists.")).toBeInTheDocument();
    // The server's HTML is offered as a file and never put in the page.
    expect(document.body.textContent).not.toContain("Branded rendering marker");
    expect(container.querySelector("iframe, object, embed")).toBeNull();

    await user.click(screen.getByRole("button", { name: "Download JSON" }));
    await user.click(screen.getByRole("button", { name: "Download HTML" }));
    await waitFor(() => expect(files).toHaveLength(2));
    expect(files[0].name).toBe("trstctl-customer-assurance-2026-12-01.json");
    expect(files[0].type).toBe("application/json");
    expect(JSON.parse(await readBlob(files[0].blob))).toEqual(assurance);
    expect(files[1].name).toBe("trstctl-customer-assurance-2026-12-01.html");
    expect(files[1].type).toBe("text/html");
    expect(await readBlob(files[1].blob)).toBe(assurance.html);
    expect(await screen.findByRole("status")).toHaveTextContent("Saved trstctl-customer-assurance-2026-12-01.html.");
    expect(screen.getByText("10.0.0.5:443")).toBeInTheDocument();
  });

  it("rejects a number of days the server would refuse before sending it", async () => {
    const user = userEvent.setup();
    renderPanel();
    const days = screen.getByLabelText("Days covered");
    await user.clear(days);
    await user.type(days, "400");
    await user.click(screen.getByRole("button", { name: "Show report" }));
    expect(await screen.findByText("Enter a whole number of days from 1 to 366.")).toBeInTheDocument();
    expect(mocks.customerAssuranceReport).not.toHaveBeenCalled();
  });

  it("shows the risk report in priority order, says it is truncated, and saves the CSV the server names", async () => {
    mocks.cryptoRiskReport.mockResolvedValue(risk);
    mocks.cryptoRiskExport.mockResolvedValue({
      filename: "crypto-risk-2026-12-10.csv",
      content_type: "text/csv",
      generated_at: risk.generated_at,
      truncated: true,
      csv: "priority,key\n1,certificate:abc\n",
    });
    const files = captureDownloads();
    const user = userEvent.setup();
    renderPanel();
    await user.selectOptions(screen.getByLabelText("Report"), "crypto_risk");
    await user.click(screen.getByRole("button", { name: "Show report" }));
    const table = await screen.findByRole("table", { name: "Keys in the order to act on" });
    expect(within(table).getByText("legacy.example.test")).toBeInTheDocument();
    expect(within(table).getByText("Weak, Quantum-vulnerable")).toBeInTheDocument();
    expect(within(table).getByText("Replace now")).toBeInTheDocument();
    expect(within(table).getByText("No owner")).toBeInTheDocument();
    expect(screen.getByText("The table lists 1 of 1,200 keys. The counts above include every key.")).toBeInTheDocument();
    expect(screen.getByText("Covers certificates and discovered keys only.")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Download CSV" }));
    await waitFor(() => expect(files).toHaveLength(1));
    expect(files[0].name).toBe("crypto-risk-2026-12-10.csv");
    expect(files[0].type).toBe("text/csv");
    expect(await readBlob(files[0].blob)).toBe("priority,key\n1,certificate:abc\n");
    expect(await screen.findByText(/The CSV lists only some of the keys/)).toBeInTheDocument();
  });

  it("falls back to a plain file name when the server names the CSV with a path", async () => {
    mocks.cryptoRiskReport.mockResolvedValue({ ...risk, truncated: false });
    mocks.cryptoRiskExport.mockResolvedValue({
      filename: "../../etc/x.csv",
      content_type: "text/csv",
      generated_at: risk.generated_at,
      truncated: false,
      csv: "a\n",
    });
    const files = captureDownloads();
    const user = userEvent.setup();
    renderPanel();
    await user.selectOptions(screen.getByLabelText("Report"), "crypto_risk");
    await user.click(screen.getByRole("button", { name: "Show report" }));
    await user.click(await screen.findByRole("button", { name: "Download CSV" }));
    await waitFor(() => expect(files).toHaveLength(1));
    expect(files[0].name).toBe("trstctl-crypto-risk-2026-12-10.csv");
  });

  it("sends a click on a download only once", async () => {
    mocks.cryptoRiskReport.mockResolvedValue(risk);
    let release: (value: unknown) => void = () => {};
    mocks.cryptoRiskExport.mockReturnValue(new Promise((resolve) => (release = resolve)));
    captureDownloads();
    const user = userEvent.setup();
    renderPanel();
    await user.selectOptions(screen.getByLabelText("Report"), "crypto_risk");
    await user.click(screen.getByRole("button", { name: "Show report" }));
    await user.dblClick(await screen.findByRole("button", { name: "Download CSV" }));
    expect(mocks.cryptoRiskExport).toHaveBeenCalledTimes(1);
    release({ filename: "a.csv", content_type: "text/csv", generated_at: risk.generated_at, truncated: false, csv: "a" });
    expect(await screen.findByRole("status")).toHaveTextContent("Saved a.csv.");
  });

  it("says plainly when the risk report finds nothing", async () => {
    mocks.cryptoRiskReport.mockResolvedValue({ ...risk, items: [], truncated: false, summary: { ...risk.summary, items: 0 } });
    const user = userEvent.setup();
    renderPanel();
    await user.selectOptions(screen.getByLabelText("Report"), "crypto_risk");
    await user.click(screen.getByRole("button", { name: "Show report" }));
    expect(await screen.findByText("No weak, distrusted or quantum-vulnerable key found")).toBeInTheDocument();
    expect(screen.queryByText(/The table lists/)).toBeNull();
  });

  it("reads an evidence report over the chosen days in UTC and lists what it could not observe", async () => {
    vi.useFakeTimers({ toFake: ["Date"], now: new Date("2026-12-20T10:00:00Z") });
    mocks.evidenceReport.mockResolvedValue(evidence);
    const files = captureDownloads();
    const user = userEvent.setup({ advanceTimers: () => {} });
    renderPanel();
    await user.selectOptions(screen.getByLabelText("Report"), "access_evidence");
    expect(screen.getByLabelText("First day")).toHaveValue("2026-12-14");
    expect(screen.getByLabelText("Last day")).toHaveValue("2026-12-20");
    await user.click(screen.getByRole("button", { name: "Show report" }));
    expect(await screen.findByText("Access outside trstctl is not observed.")).toBeInTheDocument();
    expect(mocks.evidenceReport).toHaveBeenCalledWith(
      "access_evidence",
      { from: "2026-12-14T00:00:00.000Z", through: "2026-12-20T10:00:00.000Z" },
      expect.anything(),
    );
    expect(screen.getByText(/lists at most 25 subjects/)).toBeInTheDocument();
    expect(screen.getByText("members_active")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Download JSON" }));
    await waitFor(() => expect(files).toHaveLength(1));
    expect(files[0].name).toBe("trstctl-access-evidence-2026-12-14-2026-12-20.json");
    expect(JSON.parse(await readBlob(files[0].blob))).toEqual(evidence);
  });

  it("refuses an evidence window longer than 92 days before asking the server", async () => {
    const user = userEvent.setup();
    renderPanel();
    await user.selectOptions(screen.getByLabelText("Report"), "lifecycle_evidence");
    const from = screen.getByLabelText("First day");
    await user.clear(from);
    await user.type(from, "2026-01-01");
    await user.click(screen.getByRole("button", { name: "Show report" }));
    expect(await screen.findByText("The window is too long. Choose at most 92 days.")).toBeInTheDocument();
    expect(mocks.evidenceReport).not.toHaveBeenCalled();
  });

  it("computes the evidence window from whole UTC days and never past now", () => {
    const now = new Date("2026-12-20T10:00:00Z");
    expect(evidenceWindowFor("2026-10-01", "2026-12-31", new Date("2027-01-05T00:00:00Z"))).toEqual({
      from: "2026-10-01T00:00:00.000Z",
      through: "2027-01-01T00:00:00.000Z",
    });
    expect(evidenceWindowFor("2026-09-30", "2026-12-31", new Date("2027-01-05T00:00:00Z"))).toBe("long");
    expect(evidenceWindowFor("2026-12-21", "2026-12-20", now)).toBe("order");
    expect(evidenceWindowFor("", "2026-12-20", now)).toBe("invalid");
  });

  it("names the permission when the server refuses a read", async () => {
    mocks.customerAssuranceReport.mockRejectedValue(new ApiError(403, JSON.stringify({ detail: "forbidden" })));
    const user = userEvent.setup();
    renderPanel();
    await user.click(screen.getByRole("button", { name: "Show report" }));
    expect(await screen.findByText(/It needs the audit:read permission/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Download JSON" })).toBeNull();
  });

  it("treats a switched-off report as the installation's choice, not a fault", async () => {
    mocks.customerAssuranceReport.mockRejectedValue(new ApiError(503, JSON.stringify({ detail: "the report signing key is not available" })));
    const user = userEvent.setup();
    renderPanel();
    await user.click(screen.getByRole("button", { name: "Show report" }));
    expect(await screen.findByText("This report is not available on this installation")).toBeInTheDocument();
    expect(screen.getByText("the report signing key is not available")).toBeInTheDocument();
    expect(screen.queryByText("The report could not be read")).toBeNull();
  });

  it("shows other failures as errors", async () => {
    mocks.customerAssuranceReport.mockRejectedValue(new ApiError(500, JSON.stringify({ detail: "database is down" })));
    const user = userEvent.setup();
    renderPanel();
    await user.click(screen.getByRole("button", { name: "Show report" }));
    expect(await screen.findByText("The report could not be read")).toBeInTheDocument();
  });

  it("offers only the reports the person's permissions allow", async () => {
    auth.user = { subject: "risk-owner", tenant_id: "t1", permissions: ["risk:read"] };
    const { unmount } = renderPanel();
    expect(screen.getAllByRole("option").map((option) => option.textContent)).toEqual(["Cryptographic risk report"]);
    unmount();
    auth.user = { subject: "auditor", tenant_id: "t1", permissions: ["audit:read"] };
    renderPanel();
    const names = screen.getAllByRole("option").map((option) => option.textContent);
    expect(names).toContain("Customer assurance report");
    expect(names).not.toContain("Cryptographic risk report");
  });

  it("says so when the role can read no report", () => {
    auth.user = { subject: "viewer", tenant_id: "t1", permissions: ["certs:read"] };
    renderPanel();
    expect(screen.getByText(/Your role cannot read reports/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Show report" })).toBeNull();
  });

  it("has no accessibility violations with a report on screen", async () => {
    mocks.customerAssuranceReport.mockResolvedValue(assurance);
    const user = userEvent.setup();
    const { container } = renderPanel();
    await user.click(screen.getByRole("button", { name: "Show report" }));
    await screen.findByRole("heading", { name: "Customer assurance report for Acme Payments" });
    expect(await axe(container)).toHaveNoViolations();
  });
});
