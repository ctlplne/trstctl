import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { AppQueryProvider } from "@/lib/query";
import { ApplicationEstatePanel } from "@/pages/posture/ApplicationEstate";

const { live, compare, review, signed, sync, receipt } = vi.hoisted(() => ({
  sync: vi.fn(),
  receipt: vi.fn(),
  signed: vi.fn(),
  live: vi.fn(),
  compare: vi.fn(),
  review: vi.fn(),
}));
vi.mock("@/lib/api", () => ({
  api: {
    getApplicationEstate: live,
    syncApplicationTicket: sync,
    getApplicationTicketSync: receipt,
    compareApplicationEstate: compare,
    reviewApplicationCatalog: review,
    exportApplicationCoverage: signed,
  },
}));

const now = "2026-12-12T10:00:00Z";
const setup = () => {
  const user = userEvent.setup();
  render(
    <MemoryRouter>
      <AppQueryProvider>
        <ApplicationEstatePanel />
      </AppQueryProvider>
    </MemoryRouter>,
  );
  return user;
};
const member = {
  identity_id: "id one",
  name: "checkout.example.test",
  owner_name: "Checkout team",
  owner: { service: "checkout", environment: "production" },
  current: { algorithm: "ECDSA", fingerprint: "new-fingerprint", assessment: { out_of_policy: true } },
  predecessor: { fingerprint: "old-fingerprint" },
  backend_verification: {
    state: "open",
    verified: 2,
    expected: 3,
    backends: [{ target_id: "last", name: "shop west", state: "previous", observed_fingerprint: "old-fingerprint", checked_at: now }],
  },
};
const snapshot = { application_id: "commerce", as_of: now, identities: [member] };
const summary = {
  revision: "change-47",
  source: "registry",
  expected_services: 100,
  covered_services: 85,
  state: "open",
  gaps: [{ service: "ledger", environment: "prod", identity_id: "missing-id", reason: "missing_identity" }],
  services: [{ service: "ledger", environment: "prod", state: "open", verified_targets: 0, expected_targets: 2, business_impact: "Payments pause" }],
};
const raw = '{ "application_id": "commerce", "version": 1 }';
function catalog(name = "registry.json", source = raw) {
  const file = new File([source], name, { type: "application/json" });
  Object.defineProperty(file, "text", { value: async () => source });
  return file;
}
describe("Application coverage", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    live.mockResolvedValue(snapshot);
    compare.mockResolvedValue({ ...snapshot, comparison: summary });
  });
  it("keeps a signed pilot open until the listener has a new reading", async () => {
    const user = setup();
    const step = { target_id: "west", state: "pilot_needs_readback", relay: "negotiated", traffic: "observed", finding_id: "traffic-88", last_seen: now };
    const check = {
      id: "canary-7",
      identity_id: "orders-cert",
      state: "pilot_incomplete",
      authority_id: "issuing-1",
      issuer: "issuing-1",
      signature_verified: true,
      expected: 1,
      confirmed: 0,
      results: [step],
    };
    live.mockResolvedValueOnce({
      ...snapshot,
      comparison: {
        ...summary,
        services: [{ ...summary.services[0], pilot_checks: [check] }],
        gaps: [{ service: "ledger", target_id: "west", reason: step.state }],
      },
    });
    await user.type(screen.getByLabelText("Application ID"), "commerce");
    await user.click(screen.getByRole("button", { name: "Find certificates" }));
    expect(await screen.findByText("Wait for a new listener check after the pilot report is signed.")).toBeVisible();
    await user.click(await screen.findByText("Expected services"));
    await user.click(await screen.findByText(/Listeners with confirmed pilot evidence · 0 of 1/));
    expect(screen.getByText("Pilot signature verified")).toBeVisible();
    expect(screen.getByText("traffic-88")).toBeVisible();
    expect(screen.getByText("west · Wait for a new listener check after the pilot report is signed.")).toBeVisible();
    expect(screen.getByText(/Handshake succeeded/)).toBeVisible();
    expect(screen.getByText(/Connection observed/)).toBeVisible();
    expect(screen.getByText(/Client compatibility has not been assessed/)).toBeVisible();
  });

  it("shows a refused client independently of successful listener checks", async () => {
    const user = setup();
    const report = {
      client: "mobile/12",
      target_id: "west",
      outcome: "rejected",
      scope_digest: "sha256:scope",
      evidence_digest: "sha256:receipt",
      observed_at: now,
      observed_fingerprint: "reported-leaf",
    };
    const check = {
      identity_id: "orders-cert",
      scope_digest: report.scope_digest,
      expected: 2,
      accepted: 1,
      results: [
        { client: "desktop/3", target_id: "west", state: "accepted" },
        { client: report.client, target_id: "west", state: "client_rejected", report },
      ],
    };
    live.mockResolvedValueOnce({
      ...snapshot,
      comparison: {
        ...summary,
        services: [{ ...summary.services[0], verified_targets: 2, client_checks: [check] }],
        gaps: [{ client: report.client, service: "ledger", target_id: "west", reason: "client_rejected" }],
      },
    });
    await user.type(screen.getByLabelText("Application ID"), "commerce");
    await user.click(screen.getByRole("button", { name: "Find certificates" }));
    expect(await screen.findByText("mobile/12")).toBeVisible();
    await user.click(await screen.findByText("Expected services"));
    await user.click(await screen.findByText(/Supplied client results confirm 1 of 2 planned connections/));
    expect(screen.getByText("mobile/12 · west")).toBeVisible();
    expect(screen.getAllByText(/This client rejected the certificate/)).toHaveLength(2);
    expect(screen.getByText("sha256:receipt")).toBeVisible();
    expect(screen.getByText("reported-leaf")).toBeVisible();
    expect(screen.getByText("Accepted the expected certificate")).toBeVisible();
  });

  it("keeps a ticket command stable after a lost response and opens only the observed revision", async () => {
    const user = setup();
    const command = { application_id: "commerce", review_id: "r1", case_id: "sha256:case", scope_digest: "sha256:scope", action: "reopen" };
    const record = { review_id: "r1", reviewer: "Ops", reviewed_at: now, catalog_sha256: "sha256:old" };
    const change = {
      case_id: command.case_id,
      scope_digest: command.scope_digest,
      action: "reopen",
      window: "current",
      deadline: "pending",
      plan: {
        system: "operations",
        ticket_id: "CHG-42",
        reason: "Restore service",
        window_start: now,
        window_end: now,
        due_at: now,
        report: { assignee: "team", revision: "r7", status: "closed", reported_at: now, valid_until: now },
      },
    };
    const row = {
      ...snapshot,
      tenant_id: "tenant-a",
      catalog_review: record,
      active_review_id: "r1",
      comparison: { ...summary, services: [{ ...summary.services[0], change }] },
    };
    live
      .mockResolvedValueOnce(row)
      .mockResolvedValueOnce({ ...row, active_review_id: "r3", catalog_review: { ...record, review_id: "r2", catalog_sha256: "sha256:fresh" } });
    const pending = { selection: command, status: "queued", request_id: "sync-1", attempts: 0 };
    sync.mockRejectedValueOnce(new Error("Response lost")).mockResolvedValueOnce(pending);
    receipt.mockResolvedValueOnce({ ...pending, status: "observed", result_review_id: "r2", catalog_sha256: "sha256:fresh", catalog_file: raw });
    await user.type(screen.getByLabelText("Application ID"), "commerce");
    await user.click(screen.getByRole("button", { name: "Find certificates" }));
    await user.click(await screen.findByText("Expected services"));
    await user.click(screen.getByRole("button", { name: "Review ticket update" }));
    expect(sync).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Reopen ticket" }));
    await user.click(await screen.findByRole("button", { name: "Retry same request" }));
    expect(sync.mock.calls[0][0]).toEqual(command);
    expect(sync.mock.calls[0][1]).toBeTruthy();
    expect(sync.mock.calls[1]).toEqual(sync.mock.calls[0]);
    await user.click(await screen.findByRole("button", { name: "Open observed review" }));
    await waitFor(() => expect(live).toHaveBeenLastCalledWith("commerce", expect.any(AbortSignal), "r2"));
    await user.click(await screen.findByText("Expected services"));
    expect(screen.queryByRole("button", { name: "Review ticket update" })).not.toBeInTheDocument();
  });
  it("names the blocking dependency, accountable team and closed ticket while listener readings stay visible", async () => {
    const user = setup();
    const dependency = { service: "orders", environment: "prod", owner_id: "orders-team", state: "open" };
    compare.mockResolvedValue({
      ...snapshot,
      comparison: {
        ...summary,
        expected_services: 1,
        covered_services: 0,
        gaps: [{ service: "ledger", environment: "prod", reason: "dependency_open", dependency: { service: "orders", environment: "prod" } }],
        services: [
          {
            ...summary.services[0],
            verified_targets: 2,
            owner_id: "accounts-team",
            dependencies: [dependency],
            change: {
              action: "reopen",
              scope_digest: "sha256:work",
              case_id: "sha256:case",
              window: "ended",
              deadline: "met",
              exception_state: "expired",
              plan: {
                system: "Operations",
                ticket_id: "CHG-42",
                reason: "Restore checkout",
                window_start: now,
                window_end: "2026-12-12T11:00:00Z",
                due_at: "2026-12-12T12:00:00Z",
                report: {
                  revision: "r7",
                  assignee: "earlier-team",
                  status: "closed",
                  reported_at: now,
                  valid_until: "2026-12-12T14:00:00Z",
                  approval: { id: "A-3", by: "ops-board", at: now, decision: "approved", scope_digest: "sha256:old" },
                  exception: {
                    id: "E-5",
                    by: "team-lead",
                    reason: "Maintenance freeze",
                    at: now,
                    expires_at: "2026-12-12T10:05:00Z",
                    scope_digest: "sha256:work",
                  },
                },
              },
            },
          },
        ],
      },
    });
    await user.upload(screen.getByLabelText("Service catalog (JSON)"), catalog());
    await user.click(screen.getByRole("button", { name: "Compare catalog" }));
    expect(await screen.findByText(/A required service still has open findings/)).toBeVisible();
    expect(screen.getByText("orders · prod")).toBeVisible();
    await user.click(screen.getByText("Expected services"));
    for (const label of [
      /2 of 2 listeners match/,
      /Reopen CHG-42/,
      /Owner · accounts-team/,
      /Assigned to · earlier-team/,
      /Depends on · orders · prod · orders-team/,
      /Approved by ops-board/,
      /Expired exception/,
      /Maintenance freeze/,
    ]) {
      expect(screen.getByText(label)).toBeVisible();
    }
    await user.click(screen.getByText("Compare change fingerprints"));
    for (const digest of ["sha256:work", "sha256:old", "sha256:case"]) {
      expect(screen.getAllByText(digest)[0]).toBeVisible();
    }
  });
  it("keeps missing evidence separate from listener matches and shows when each source last reported", async () => {
    const user = setup();
    const asset = { kind: "database", id: "ledger-primary", source: "db-west", key_id: "billing-key" };
    const key = { kind: "kms_key", id: "billing-key", source: "vault-east" };
    const device = { kind: "supplier_device", id: "proxy", source: "supplier", revision: "v6" };
    const observed_at = "2026-12-11T07:02:00Z";
    const asset_checks = [
      {
        asset,
        source_status: "failed",
        state: "open",
        reason: "asset_source_failed",
        reported_at: now,
        observation: { ...asset, state: "encrypted", observed_at, key_id: "old-key" },
      },
      {
        asset: key,
        source_status: "succeeded",
        state: "reported",
        reported_at: now,
        observation: { ...key, observed_at: now, state: "enabled", algorithm: "AES-256" },
      },
      { asset: device, source_status: "missing", state: "open", reason: "asset_source_missing" },
    ];
    compare.mockResolvedValueOnce({
      ...snapshot,
      comparison: {
        ...summary,
        expected_services: 1,
        covered_services: 0,
        services: [{ ...summary.services[0], expected_targets: 3, verified_targets: 3, asset_checks }],
        gaps: [
          { service: "ledger", asset_id: asset.id, source: asset.source, reason: "asset_source_failed" },
          { service: "ledger", asset_id: device.id, source: device.source, reason: "asset_source_missing" },
        ],
      },
      catalog_changes: [
        { kind: "asset_changed", service: "ledger", environment: "prod", asset_id: device.id, source: device.source, before: "v5", after: "v6" },
        { kind: "asset_report_changed", service: "ledger", environment: "prod", source: asset.source },
      ],
    });
    await user.upload(screen.getByLabelText("Service catalog (JSON)"), catalog());
    await user.click(screen.getByRole("button", { name: "Compare catalog" }));
    expect(await screen.findByText("0 of 1 services verified")).toBeVisible();
    expect(screen.getByText(/The latest collection failed/)).toBeVisible();
    expect(screen.getByText(/ledger-primary · db-west/)).toBeVisible();
    expect(screen.getByText("Asset requirement changed")).toBeVisible();
    expect(screen.getByText("Source report changed")).toBeVisible();
    await user.click(screen.getByText("Expected services"));
    expect(screen.getByText(/3 of 3 listeners match/)).toBeVisible();
    await user.click(screen.getByText(/1 of 3 asset records match/));
    expect(await screen.findByText(/These reports came from the catalog/)).toBeVisible();
    for (const label of [/Expected key · billing-key/, /Reported key · old-key/, /Expected firmware · v6/, /enabled · AES-256/]) {
      expect(screen.getByText(label)).toBeVisible();
    }
    const older = screen.getByText(/Reported key · old-key/).closest("li");
    expect(older?.querySelector('time[datetime="' + now + '"]')).toHaveTextContent(/\d/);
    expect(older?.querySelector('time[datetime="' + observed_at + '"]')).toHaveTextContent(/\d/);
    expect(older).toHaveTextContent(/Last observation/);
    expect(older).toHaveTextContent(/Last attempt/);
  });
  it("discloses which services have no asset inventory", async () => {
    const user = setup();
    await user.upload(screen.getByLabelText("Service catalog (JSON)"), catalog());
    await user.click(screen.getByRole("button", { name: "Compare catalog" }));
    await user.click(await screen.findByText("Expected services"));
    expect(screen.getByText(/No infrastructure inventory was supplied/)).toBeVisible();
  });
  describe("application evidence files", () => {
    const hashes = ["1", "2", "3"].map((digit) => "sha256:" + digit.repeat(64));
    const fileHash = "sha256:" + "4".repeat(64);
    const context = { application_id: "commerce", tenant_id: "tenant-a", source: "team-registry", revision: "finance-12" };
    const trace = {
      repository: "shop/ledger",
      commit: "a".repeat(40),
      image_digest: "sha256:" + "8".repeat(64),
      built_at: now,
      source_report: hashes[0],
      build_record: hashes[1],
      runtime_record: hashes[2],
    };
    const file = {
      ...context,
      valid_until: now,
      services: [
        { service: "ledger", environment: "test", trace: { ...trace, source_report: "sha256:" + "0".repeat(64) } },
        { service: "ledger", environment: "prod", trace },
      ],
    };
    const { repository, commit, image_digest } = trace;
    const reading = {
      ...snapshot,
      ...context,
      catalog_sha256: fileHash,
      comparison: {
        ...summary,
        ...context,
        services: [{ ...summary.services[0], trace: { repository, commit, image_digest, linked: 0, state: "open", examined: 0, calls: [], targets: [] } }],
      },
    };
    const review = { review_id: "old", reviewed_at: now, reviewer: "Operations", catalog_sha256: fileHash };
    async function expand(user: ReturnType<typeof setup>) {
      await user.click(await screen.findByText("Expected services"));
      await user.click(screen.getByText("Source, build and processes"));
    }
    it("shows the three fingerprints of the exact service and environment in a preview without attributing a saved review", async () => {
      const user = setup();
      compare.mockResolvedValue(reading);
      await user.upload(screen.getByLabelText("Service catalog (JSON)"), catalog("trial.json", JSON.stringify(file)));
      await user.click(screen.getByRole("button", { name: "Compare catalog" }));
      await expand(user);
      for (const digest of hashes) expect(screen.getByText(digest)).toBeVisible();
      expect(screen.queryByText(file.services[0].trace.source_report)).not.toBeInTheDocument();
      expect(screen.getByText("Preview from team-registry · finance-12")).toBeVisible();
      expect(screen.getByText(/original authors are unverified/)).toBeVisible();
    });
    it("shows who saved a historical review and identifies each original file", async () => {
      const user = setup();
      live.mockResolvedValue({ ...reading, catalog_review: review, active_review_id: "new", reviewed_catalog: file });
      await user.type(screen.getByLabelText("Application ID"), "commerce");
      await user.click(screen.getByRole("button", { name: "Find certificates" }));
      await expand(user);
      expect(screen.getByText("Saved by Operations from team-registry · finance-12")).toBeVisible();
      for (const [i, name] of ["Source report", "Build record", "Runtime record"].entries()) {
        expect(screen.getByText(name).closest("dt")?.nextElementSibling).toHaveTextContent(hashes[i]!);
      }
    });
    it.each([
      ["tenant", { tenant_id: "tenant-b" }],
      ["revision", { revision: "old-revision" }],
      ["environment", { services: [file.services[0]] }],
      ["commit", { services: [{ ...file.services[1], trace: { ...trace, commit: "b".repeat(40) } }] }],
    ])("keeps fingerprints out of a mismatched %s", async (_, change) => {
      const user = setup();
      live.mockResolvedValue({ ...reading, catalog_review: review, active_review_id: "old", reviewed_catalog: { ...file, ...change } });
      await user.type(screen.getByLabelText("Application ID"), "commerce");
      await user.click(screen.getByRole("button", { name: "Find certificates" }));
      await expand(user);
      expect(screen.getByText(/Original record fingerprints are unavailable/)).toBeVisible();
      for (const digest of hashes) expect(screen.queryByText(digest)).not.toBeInTheDocument();
    });
  });
  it("explains why matching certificates still leave the application open and labels declared dependencies", async () => {
    const user = setup();
    const image = "sha256:" + "a".repeat(64);
    const other = "sha256:" + "b".repeat(64);
    const trace = {
      repository: "shop/orders",
      commit: "d".repeat(40),
      image_digest: image,
      state: "open",
      examined: 3,
      linked: 1,
      calls: [
        {
          file: "bill.py",
          line: 2,
          library: "hashlib",
          symbol: "hashlib.sha256",
          digest: image,
          version: "3.13",
          language: "python",
          algorithm: "SHA256",
          state: "included",
          generated: true,
        },
      ],
      skipped: [{ file: "tax.go", reason: "parse_error" }],
      declared_only: [{ library: "unused", version: "2.0" }],
      targets: [
        {
          target_id: "east",
          identity_id: "orders",
          state: "linked",
          instance: { process: "api-1", address: "east.example", observed_at: now, image_digest: image },
        },
        {
          target_id: "west",
          identity_id: "orders",
          state: "trace_image_changed",
          instance: { process: "api-2", address: "west.example", observed_at: now, image_digest: other },
        },
        { target_id: "backup", identity_id: "orders", state: "trace_runtime_missing" },
      ],
    };
    live.mockResolvedValue({
      ...snapshot,
      comparison: {
        ...summary,
        services: [{ ...summary.services[0], expected_targets: 3, verified_targets: 3, trace }],
        gaps: [{ service: "ledger", target_id: "west", reason: "trace_image_changed" }],
      },
    });
    await user.type(screen.getByLabelText("Application ID"), "commerce");
    await user.click(screen.getByRole("button", { name: "Find certificates" }));
    await user.click(await screen.findByText("Expected services"));
    expect(screen.getByText(/3 of 3 listeners match/)).toBeVisible();
    expect(screen.getByText(/1 of 3 processes match/)).toBeVisible();
    await user.click(screen.getByText("Source, build and processes"));
    for (const text of [
      /shop\/orders/,
      /bill.py:2/,
      /hashlib.sha256/,
      /Generated file/,
      /tax.go/,
      /unused · 2.0/,
      /api-2/,
      /No process record/,
      /cannot prove which functions ran/,
    ]) {
      expect(screen.getByText(text)).toBeVisible();
    }
    expect(screen.getAllByText(/The running image differs/)).toHaveLength(2);
    expect(screen.getByText(other)).toBeVisible();
  });
  it("offers a signed report only for the selected review and clears it when a refresh returns another scope", async () => {
    const user = setup();
    const digest = "sha256:" + "d".repeat(64);
    const record = { review_id: "r2", reviewer: "Operations", reviewed_at: now, catalog_sha256: digest };
    live.mockResolvedValue({ ...snapshot, tenant_id: "tenant-a", comparison: summary, active_review_id: "r2", catalog_sha256: digest, catalog_review: record });
    const proof = (reviewID: string) => ({
      spec_version: "1.6",
      signed_bom: "signed-fixture",
      bom_sha256: "sha256:" + "a".repeat(64),
      bom: {
        bomFormat: "CycloneDX",
        specVersion: "1.6",
        signature: { value: "fixture" },
        metadata: {
          properties: [
            { name: "trstctl:application:application_id", value: "commerce" },
            {
              name: "trstctl:application:coverage:v1",
              value: JSON.stringify({
                version: 1,
                as_of: now,
                selected: { review: { ...record, review_id: reviewID }, catalog: { application_id: "commerce", tenant_id: "tenant-a" } },
                active_review_id: "r3",
                comparison: { ...summary, covered_services: 83, application_id: "commerce", tenant_id: "tenant-a" },
              }),
            },
          ],
        },
      },
    });
    signed.mockResolvedValueOnce(proof("r2")).mockResolvedValueOnce(proof("r1"));
    await user.type(screen.getByLabelText("Application ID"), "commerce");
    await user.click(screen.getByRole("button", { name: "Find certificates" }));
    await user.click(await screen.findByRole("button", { name: "Prepare signed report" }));
    expect(await screen.findByRole("button", { name: "Download signed report" })).toBeVisible();
    expect(signed).toHaveBeenCalledWith("commerce", "r2", expect.any(AbortSignal));
    expect(screen.getByText(/This review had already been replaced/)).toBeVisible();
    expect(screen.getByText(/83 of 100 services verified/)).toBeVisible();
    expect(screen.getByText(/85 of 100 services verified/)).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Refresh signed report" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/Could not prepare/);
    expect(screen.queryByRole("button", { name: "Download signed report" })).not.toBeInTheDocument();
    expect(screen.queryByText(/83 of 100 services verified/)).not.toBeInTheDocument();
    expect(screen.getByText(/85 of 100 services verified/)).toBeVisible();
    const fresh = proof("r2");
    signed.mockResolvedValueOnce({ ...fresh, spec_version: "1.7", bom: { ...fresh.bom, specVersion: "1.7" } });
    await user.selectOptions(screen.getByLabelText("CycloneDX version"), "1.7");
    await user.click(screen.getByRole("button", { name: "Prepare signed report" }));
    expect(await screen.findByRole("button", { name: "Download signed report" })).toBeVisible();
    expect(signed).toHaveBeenLastCalledWith("commerce", "r2", expect.any(AbortSignal), "1.7");
    await user.selectOptions(screen.getByLabelText("CycloneDX version"), "1.6");
    expect(screen.queryByRole("button", { name: "Download signed report" })).toBeNull();
  });
  it("clears the last comparison if a refresh returns a different application", async () => {
    const user = setup();
    live.mockResolvedValueOnce({ ...snapshot, comparison: summary }).mockResolvedValueOnce({ ...snapshot, application_id: "different" });
    await user.type(screen.getByLabelText("Application ID"), "commerce");
    await user.click(screen.getByRole("button", { name: "Find certificates" }));
    expect(await screen.findByText("85 of 100 services verified")).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Refresh evidence" }));
    await waitFor(() => expect(live).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.queryByText("85 of 100 services verified")).not.toBeInTheDocument());
    expect(screen.getByRole("alert")).toBeVisible();
    expect(screen.queryByRole("button", { name: "Download comparison" })).not.toBeInTheDocument();
  });
  it("shows removals before saving and follows history with current evidence", async () => {
    const user = setup();
    const digest = "sha256:" + "0".repeat(64);
    const previous = {
      review_id: "r1",
      reviewed_at: now,
      reviewer: "Operations",
      catalog_sha256: "sha256:previous",
    };
    const next = {
      review_id: "r2",
      reviewed_at: now,
      reviewer: "Commerce team",
      previous_review_id: "r1",
      catalog_sha256: digest,
    };
    const draft = {
      ...snapshot,
      comparison: summary,
      active_review_id: "r1",
      catalog_sha256: digest,
      catalog_changes: [
        {
          kind: "service_removed",
          service: "cart",
          environment: "prod",
          before: "team-cart",
        },
      ],
    };
    compare.mockResolvedValue(draft);
    live
      .mockResolvedValueOnce({
        ...draft,
        active_review_id: "r2",
        catalog_review: next,
      })
      .mockResolvedValueOnce({
        ...snapshot,
        active_review_id: "r2",
        catalog_review: previous,
        comparison: summary,
      });
    review.mockRejectedValueOnce(new Error("response interrupted")).mockResolvedValueOnce(next);
    await user.upload(screen.getByLabelText("Service catalog (JSON)"), catalog());
    await user.click(screen.getByRole("button", { name: "Compare catalog" }));
    expect(await screen.findByText("Service removed")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Prepare signed report" })).not.toBeInTheDocument();
    expect(screen.getByText(/cart · prod/)).toBeInTheDocument();
    const commit = screen.getByRole("button", { name: "Save reviewed list" });
    expect(commit).toBeDisabled();
    await user.click(screen.getByLabelText(/I reviewed the expected services/));
    await user.click(commit);
    await user.click(await screen.findByRole("button", { name: "Retry the same save" }));
    expect(await screen.findByText(/Commerce team/)).toBeInTheDocument();
    expect(live).toHaveBeenCalledWith("commerce", expect.anything(), "r2");
    expect(review).toHaveBeenCalledTimes(2);
    expect(review.mock.calls[0]).toEqual([raw, digest, "r1", expect.any(String)]);
    expect(review.mock.calls[1]).toEqual(review.mock.calls[0]);
    await user.click(screen.getByRole("button", { name: "Previous review" }));
    expect(await screen.findByText(/Earlier service list/)).toBeInTheDocument();
    expect(screen.getByText(/Operations/)).toBeInTheDocument();
    expect(live).toHaveBeenLastCalledWith("commerce", expect.anything(), "r1");
    expect(screen.queryByRole("button", { name: "Save reviewed list" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Active review" })).toBeInTheDocument();
  });
  it("keeps a confirmed save distinct from a failed refresh and reopens that exact review", async () => {
    const user = setup();
    const digest = "sha256:" + "b".repeat(64);
    const saved = { review_id: "saved-version", reviewed_at: now, reviewer: "Inventory team", catalog_sha256: digest };
    compare.mockResolvedValue({ ...snapshot, comparison: summary, catalog_sha256: digest });
    review.mockResolvedValueOnce(saved);
    live.mockRejectedValueOnce(new Error("connection interrupted")).mockResolvedValueOnce({
      ...snapshot,
      comparison: summary,
      active_review_id: "newer-version",
      catalog_review: saved,
    });
    await user.upload(screen.getByLabelText("Service catalog (JSON)"), catalog());
    await user.click(screen.getByRole("button", { name: "Compare catalog" }));
    await user.click(await screen.findByLabelText(/I reviewed the expected services/));
    await user.click(screen.getByRole("button", { name: "Save reviewed list" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/Saved review saved-version/);
    expect(screen.queryByRole("button", { name: "Retry the same save" })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Refresh evidence" }));
    expect(await screen.findByText(/Earlier service list/)).toBeInTheDocument();
    expect(screen.getByText(/Inventory team/)).toBeInTheDocument();
    expect(review).toHaveBeenCalledTimes(1);
    expect(compare).toHaveBeenCalledTimes(1);
    expect(live).toHaveBeenLastCalledWith("commerce", expect.anything(), "saved-version");
  });
  it("requires a new comparison when another reviewer changes the saved inventory", async () => {
    const user = setup();
    compare.mockResolvedValue({
      ...snapshot,
      comparison: summary,
      catalog_sha256: "sha256:" + "d".repeat(64),
      active_review_id: "r1",
    });
    review.mockRejectedValueOnce({ status: 409 });
    await user.upload(screen.getByLabelText("Service catalog (JSON)"), catalog());
    await user.click(screen.getByRole("button", { name: "Compare catalog" }));
    await user.click(await screen.findByLabelText(/I reviewed the expected services/));
    await user.click(screen.getByRole("button", { name: "Save reviewed list" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/Compare the file again/);
    expect(screen.queryByRole("button", { name: "Retry the same save" })).not.toBeInTheDocument();
    expect(review).toHaveBeenCalledTimes(1);
  });
  it("keeps the total unknown without a catalog and shows who can fix the last listener", async () => {
    const user = setup();
    await user.type(screen.getByLabelText("Application ID"), " commerce ");
    await user.click(screen.getByRole("button", { name: "Find certificates" }));
    expect(await screen.findByText(/Total service count unknown/)).toBeInTheDocument();
    expect(live).toHaveBeenCalledWith("commerce", expect.anything());
    expect(screen.getByRole("link", { name: member.name })).toHaveAttribute("href", "/identities?identity=id%20one");
    expect(screen.getByText(/Checkout team/)).toBeInTheDocument();
    expect(screen.getByText(/2 of 3 listeners/)).toBeInTheDocument();
    expect(screen.getByText("shop west")).toBeInTheDocument();
    expect(screen.getByText("new-fingerprint")).toBeInTheDocument();
    expect(screen.getByText(/Outside policy/)).toBeInTheDocument();
    await user.clear(screen.getByLabelText("Application ID"));
    expect(screen.queryByText("shop west")).not.toBeInTheDocument();
  });
  it("uses the original file, explains missing services and clears the result if refresh fails", async () => {
    const user = setup();
    await user.upload(screen.getByLabelText("Service catalog (JSON)"), catalog());
    await user.click(screen.getByRole("button", { name: "Compare catalog" }));
    expect(await screen.findByText("85 of 100 services verified")).toBeInTheDocument();
    expect(compare).toHaveBeenCalledWith(raw, expect.anything());
    expect(screen.getByText(/Payments pause/)).toBeInTheDocument();
    expect(screen.getByText(/No matching certificate identity/)).toBeInTheDocument();
    expect(screen.getByText("missing-id")).toBeInTheDocument();
    compare.mockRejectedValueOnce(new Error("unavailable"));
    await user.click(screen.getByRole("button", { name: "Refresh evidence" }));
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    expect(screen.queryByText("85 of 100 services verified")).not.toBeInTheDocument();
    expect(live).not.toHaveBeenCalled();
  });
  it("shows rollback separately and never treats an incomplete inventory as complete", async () => {
    const user = setup();
    compare
      .mockResolvedValueOnce({
        ...snapshot,
        comparison: { ...summary, state: "rolled_back", covered_services: 1, expected_services: 1, services: [], gaps: [] },
      })
      .mockResolvedValueOnce({ ...snapshot, comparison: { ...summary, state: "unknown", expected_services: null, gaps: [{ reason: "catalog_stale" }] } });
    await user.upload(screen.getByLabelText("Service catalog (JSON)"), catalog());
    await user.click(screen.getByRole("button", { name: "Compare catalog" }));
    expect(await screen.findByText("1 of 1 services restored")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Refresh evidence" }));
    expect(await screen.findByText(/Total service count unknown/)).toBeInTheDocument();
    expect(screen.getByText(/Get a current catalog/)).toBeInTheDocument();
    expect(screen.queryByText("1 of 1 services restored")).not.toBeInTheDocument();
  });
  it("offers a next step when the owner inventory has no matches and refuses an oversized catalog", async () => {
    const user = setup();
    live.mockResolvedValueOnce({ ...snapshot, identities: [] });
    await user.type(screen.getByLabelText("Application ID"), "commerce");
    await user.click(screen.getByRole("button", { name: "Find certificates" }));
    expect(await screen.findByText(/No certificate identities/)).toBeInTheDocument();
    await user.upload(screen.getByLabelText("Service catalog (JSON)"), catalog("big.json", "x".repeat(1048577)));
    await user.click(screen.getByRole("button", { name: "Compare catalog" }));
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent(/1 MiB/));
    expect(compare).not.toHaveBeenCalled();
  });
});
