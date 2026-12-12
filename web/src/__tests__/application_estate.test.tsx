import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { AppQueryProvider } from "@/lib/query";
import { ApplicationEstatePanel } from "@/pages/posture/ApplicationEstate";

const { live, compare, review, signed } = vi.hoisted(() => ({
  signed: vi.fn(),
  live: vi.fn(),
  compare: vi.fn(),
  review: vi.fn(),
}));
vi.mock("@/lib/api", () => ({
  api: {
    getApplicationEstate: live,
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
