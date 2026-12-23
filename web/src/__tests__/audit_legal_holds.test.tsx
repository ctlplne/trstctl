import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { axe } from "vitest-axe";
import { AppQueryProvider } from "@/lib/query";
import { ApiError } from "@/lib/apiTransport";
import { AuditLegalHoldsPanel } from "@/pages/audit/AuditLegalHoldsPanel";

const { auth, mocks } = vi.hoisted(() => ({
  auth: {
    user: { subject: "admin", tenant_id: "t1", permissions: ["audit:read", "audit:write"] } as {
      subject: string;
      tenant_id: string;
      permissions: string[];
    } | null,
  },
  mocks: { archiveLegalHolds: vi.fn(), placeArchiveLegalHold: vi.fn(), releaseArchiveLegalHold: vi.fn() },
}));

vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => auth }));
vi.mock("@/lib/reportsApi", async (original) => ({ ...(await original<typeof import("@/lib/reportsApi")>()), ...mocks }));

const segment = "tenant/t1/audit/audit-12345.jws";
const applied = {
  id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
  object: segment,
  reason: "litigation 2026-208",
  placed_by: "admin@example.test",
  placed_at: "2026-12-01T10:00:00Z",
  status: "applied" as const,
};
const released = {
  ...applied,
  id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
  object: "tenant/t1/audit/audit-1.jws",
  status: "released" as const,
  released_at: "2026-12-02T10:00:00Z",
};
const reportHold = {
  ...applied,
  id: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
  object: "tenant/t1/reports/run.json",
  report_run_id: "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
};

function renderPanel() {
  return render(
    <AppQueryProvider>
      <AuditLegalHoldsPanel />
    </AppQueryProvider>,
  );
}

describe("archive legal holds panel", () => {
  beforeEach(() => {
    auth.user = { subject: "admin", tenant_id: "t1", permissions: ["audit:read", "audit:write"] };
    for (const mock of Object.values(mocks)) mock.mockReset();
    mocks.archiveLegalHolds.mockResolvedValue({ items: [applied, released, reportHold] });
  });

  it("lists each hold with the state the bucket reported", async () => {
    renderPanel();
    const table = await screen.findByRole("table", { name: "Held archive objects" });
    expect(within(table).getByText(segment)).toBeInTheDocument();
    expect(within(table).getAllByText("Applied")).toHaveLength(2);
    expect(table.querySelector('[data-status-value="released"]')).toHaveTextContent("Released");
    expect(within(table).getAllByText("litigation 2026-208")).toHaveLength(3);
    // A hold that a report run owns is released from the run, so no button is offered.
    expect(within(table).getByText("Release it from the report run.")).toBeInTheDocument();
    expect(within(table).getAllByRole("button", { name: /^Release the hold on / })).toHaveLength(1);
  });

  it("says when nothing is held", async () => {
    mocks.archiveLegalHolds.mockResolvedValue({ items: [] });
    renderPanel();
    expect(await screen.findByText("No object is held")).toBeInTheDocument();
  });

  it("says when the list is cut short and reads the next page on request", async () => {
    const user = userEvent.setup();
    mocks.archiveLegalHolds.mockResolvedValueOnce({ items: [applied], next_cursor: "page-2" }).mockResolvedValueOnce({ items: [released] });
    renderPanel();
    expect(await screen.findByText("The list shows the newest holds. There are more.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Show more holds" }));
    const table = await screen.findByRole("table", { name: "Held archive objects" });
    expect(await within(table).findByText(released.object)).toBeInTheDocument();
    expect(within(table).getByText(segment)).toBeInTheDocument();
    expect(mocks.archiveLegalHolds).toHaveBeenLastCalledWith(undefined, "page-2");
    expect(screen.queryByRole("button", { name: "Show more holds" })).not.toBeInTheDocument();
  });

  it("shows no cursor note when the list is whole", async () => {
    mocks.archiveLegalHolds.mockResolvedValue({ items: [applied], next_cursor: "" });
    renderPanel();
    await screen.findByRole("table", { name: "Held archive objects" });
    expect(screen.queryByText(/There are more/)).not.toBeInTheDocument();
  });

  it("says why the next page could not be read", async () => {
    const user = userEvent.setup();
    mocks.archiveLegalHolds
      .mockResolvedValueOnce({ items: [applied], next_cursor: "page-2" })
      .mockRejectedValueOnce(new ApiError(500, JSON.stringify({ status: 500, detail: "store down" })));
    renderPanel();
    await user.click(await screen.findByRole("button", { name: "Show more holds" }));
    expect(await screen.findByText(/store down/)).toBeInTheDocument();
  });

  it("reviews a hold before placing it and sends one request with one idempotency key", async () => {
    let finish: (value: unknown) => void = () => {};
    mocks.placeArchiveLegalHold.mockReturnValue(new Promise((resolve) => (finish = resolve)));
    const user = userEvent.setup();
    renderPanel();
    await screen.findByRole("table", { name: "Held archive objects" });
    await user.type(screen.getByLabelText(/Object name/), segment);
    await user.type(screen.getByLabelText(/Reason/), "audit 2026");
    await user.click(screen.getByRole("button", { name: "Review hold" }));
    const dialog = await screen.findByRole("dialog", { name: "Hold this object?" });
    expect(within(dialog).getByText(segment)).toBeInTheDocument();
    expect(within(dialog).getByText("audit 2026")).toBeInTheDocument();
    expect(mocks.placeArchiveLegalHold).not.toHaveBeenCalled();
    await user.dblClick(within(dialog).getByRole("button", { name: "Place hold" }));
    expect(mocks.placeArchiveLegalHold).toHaveBeenCalledTimes(1);
    expect(mocks.placeArchiveLegalHold).toHaveBeenCalledWith({ object: segment, reason: "audit 2026" }, expect.stringMatching(/.{8,}/));
    mocks.archiveLegalHolds.mockResolvedValue({ items: [applied, { ...applied, status: "pending" }] });
    finish({ ...applied, status: "pending" });
    expect(await screen.findByText(`Hold requested for ${segment}.`)).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).toBeNull();
    await waitFor(() => expect(mocks.archiveLegalHolds).toHaveBeenCalledTimes(2));
  });

  it("asks for the object and a reason before it opens the review", async () => {
    const user = userEvent.setup();
    renderPanel();
    await screen.findByRole("table", { name: "Held archive objects" });
    await user.click(screen.getByRole("button", { name: "Review hold" }));
    expect(await screen.findByText("Enter the object name.")).toBeInTheDocument();
    expect(screen.getByText("Enter a reason of 1 to 512 characters.")).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("keeps the review open and shows the server's words when a hold is refused", async () => {
    mocks.placeArchiveLegalHold.mockRejectedValue(new ApiError(404, JSON.stringify({ detail: "no archive object x" })));
    const user = userEvent.setup();
    renderPanel();
    await screen.findByRole("table", { name: "Held archive objects" });
    await user.type(screen.getByLabelText(/Object name/), "x");
    await user.type(screen.getByLabelText(/Reason/), "r");
    await user.click(screen.getByRole("button", { name: "Review hold" }));
    await user.click(await screen.findByRole("button", { name: "Place hold" }));
    const dialog = screen.getByRole("dialog");
    expect(await within(dialog).findByText("no archive object x")).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: "Place hold" })).toBeEnabled();
  });

  it("confirms a release and replays the same key on a retry", async () => {
    mocks.releaseArchiveLegalHold.mockRejectedValueOnce(new ApiError(409, JSON.stringify({ detail: "cannot be released from its current state" })));
    mocks.releaseArchiveLegalHold.mockResolvedValueOnce({ ...applied, status: "release_pending" });
    const user = userEvent.setup();
    renderPanel();
    await user.click(await screen.findByRole("button", { name: `Release the hold on ${segment}` }));
    const dialog = await screen.findByRole("dialog", { name: "Release this hold?" });
    expect(mocks.releaseArchiveLegalHold).not.toHaveBeenCalled();
    await user.click(within(dialog).getByRole("button", { name: "Release hold" }));
    expect(await within(dialog).findByText("cannot be released from its current state")).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Release hold" }));
    expect(await screen.findByText(`Release requested for ${segment}.`)).toBeInTheDocument();
    const [first, second] = mocks.releaseArchiveLegalHold.mock.calls;
    expect(first[0]).toBe(applied.id);
    expect(second).toEqual(first);
  });

  it("can be cancelled without sending anything", async () => {
    const user = userEvent.setup();
    renderPanel();
    await user.click(await screen.findByRole("button", { name: `Release the hold on ${segment}` }));
    await user.click(await screen.findByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(mocks.releaseArchiveLegalHold).not.toHaveBeenCalled();
  });

  it("shows a reader the list but no way to hold or release", async () => {
    auth.user = { subject: "auditor", tenant_id: "t1", permissions: ["audit:read"] };
    renderPanel();
    await screen.findByRole("table", { name: "Held archive objects" });
    expect(screen.queryByRole("button", { name: "Review hold" })).toBeNull();
    expect(screen.queryByRole("button", { name: /^Release the hold on / })).toBeNull();
  });

  it("explains a refused read and does not call the server without audit:read", async () => {
    auth.user = { subject: "viewer", tenant_id: "t1", permissions: ["certs:read"] };
    renderPanel();
    expect(screen.getByText(/Your role cannot read archive legal holds/)).toBeInTheDocument();
    expect(mocks.archiveLegalHolds).not.toHaveBeenCalled();

    mocks.archiveLegalHolds.mockRejectedValue(new ApiError(403, "{}"));
    auth.user = { subject: "admin", tenant_id: "t1", permissions: ["audit:read"] };
    renderPanel();
    expect(await screen.findAllByText(/Your role cannot read archive legal holds/)).not.toHaveLength(0);
  });

  it("treats an archive without holds as not set up, not as a fault", async () => {
    mocks.archiveLegalHolds.mockRejectedValue(new ApiError(503, JSON.stringify({ detail: "archive legal holds are not configured" })));
    renderPanel();
    expect(await screen.findByText("Archive legal holds are not set up on this installation")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Review hold" })).toBeNull();
    expect(screen.queryByText("Legal holds are unavailable")).toBeNull();
  });

  it("shows other read failures as errors", async () => {
    mocks.archiveLegalHolds.mockRejectedValue(new ApiError(500, JSON.stringify({ detail: "store down" })));
    renderPanel();
    expect(await screen.findAllByText("Legal holds are unavailable")).not.toHaveLength(0);
  });

  it("has no accessibility violations, with the review open", async () => {
    const user = userEvent.setup();
    const { container } = renderPanel();
    await screen.findByRole("table", { name: "Held archive objects" });
    expect(await axe(container)).toHaveNoViolations();
    await user.type(screen.getByLabelText(/Object name/), segment);
    await user.type(screen.getByLabelText(/Reason/), "r");
    await user.click(screen.getByRole("button", { name: "Review hold" }));
    await screen.findByRole("dialog");
    expect(await axe(document.body)).toHaveNoViolations();
  });
});
