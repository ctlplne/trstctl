import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { AppQueryProvider } from "@/lib/query";
import { RbacProvider } from "@/components/rbac";
import { SecretRotationHistory } from "@/pages/secrets/SecretRotationHistory";

const mocks = vi.hoisted(() => ({ auditWindow: vi.fn(), secretRotation: vi.fn() }));
vi.mock("@/lib/api", async (original) => ({ ...(await original<typeof import("@/lib/api")>()), api: mocks }));
vi.mock("@/auth/AuthProvider", async (original) => ({
  ...(await original<typeof import("@/auth/AuthProvider")>()),
  useAuth: () => ({ user: { tenant_id: "org", subject: "alex", permissions: ["audit:read", "secrets:read"] } }),
}));
const id = "6bb970ed-00b1-414e-9229-dc62257f6829";
const job = {
  id,
  phase: "completed",
  terminal: true,
  provider: "orders",
  key: "reader",
  credential_valid: true,
  consumers: ["reporting", "payments"],
  consumer_states: [
    { consumer: "reporting", verified_version: 7, adopted: true },
    { consumer: "payments", verified_version: 6, adopted: true },
  ],
  consumer_adoption: "adopted",
  result_version: 6,
  created_at: "2026-12-18T19:11:40Z",
  terminal_at: "2026-12-18T19:12:24Z",
};
const event = (sequence: number, type: string, data: Record<string, unknown>) => ({
  id: "event-" + sequence,
  tenant_id: "org",
  type,
  sequence,
  time: "2026-12-18T19:12:24Z",
  data,
});
const published = {
  ...event(92, "secret.rotated", { name: "reader", result_version: 6, sealed: "not-a-value-to-display" }),
  actor: { subject: "static-rotation:" + id },
};
const finished = event(98, "secret.static_rotation.advanced", { id, phase: "completed", from_phase: "verified" });
const report = (seq: number, consumer = "reporting", version = 6, state = "verified") =>
  event(seq, "secret.delivery.reported", { state, consumer, items: [{ name: "reader", version }] });
function page(allowed = true) {
  render(
    <MemoryRouter>
      <AppQueryProvider>
        <RbacProvider permissions={allowed ? ["secrets:read", "audit:read"] : ["secrets:read"]}>
          <SecretRotationHistory submitted={job} />
        </RbacProvider>
      </AppQueryProvider>
    </MemoryRouter>,
  );
}
const compare = "Compare application confirmations";
async function open() {
  const user = userEvent.setup();
  page();
  const button = await screen.findByRole("button", { name: compare });
  expect(mocks.auditWindow).not.toHaveBeenCalled();
  await user.click(button);
  return user;
}
describe("Application confirmation against rotation history", () => {
  beforeEach(() => {
    mocks.secretRotation.mockReset().mockResolvedValue(job);
    mocks.auditWindow.mockReset();
  });
  it("orders the exact receipt by sequence even for identical times and a later live version", async () => {
    const events = [
      report(90),
      report(95, "reporting", 6, "injected"),
      report(96, "other"),
      report(97, "payments"),
      report(99, "reporting", 7),
      report(103),
      report(100),
    ];
    mocks.auditWindow.mockResolvedValueOnce({ events: [published, finished] }).mockResolvedValueOnce({ events });
    await open();
    const panel = within(await screen.findByRole("region", { name: "Application confirmation history" }));
    expect(await panel.findByText("Confirmation recorded after completion")).toBeVisible();
    expect(panel.getByText("Confirmation recorded before completion")).toBeVisible();
    expect(mocks.auditWindow.mock.calls.map((c) => c[0])).toEqual([
      { q: id, since: job.created_at, type: "secret.static_rotation.advanced,secret.rotated", limit: 100, window: "earliest" },
      { q: "reader", since: job.created_at, type: "secret.delivery.reported,secret.deleted,secret.created", limit: 100, window: "earliest" },
    ]);
    expect(panel.getByRole("link", { name: "Event 100" })).toHaveAttribute("href", expect.stringContaining("as_of=100"));
    for (const seq of [92, 95, 97, 98]) expect(panel.getByRole("link", { name: "Event " + seq })).toBeVisible();
    for (const seq of [90, 96, 99, 103]) expect(panel.queryByRole("link", { name: "Event " + seq })).toBeNull();
    expect(screen.queryByText(/not-a-value-to-display/)).toBeNull();
  });
  it("matches readable evidence exactly and stops at deletion even when a name and version are reused", async () => {
    const data = { format: "trstctl.protected-audit-source/v1" };
    const one = report(96),
      two = report(97, "payments");
    mocks.auditWindow.mockResolvedValueOnce({ events: [published, finished] }).mockResolvedValueOnce({
      events: [{ ...one, data }, { ...two, data }, event(102, "secret.deleted", { name: "reader" }), report(105, "payments")],
      readable_events: [
        { id: one.id, sequence: one.sequence, data: one.data },
        { id: two.id, sequence: two.sequence, data: two.data, sensitive_erased: true },
      ],
    });
    await open();
    expect(await screen.findByText("Confirmation recorded before completion")).toBeVisible();
    expect(screen.queryByText("Confirmation recorded after completion")).toBeNull();
    expect(screen.getByText("No matching confirmation shown")).toBeVisible();
    expect(screen.getByText(/Some records are unavailable/)).toBeVisible();
  });
  it.each([
    [published, { ...finished, tenant_id: "other" }],
    [{ ...published, actor: { subject: "static-rotation:another" } }, finished],
    [published, event(98, "secret.static_rotation.advanced", { id: "another", phase: "completed" })],
    [published, finished, finished],
  ])("withholds a comparison without a unique matching publication and completion", async (...events) => {
    mocks.auditWindow.mockResolvedValueOnce({ events }).mockResolvedValueOnce({ events: [report(99)] });
    await open();
    expect(await screen.findByText(/Could not match the audit records/)).toBeVisible();
    expect(screen.queryByText(/Confirmation recorded/)).toBeNull();
  });
  it("drops a prior result if a new audit request fails", async () => {
    mocks.auditWindow
      .mockResolvedValueOnce({ events: [published, finished] })
      .mockResolvedValueOnce({ events: [report(99)] })
      .mockRejectedValue(new Error("private database text"));
    const user = await open();
    expect(await screen.findByText("Confirmation recorded after completion")).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Refresh comparison" }));
    expect(await screen.findByText(/Could not match the audit records/)).toBeVisible();
    expect(screen.queryByText(/Confirmation recorded|private database text/)).toBeNull();
  });
  it("exposes no audit controls or queries to a secret reader", async () => {
    page(false);
    expect(await screen.findByText("Rotation completed.")).toBeVisible();
    expect(screen.queryByRole("button", { name: compare })).toBeNull();
    expect(mocks.auditWindow).not.toHaveBeenCalled();
  });
});
