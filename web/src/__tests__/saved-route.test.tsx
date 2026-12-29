import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, it, vi } from "vitest";
import { SavedRoute } from "@/pages/notifications/SavedRoute";
import type { NotificationRoutingPolicy } from "@/lib/api";

const { preview, grant } = vi.hoisted(() => ({
  preview: vi.fn(),
  grant: { enforced: true, runnable: true, who: { tenant_id: "t1", subject: "reader", permissions: ["notifications:read"] } },
}));
vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => ({ user: grant.who }) }));
vi.mock("@/lib/capabilities", () => ({
  useRuntimeOperationExecution: (op: string) => ({ ...grant, runnable: grant.runnable && op === "previewNotificationRouting" }),
}));
vi.mock("@/lib/api", () => ({ api: { notificationRoutingPreview: preview } }));
const rule: NotificationRoutingPolicy = {
  tenant_id: "t1",
  id: "saved-route",
  scope_kind: "asset",
  scope_ref: "certificate/abc",
  name: "Selected rule",
  default_channels: ["email"],
  channels_by_severity: { critical: ["pagerduty", "email"] },
  created_at: "2026-12-15T10:00:00Z",
  updated_at: "2026-12-16T10:00:00Z",
  digest_interval_seconds: 3600,
  digest_timezone: "UTC",
  digest_preview: { interval_seconds: 3600, timezone: "UTC", next_run_at: "2026-12-20T00:00:00Z" },
};
const response = {
  resolution_order: ["asset", "owner", "workspace", "global"],
  matched_policy: rule,
  delivery_ready: true,
  effective_channels: ["email"],
  missing_channels: [],
  explanation: "untrusted remote prose",
};
function panel(policy: NotificationRoutingPolicy = rule) {
  return (
    <SavedRoute channels={[{ id: "email", label: "Sample", category: "smtp", delivery: "outbox", enabled: true, configured: true }]} policies={[policy]} />
  );
}
const check = () => screen.getByRole("button", { name: "Check saved route" });
async function open() {
  const user = userEvent.setup();
  const page = render(panel());
  await user.click(screen.getByText("Which saved rule would apply?"));
  return { page, user };
}
beforeEach(() => {
  preview.mockReset();
  grant.enforced = true;
  grant.runnable = true;
  grant.who = { tenant_id: "t1", subject: "reader", permissions: ["notifications:read"] };
});

it("asks only on demand, gives all four selectors to the server, and keeps routing evidence separate from delivery", async () => {
  const { user } = await open();
  expect(preview).not.toHaveBeenCalled();
  await user.selectOptions(screen.getByLabelText("Alert severity"), "critical");
  await user.selectOptions(screen.getByLabelText("Alert workspace"), "certificate-lifecycle");
  await user.type(screen.getByLabelText("Owner reference"), "owner/group");
  await user.type(screen.getByLabelText("Asset reference"), "certificate/abc");
  preview.mockResolvedValue({ ...response, effective_channels: ["pagerduty", "email"], missing_channels: ["pagerduty"], delivery_ready: false });
  await user.click(check());
  expect(preview).toHaveBeenCalledExactlyOnceWith({
    severity: "critical",
    workspace: "certificate-lifecycle",
    asset_ref: "certificate/abc",
    owner_ref: "owner/group",
  });
  expect(await screen.findByText("Selected rule")).toBeVisible();
  expect(screen.getByRole("status")).toHaveTextContent("pagerduty, email");
  expect(screen.getByRole("status")).toHaveTextContent("Missing or disabled channels");
  expect(screen.getByRole("status")).toHaveTextContent("pagerduty");
  expect(screen.queryByText("untrusted remote prose")).toBeNull();
  expect(screen.queryByText(/delivery confirmed/i)).toBeNull();
  await user.clear(screen.getByLabelText("Asset reference"));
  expect(screen.queryByRole("status")).toBeNull();
});
it.each(["owner", "workspace", "global"] as const)("shows a verified %s match with no send claim", async (scope) => {
  const scope_ref = scope === "owner" ? "owner/1" : scope === "workspace" ? "trust-operations" : undefined;
  const policy = { ...rule, scope_kind: scope, scope_ref };
  const user = userEvent.setup();
  render(panel(policy));
  await user.click(screen.getByText("Which saved rule would apply?"));
  if (scope === "owner") await user.type(screen.getByLabelText("Owner reference"), "owner/1");
  if (scope === "workspace") await user.selectOptions(screen.getByLabelText("Alert workspace"), "trust-operations");
  preview.mockResolvedValue({ ...response, matched_policy: policy });
  await user.click(check());
  expect(await screen.findByText("Selected rule")).toBeVisible();
  expect(screen.getByRole("status")).toHaveTextContent("email");
  expect(screen.getByRole("status")).toHaveTextContent(/no message was sent/i);
});
it("accepts an empty legacy response as no automatic match and preserves server fallbacks", async () => {
  const { user } = await open();
  preview.mockResolvedValue({ ...response, matched_policy: undefined, effective_channels: null, missing_channels: null, delivery_ready: false });
  await user.click(check());
  expect(await screen.findByText(/No automatic rule matched/)).toBeVisible();
  expect(screen.getByRole("status")).toHaveTextContent(/fallback/);
});
it.each(["no grant", "scope denied", "no principal", "preflight absent"])("withholds lookup when %s", (reason) => {
  if (reason === "no grant") grant.who.permissions = [];
  if (reason === "scope denied") grant.runnable = false;
  if (reason === "no principal") grant.who.subject = "";
  if (reason === "preflight absent") grant.enforced = false;
  render(panel());
  expect(screen.queryByText("Which saved rule would apply?")).toBeNull();
  expect(preview).not.toHaveBeenCalled();
});
it.each([
  ["tenant", { matched_policy: { ...rule, tenant_id: "t2" } }],
  ["asset", { matched_policy: { ...rule, scope_ref: "certificate/other" } }],
  ["manual", { matched_policy: { ...rule, scope_kind: "manual" } }],
  ["version", { matched_policy: { ...rule, updated_at: "2099-01-01T00:00:00Z" } }],
  ["channel mismatch", { missing_channels: ["webhook"], delivery_ready: false }],
  ["unrelated destination", { effective_channels: ["unknown-channel"] }],
  ["false positive", { effective_channels: [], delivery_ready: true }],
  ["hidden route", { matched_policy: undefined }],
  ["precedence", { resolution_order: ["manual", "global"] }],
] as const)("discards contradictory %s evidence", async (_reason, bad) => {
  const { user } = await open();
  await user.type(screen.getByLabelText("Asset reference"), "certificate/abc");
  preview.mockResolvedValue({ ...response, ...bad });
  await user.click(check());
  expect(await screen.findByRole("alert")).toHaveTextContent(/could not verify/i);
  expect(screen.queryByText("Selected rule")).toBeNull();
});
it("rejects malformed references locally, handles denials without leaking backend text and permits a fresh check", async () => {
  const { user } = await open();
  const field = screen.getByLabelText("Owner reference");
  await user.type(field, "https://bad.example");
  expect(check()).toBeDisabled();
  expect(preview).not.toHaveBeenCalled();
  await user.clear(field);
  await user.type(screen.getByLabelText("Asset reference"), "certificate/abc");
  preview.mockRejectedValueOnce(new Error("do not show backend detail")).mockResolvedValueOnce(response);
  await user.click(check());
  expect(await screen.findByRole("alert")).toHaveTextContent(/could not verify/i);
  expect(screen.queryByText(/do not show backend/)).toBeNull();
  await user.click(check());
  expect(await screen.findByText("Selected rule")).toBeVisible();
});
it.each(["form", "role", "tenant", "rules"])("does not revive earlier response after a %s change", async (reason) => {
  const { user, page } = await open();
  let release!: (value: unknown) => void;
  preview.mockReturnValue(new Promise((resolve) => (release = resolve)));
  await user.type(screen.getByLabelText("Asset reference"), "certificate/abc");
  await user.click(check());
  expect(check()).toBeDisabled();
  if (reason === "form") {
    await user.clear(screen.getByLabelText("Asset reference"));
    await user.type(screen.getByLabelText("Asset reference"), "certificate/abc");
  }
  if (reason === "role") {
    grant.runnable = false;
    page.rerender(panel());
    grant.runnable = true;
    page.rerender(panel());
  }
  if (reason === "tenant") {
    grant.who.tenant_id = "t2";
    page.rerender(panel());
    grant.who.tenant_id = "t1";
    page.rerender(panel());
  }
  if (reason === "rules") page.rerender(panel({ ...rule, updated_at: "2099-01-01T00:00:00Z" }));
  await act(async () => release(response));
  expect(screen.queryByText("Selected rule")).toBeNull();
  expect(screen.queryByRole("alert")).toBeNull();
});

it("suggests saved references but rejects a broader match that ignores the selected asset", async () => {
  const user = userEvent.setup();
  const global = { ...rule, id: "global", name: "Global fallback rule", scope_kind: "global" as const, scope_ref: undefined };
  render(<SavedRoute policies={[global, rule]} channels={[]} />);
  await user.click(screen.getByText("Which saved rule would apply?"));
  const entry = screen.getByLabelText("Asset reference");
  const suggestions = document.getElementById(entry.getAttribute("list")!);
  expect(suggestions?.querySelector("option")).toHaveAttribute("value", "certificate/abc");
  await user.type(entry, "certificate/abc");
  preview.mockResolvedValue({ ...response, matched_policy: global });
  await user.click(check());
  expect(await screen.findByRole("alert")).toHaveTextContent(/could not verify/i);
  expect(screen.queryByRole("status")).toBeNull();
});

it("identifies a matched policy with no channel for this severity without claiming the event is undeliverable", async () => {
  const { user } = await open();
  await user.type(screen.getByLabelText("Asset reference"), "certificate/abc");
  preview.mockResolvedValue({ ...response, delivery_ready: false, effective_channels: null, missing_channels: null });
  await user.click(check());
  expect(await screen.findByRole("status")).toHaveTextContent(/selects no channel/);
  expect(screen.getByRole("status")).toHaveTextContent(/server fallback/);
});
