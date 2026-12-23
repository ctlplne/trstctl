import { beforeEach, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { axe } from "vitest-axe";
import { AppQueryProvider } from "@/lib/query";
import { IntlProvider } from "@/i18n/I18nProvider";
import { PAMBreakGlassPanel } from "@/pages/PAMBreakGlassPanel";
import { PAMCheckoutPanel } from "@/pages/PAMCheckoutPanel";

// A272: a named responder releases a break-glass account once, after a
// confirmation that every approver is notified; the dialog shows the
// password, the current one-time code and the hardware key holders, and
// checks it in. Another approver records the post-incident review; the
// responder is never offered their own. Reviewed check-outs never offer a
// break-glass or web console account.

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    pamTargets: vi.fn(),
    pamEmergencyGrants: vi.fn(),
    singleOperator: vi.fn(),
    openPAMEmergencyCheckout: vi.fn(),
    checkInPAMCheckout: vi.fn(),
    reviewPAMEmergencyGrant: vi.fn(),
    pamCheckouts: vi.fn(),
  },
}));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

const grant = (sessionID: string, responder: string, status = "pending") => ({
  session_id: sessionID,
  responder,
  reason: "IdP outage",
  target_type: "breakglass",
  target_id: "okta-bg",
  role: "bg/okta",
  opened_at: "2026-11-07T18:00:00Z",
  expires_at: "2026-11-07T18:05:00Z",
  review: { status },
});

beforeEach(() => {
  for (const mock of Object.values(apiMock)) mock.mockReset();
  apiMock.pamTargets.mockResolvedValue({
    items: [
      { id: "okta-bg", target_type: "breakglass", provider_id: "okta-org", allowed_roles: ["bg/okta"], account_secret: "bg/okta", enabled: true },
      { id: "grafana-admin", target_type: "webconsole", allowed_roles: ["consoles/grafana"], account_secret: "consoles/grafana", enabled: true },
      { id: "orders-vault", target_type: "postgres", provider_id: "pam-pg-vault", allowed_roles: ["db/orders"], account_secret: "db/orders", enabled: true },
    ],
  });
  apiMock.pamEmergencyGrants.mockResolvedValue({ items: [] });
  apiMock.singleOperator.mockResolvedValue({ enabled: false });
  apiMock.pamCheckouts.mockResolvedValue({ items: [] });
});

function mount(subject: string, canRelease: boolean, canReview: boolean) {
  return render(
    <AppQueryProvider>
      <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
        <PAMBreakGlassPanel subject={subject} canRelease={canRelease} canReview={canReview} />
      </IntlProvider>
    </AppQueryProvider>,
  );
}

it("releases a break-glass account once after confirming every approver is notified, shows its code and key holders, and checks it in (A272)", async () => {
  const user = userEvent.setup();
  apiMock.openPAMEmergencyCheckout.mockResolvedValue({
    checkout: { request_id: "release-1", target_type: "breakglass", target_id: "okta-bg", expires_at: "2026-11-07T18:05:00Z", status: "revealed" },
    credential: JSON.stringify({
      username: "breakglass@corp.example",
      password: "Bg-Released-Password-1",
      totp_code: "492039",
      totp_valid_until: "2026-11-07T18:00:30Z",
    }),
    hardware_key_holders: ["alice", "bob"],
    emergency: grant("release-1", "carol"),
  });
  apiMock.checkInPAMCheckout.mockResolvedValue({ request_id: "release-1", status: "checked_in" });
  const view = mount("carol", true, false);
  const account = await screen.findByRole("combobox", { name: "Break-glass account" });
  expect(within(account).queryByRole("option", { name: "grafana-admin" })).not.toBeInTheDocument();
  await user.selectOptions(account, "okta-bg");
  await user.type(screen.getByRole("textbox", { name: "Reason" }), "IdP outage");
  await user.click(screen.getByRole("button", { name: "Release now" }));
  expect(apiMock.openPAMEmergencyCheckout).not.toHaveBeenCalled();
  expect(screen.getByRole("alert")).toHaveTextContent("Every approver is notified now");
  await user.click(screen.getByRole("button", { name: "Release" }));
  await waitFor(() =>
    expect(apiMock.openPAMEmergencyCheckout).toHaveBeenCalledWith(
      { request_id: expect.any(String), target_type: "breakglass", target_id: "okta-bg", reason: "IdP outage", ttl_seconds: 300 },
      expect.any(String),
    ),
  );
  const dialog = await screen.findByRole("dialog", { name: "Break-glass credential for okta-bg" });
  expect(dialog).toHaveTextContent("breakglass@corp.example");
  expect(dialog).toHaveTextContent("492039");
  expect(dialog).toHaveTextContent("alice, bob");
  expect(await axe(view.container)).toHaveNoViolations();
  await user.click(within(dialog).getByRole("button", { name: "Check in now (rotates the password)" }));
  await waitFor(() => expect(apiMock.checkInPAMCheckout).toHaveBeenCalledWith("release-1", expect.any(String)));
  await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  expect(screen.getByRole("status")).toHaveTextContent("okta-bg was checked in");
});

it("records another approver's post-incident review and never offers responders their own (A258)", async () => {
  const user = userEvent.setup();
  apiMock.pamEmergencyGrants.mockResolvedValue({ items: [grant("g-1", "carol"), grant("g-2", "dave")] });
  apiMock.reviewPAMEmergencyGrant.mockResolvedValue(reviewed("g-1"));
  mount("dave", false, true);
  const table = await screen.findByRole("table", { name: "Emergency grants" });
  const rows = within(table).getAllByRole("row");
  expect(within(rows[2]).queryByRole("button")).not.toBeInTheDocument();
  expect(rows[2]).toHaveTextContent("Review pending");
  expect(screen.queryByRole("button", { name: "Release now" })).not.toBeInTheDocument();
  await user.click(within(rows[1]).getByRole("button", { name: "Review okta-bg" }));
  const form = screen.getByRole("form", { name: "Post-incident review of okta-bg" });
  await user.selectOptions(within(form).getByRole("combobox", { name: "Outcome" }), "unjustified");
  await user.type(within(form).getByRole("textbox", { name: "Notes" }), "No outage on record");
  await user.click(within(form).getByRole("button", { name: "Save review" }));
  await waitFor(() =>
    expect(apiMock.reviewPAMEmergencyGrant).toHaveBeenCalledWith("g-1", { outcome: "unjustified", notes: "No outage on record" }, expect.any(String)),
  );
});

it("never offers a break-glass or web console account for a reviewed check-out (A272, A273)", async () => {
  render(
    <AppQueryProvider>
      <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
        <PAMCheckoutPanel subject="op" canRequest canCheckInAny={false} />
      </IntlProvider>
    </AppQueryProvider>,
  );
  const options = await screen.findAllByRole("option");
  const labels = options.map((option) => option.textContent ?? "");
  expect(labels.some((label) => label.includes("orders-vault"))).toBe(true);
  expect(labels.some((label) => label.includes("okta-bg") || label.includes("grafana-admin"))).toBe(false);
});

// A258-L2: each grant says which approvers its notice was also addressed to by
// name; a grant that named none went to the approval channels only.
it("shows which approvers each emergency grant notified by name (A258-L2)", async () => {
  apiMock.pamEmergencyGrants.mockResolvedValue({
    items: [{ ...grant("g-named", "oncall@ops.example"), notified_approvers: ["dana", "eli"] }, grant("g-channels", "oncall@ops.example")],
  });
  mount("auditor@ops.example", false, false);
  const table = await screen.findByRole("table", { name: "Emergency grants" });
  expect(within(table).getByRole("columnheader", { name: "Notified by name" })).toBeInTheDocument();
  expect(within(table).getByText("dana, eli")).toBeInTheDocument();
  expect(within(table).getByText("Approval channels only")).toBeInTheDocument();
});

function reviewed(sessionID: string, responder = "carol", reviewer = "dave") {
  return {
    ...grant(sessionID, responder),
    review: { status: "reviewed", reviewer, outcome: "unjustified", notes: "No outage on record", reviewed_at: "2026-11-07T19:00:00Z" },
  };
}

it("distinguishes two incidents on the same target and saves only the selected grant", async () => {
  const user = userEvent.setup();
  const first = grant("g-first", "carol");
  const second = { ...grant("g-second", "eli"), reason: "Console outage" };
  const confirmed = { ...reviewed("g-second", "eli"), reason: second.reason };
  apiMock.pamEmergencyGrants.mockResolvedValueOnce({ items: [first, second] }).mockResolvedValue({ items: [first, confirmed] });
  apiMock.reviewPAMEmergencyGrant.mockResolvedValue(confirmed);
  mount("dave", false, true);

  const table = await screen.findByRole("table", { name: "Emergency grants" });
  const controls = within(table).getAllByRole("button", { name: "Review okta-bg" });
  expect(controls[0]).toHaveAccessibleDescription("Grant ID g-first");
  expect(controls[1]).toHaveAccessibleDescription("Grant ID g-second");
  await user.click(controls[1]);
  const form = screen.getByRole("form", { name: "Post-incident review of okta-bg" });
  await waitFor(() => expect(form).toHaveFocus());
  expect(form).toHaveTextContent("Grant ID g-second");
  expect(form).toHaveTextContent("breakglass/okta-bg");
  expect(form).toHaveTextContent("eli");
  expect(form).toHaveTextContent("Console outage");
  expect(form).not.toHaveTextContent("g-first");
  expect(within(form).getByText(/Opened/)).toHaveTextContent(/18:00:00|6:00:00/);
  expect(within(form).getByText(/Scheduled expiry/)).toHaveTextContent(/18:05:00|6:05:00/);
  expect(form).toHaveTextContent(/does not end access/);
  await user.selectOptions(within(form).getByRole("combobox"), "unjustified");
  await user.type(within(form).getByRole("textbox"), "No outage on record");
  await user.click(within(form).getByRole("button", { name: "Save review" }));
  expect(await screen.findByText("The post-incident review was recorded. Grant ID g-second")).toBeVisible();
  expect(await within(table).findByText(/unjustified, by dave/)).toBeVisible();
  expect(within(table).getByRole("button", { name: "Review okta-bg" })).toHaveAccessibleDescription("Grant ID g-first");
  expect(apiMock.reviewPAMEmergencyGrant).toHaveBeenCalledTimes(1);
  expect(apiMock.reviewPAMEmergencyGrant).toHaveBeenCalledWith("g-second", { notes: "No outage on record", outcome: "unjustified" }, expect.any(String));
});

it("retries an unchanged review with one key, then starts a new decision for edited notes or a different grant", async () => {
  const user = userEvent.setup();
  apiMock.pamEmergencyGrants.mockResolvedValue({ items: [grant("g-first", "carol"), grant("g-second", "eli")] });
  apiMock.reviewPAMEmergencyGrant.mockRejectedValue(new Error("Reply interrupted"));
  mount("dave", false, true);
  const buttons = await screen.findAllByRole("button", { name: "Review okta-bg" });
  await user.click(buttons[0]);
  const notes = () => screen.getByRole("textbox", { name: "Notes" });
  const save = async () => {
    await user.click(screen.getByRole("button", { name: "Save review" }));
    await screen.findByText("Reply interrupted");
  };
  await user.type(notes(), "No outage");
  await save();
  await save();
  await user.type(notes(), " on record");
  await save();
  await user.click(buttons[1]);
  expect(notes()).toHaveValue("");
  await user.type(notes(), "No outage on record");
  await save();
  const calls = apiMock.reviewPAMEmergencyGrant.mock.calls;
  expect(calls.map(([id]) => id)).toEqual(["g-first", "g-first", "g-first", "g-second"]);
  expect(calls[0][2]).toMatch(/\S/);
  expect(calls[1][2]).toBe(calls[0][2]);
  expect(calls[2][2]).not.toBe(calls[1][2]);
  expect(calls[3][2]).not.toBe(calls[2][2]);
});

it.each(["session", "outcome", "reviewer", "notes", "sole", "timestamp", "status"])("refuses a mismatched review receipt for %s", async (field) => {
  const user = userEvent.setup();
  const item = reviewed("g-first");
  const response = {
    ...item,
    session_id: field === "session" ? "g-second" : item.session_id,
    review: {
      ...item.review,
      ...(field === "outcome" && { outcome: "justified" }),
      ...(field === "reviewer" && { reviewer: "another" }),
      ...(field === "notes" && { notes: "Other review notes" }),
      ...(field === "timestamp" && { reviewed_at: "" }),
      ...(field === "sole" && { sole_operator: true }),
      ...(field === "status" && { status: "pending" }),
    },
  };
  apiMock.pamEmergencyGrants.mockResolvedValue({ items: [grant("g-first", "carol")] });
  apiMock.reviewPAMEmergencyGrant.mockResolvedValue(response);
  mount("dave", false, true);
  await user.click(await screen.findByRole("button", { name: "Review okta-bg" }));
  await user.selectOptions(screen.getByRole("combobox", { name: "Outcome" }), "unjustified");
  await user.type(screen.getByRole("textbox", { name: "Notes" }), "No outage on record");
  await user.click(screen.getByRole("button", { name: "Save review" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(/could not confirm this review/);
  expect(screen.queryByText(/The post-incident review was recorded/)).toBeNull();
  expect(screen.queryByText("Other review notes")).toBeNull();
});

it("discards a draft if the reviewer loses permission or changes", async () => {
  const user = userEvent.setup();
  apiMock.pamEmergencyGrants.mockResolvedValue({ items: [grant("g-first", "carol")] });
  const panel = (subject: string, canReview: boolean) => (
    <AppQueryProvider>
      <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
        <PAMBreakGlassPanel subject={subject} canRelease={false} canReview={canReview} />
      </IntlProvider>
    </AppQueryProvider>
  );
  const { rerender } = render(panel("dave", true));
  await user.click(await screen.findByRole("button", { name: "Review okta-bg" }));
  await user.type(screen.getByRole("textbox", { name: "Notes" }), "Draft evidence");
  rerender(panel("dave", false));
  expect(screen.queryByRole("form")).toBeNull();
  expect(screen.queryByRole("button", { name: "Review okta-bg" })).toBeNull();
  rerender(panel("dave", true));
  expect(screen.queryByRole("form")).toBeNull();
  await user.click(await screen.findByRole("button", { name: "Review okta-bg" }));
  expect(screen.getByRole("textbox", { name: "Notes" })).toHaveValue("");
  rerender(panel("eli", true));
  expect(screen.queryByRole("form")).toBeNull();
  expect(apiMock.reviewPAMEmergencyGrant).not.toHaveBeenCalled();
});

it("refreshes changed grants and distinguishes an unavailable list from no emergency access", async () => {
  const user = userEvent.setup();
  const first = grant("g-first", "carol");
  apiMock.pamEmergencyGrants
    .mockResolvedValueOnce({ items: [first] })
    .mockResolvedValueOnce({ items: [{ ...first, reason: "Updated context" }] })
    .mockRejectedValueOnce(new Error("private service message"))
    .mockResolvedValue({ items: [] });
  mount("dave", false, true);
  await user.click(await screen.findByRole("button", { name: "Review okta-bg" }));
  const refresh = () => user.click(screen.getByRole("button", { name: "Refresh emergency grants" }));
  await refresh();
  expect(await screen.findByText("Updated context")).toBeVisible();
  expect(screen.queryByRole("form")).toBeNull();
  await refresh();
  expect(await screen.findByText("Could not load emergency grants")).toBeVisible();
  expect(screen.queryByRole("table")).toBeNull();
  expect(screen.queryByText("No emergency access has been used.")).toBeNull();
  expect(screen.queryByText("private service message")).toBeNull();
  await refresh();
  expect(await screen.findByText("No emergency access has been used.")).toBeVisible();
  expect(apiMock.reviewPAMEmergencyGrant).not.toHaveBeenCalled();
});

it("keeps self-review behind the single-operator action and resets its confirmation when the decision changes", async () => {
  const user = userEvent.setup();
  apiMock.singleOperator.mockResolvedValue({ enabled: true, available: true, sole_operator_standing: true });
  const accepted = reviewed("g-self", "dave");
  const confirmed = { ...accepted, review: { ...accepted.review, sole_operator: true } };
  apiMock.pamEmergencyGrants.mockResolvedValueOnce({ items: [grant("g-self", "dave")] }).mockResolvedValue({ items: [confirmed] });
  apiMock.reviewPAMEmergencyGrant.mockResolvedValue(confirmed);
  mount("dave", false, true);
  await user.click(await screen.findByRole("button", { name: "Review okta-bg" }));
  const form = screen.getByRole("form", { name: "Post-incident review of okta-bg" });
  await user.type(within(form).getByRole("textbox"), "No outage on record");
  expect(within(form).queryByRole("button", { name: "Save review" })).toBeNull();
  fireEvent.submit(form);
  expect(apiMock.reviewPAMEmergencyGrant).not.toHaveBeenCalled();
  await user.click(within(form).getByRole("button", { name: "Approve as the only operator" }));
  await user.selectOptions(within(form).getByRole("combobox"), "unjustified");
  expect(within(form).queryByRole("button", { name: "Record single-operator approval" })).toBeNull();
  expect(apiMock.reviewPAMEmergencyGrant).not.toHaveBeenCalled();
  await user.click(within(form).getByRole("button", { name: "Approve as the only operator" }));
  await user.click(within(form).getByRole("button", { name: "Record single-operator approval" }));
  expect(await screen.findByText("The post-incident review was recorded. Grant ID g-self")).toBeVisible();
  expect(await screen.findByText("Single-operator review")).toBeVisible();
  expect(apiMock.reviewPAMEmergencyGrant).toHaveBeenCalledWith(
    "g-self",
    { outcome: "unjustified", notes: "No outage on record", single_operator: true },
    expect.any(String),
  );
});

it("says that a failed opening gave no access and asks for no review", async () => {
  const failed = { ...grant("failed-1", "bob", "not_opened"), review: { status: "not_opened", notes: "the opening failed and no access was given" } };
  apiMock.pamEmergencyGrants.mockResolvedValue({ items: [failed] });
  mount("alice", false, true);
  expect(await screen.findByText("Not opened: no access was given.")).toBeVisible();
  expect(screen.getByText("the opening failed and no access was given")).toBeVisible();
  expect(screen.queryByRole("button", { name: /^Review okta-bg/ })).toBeNull();
});
