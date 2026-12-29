import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ApiError } from "@/lib/apiTransport";
import { IncidentClosurePanel } from "@/pages/incidents/IncidentClosurePanel";

const { perms, mocks } = vi.hoisted(() => ({
  perms: { allowed: new Set<string>(["incidents:read", "incidents:write"]) },
  mocks: { getIncidentClosure: vi.fn(), closeIncidentExecution: vi.fn() },
}));

vi.mock("@/components/rbac", () => ({ useCan: (permission: string) => perms.allowed.has(permission) }));
vi.mock("@/lib/heldActionsApi", async (original) => ({ ...(await original<typeof import("@/lib/heldActionsApi")>()), ...mocks }));

const notClosed = () => new ApiError(404, JSON.stringify({ status: 404, detail: "this incident is not closed" }));
const closure = { incident_id: "ex-1", resolution: "Replaced the key.", closed_by: "ops@example.test", closed_at: "2026-12-23T08:00:00Z" };

describe("closing an incident", () => {
  beforeEach(() => {
    perms.allowed = new Set(["incidents:read", "incidents:write"]);
    for (const mock of Object.values(mocks)) mock.mockReset();
    mocks.getIncidentClosure.mockRejectedValue(notClosed());
  });

  it("says an open incident is open and closes it with a resolution", async () => {
    const user = userEvent.setup();
    mocks.closeIncidentExecution.mockResolvedValue(closure);
    render(<IncidentClosurePanel executionId="ex-1" />);
    expect(await screen.findByText("This incident is open.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Close incident ex-1" }));
    const dialog = await screen.findByRole("dialog");
    const confirm = within(dialog).getByRole("button", { name: "Close incident ex-1" });
    expect(confirm).toBeDisabled();
    await user.type(within(dialog).getByRole("textbox", { name: /Resolution/ }), "Replaced the key.");
    mocks.getIncidentClosure.mockResolvedValue(closure);
    await user.click(confirm);
    await waitFor(() => expect(mocks.closeIncidentExecution).toHaveBeenCalledWith("ex-1", { resolution: "Replaced the key." }, expect.any(String)));
    expect(await screen.findByText("Replaced the key.")).toBeInTheDocument();
    expect(screen.getByText("No ServiceNow incident was resolved with this closure.")).toBeInTheDocument();
  });

  it("sends the approved ServiceNow binding and shows the state of its resolution", async () => {
    const user = userEvent.setup();
    mocks.closeIncidentExecution.mockResolvedValue({ ...closure, servicenow: "queued" });
    render(<IncidentClosurePanel executionId="ex-1" />);
    await user.click(await screen.findByRole("button", { name: "Close incident ex-1" }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByRole("textbox", { name: /Resolution/ }), "done");
    await user.click(within(dialog).getByRole("checkbox", { name: /Also resolve the ServiceNow incident/ }));
    const confirm = within(dialog).getByRole("button", { name: "Close incident ex-1" });
    expect(confirm).toBeDisabled();
    await user.type(within(dialog).getByRole("textbox", { name: /ServiceNow address/ }), "https://corp.service-now.com");
    mocks.getIncidentClosure.mockResolvedValue({ ...closure, servicenow: "queued" });
    await user.click(confirm);
    await waitFor(() =>
      expect(mocks.closeIncidentExecution).toHaveBeenCalledWith(
        "ex-1",
        { resolution: "done", servicenow: { instance_url: "https://corp.service-now.com", token_ref: "servicenow-response-token" } },
        expect.any(String),
      ),
    );
    expect(await screen.findByText("Waiting for ServiceNow")).toBeInTheDocument();
  });

  it("shows why a ServiceNow resolution failed", async () => {
    mocks.getIncidentClosure.mockResolvedValue({ ...closure, servicenow: "failed", servicenow_error: "ServiceNow answered 401." });
    render(<IncidentClosurePanel executionId="ex-1" />);
    expect(await screen.findByText("ServiceNow was not resolved")).toBeInTheDocument();
    expect(screen.getByText("ServiceNow answered 401.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Close incident ex-1" })).not.toBeInTheDocument();
  });

  it("keeps the dialog open and says why when the closure is refused", async () => {
    const user = userEvent.setup();
    mocks.closeIncidentExecution.mockRejectedValue(new ApiError(503, JSON.stringify({ status: 503, detail: "ServiceNow ITSM integration is not configured" })));
    render(<IncidentClosurePanel executionId="ex-1" />);
    await user.click(await screen.findByRole("button", { name: "Close incident ex-1" }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByRole("textbox", { name: /Resolution/ }), "done");
    await user.click(within(dialog).getByRole("button", { name: "Close incident ex-1" }));
    expect(await within(dialog).findByText(/ServiceNow ITSM integration is not configured/)).toBeInTheDocument();
  });

  it("offers no close without the permission, and says which", async () => {
    perms.allowed = new Set(["incidents:read"]);
    render(<IncidentClosurePanel executionId="ex-1" />);
    expect(await screen.findByText(/Ask an administrator for the incident write permission/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Close incident ex-1" })).not.toBeInTheDocument();
  });

  it("says when the closure cannot be read or loaded", async () => {
    perms.allowed = new Set(["incidents:write"]);
    const { unmount } = render(<IncidentClosurePanel executionId="ex-1" />);
    expect(screen.getByText(/You may not read the closure/)).toBeInTheDocument();
    unmount();
    perms.allowed = new Set(["incidents:read"]);
    mocks.getIncidentClosure.mockRejectedValue(new ApiError(500, JSON.stringify({ status: 500, detail: "store down" })));
    render(<IncidentClosurePanel executionId="ex-1" />);
    expect(await screen.findByText("The closure could not be loaded.", { selector: "p" })).toBeInTheDocument();
  });
});
