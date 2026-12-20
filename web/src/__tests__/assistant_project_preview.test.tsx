import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { AssistantTools } from "@/pages/AssistantTools";

const { callMCPTool } = vi.hoisted(() => ({ callMCPTool: vi.fn() }));
vi.mock("@/lib/api", async (orig) => ({ ...(await orig<typeof import("@/lib/api")>()), api: { callMCPTool } }));
const restore = "rest_preview_secret_restore";
const promote = "rest_preview_secret_promotion";
const form = (tool: string, runnable = true, readOnly = true) => (
  <MemoryRouter>
    <AssistantTools catalog={{ read_only: readOnly, tools: [tool] }} runnable={runnable} recheck={vi.fn()} />
  </MemoryRouter>
);
const fill = (name: string, value: string) => fireEvent.change(screen.getByLabelText(name), { target: { value } });
function start(tool: string) {
  const user = userEvent.setup();
  const view = render(form(tool));
  callMCPTool.mockResolvedValue({ tool, text: "Preview only." });
  const invoke = screen.getByRole("button", { name: "Invoke" });
  expect(screen.queryByLabelText("Subject")).toBeNull();
  expect(invoke).toBeDisabled();
  fill("Project slug", "pilot-1");
  fill(tool === restore ? "Environment" : "Source environment", "staging");
  return { user, invoke, view };
}

describe("Read-only project previews", () => {
  beforeEach(() => {
    callMCPTool.mockReset();
  });
  it("uses an explicit UTC point and reveals only restore totals including retained deletions", async () => {
    const { user, invoke } = start(restore);
    fill("Restore point (UTC)", "2899-02-08T01:24");
    expect(invoke).toBeDisabled();
    fill("Restore point (UTC)", "2025-02-08T01:24:31");
    fill("Relative folder", "db/reporting");
    callMCPTool.mockResolvedValue({
      tool: restore,
      text: "Preview",
      findings: [
        {
          kind: "secret_restore_preview",
          finding_id: "plan",
          summary: "Counts",
          attributes: {
            changes: "3",
            restore: "2",
            restore_deleted: "1",
            blocked: "0",
            created_since: "8",
            unchanged: "6",
            target_only_listed: "hidden",
            name: "private-record",
            plan_digest: "private-plan",
            reason: "sensitive-reason",
          },
        },
      ],
    });
    await user.click(invoke);
    expect(callMCPTool).toHaveBeenCalledExactlyOnceWith(restore, {
      path_params: { project: "pilot-1" },
      body: { environment: "staging", at: "2025-02-08T01:24:31Z", folder: "db/reporting" },
    });
    for (const text of [
      "Planned changes",
      "Restore prior versions",
      "Restore retained deletions",
      "Created since restore point",
      "Unchanged",
      "Blocked",
      "0",
      "1",
      "2",
      "3",
      "6",
      "8",
    ])
      expect(await screen.findByText(text)).toBeVisible();
    expect(screen.queryByText(/sensitive-reason|private-record|private-plan|hidden/)).toBeNull();
    fill("Relative folder", "db");
    expect(screen.queryByText("Planned changes")).toBeNull();
    expect(callMCPTool).toHaveBeenCalledTimes(1);
  });
  it("uses separate promotion environments without inventing a folder or apply digest", async () => {
    const { user, invoke } = start(promote);
    fill("Target environment", "staging");
    expect(invoke).toBeDisabled();
    fill("Target environment", "production");
    callMCPTool.mockResolvedValue({
      tool: promote,
      text: "Preview",
      findings: [
        {
          kind: "secret_promotion_preview",
          finding_id: "plan",
          summary: "Counts",
          attributes: {
            changes: "4",
            create: "3",
            update: "1",
            blocked: "0",
            unchanged: "8",
            target_only_listed: "2",
            restore_deleted: "hidden",
            key: "private-record",
          },
        },
      ],
    });
    await user.click(invoke);
    expect(callMCPTool).toHaveBeenCalledExactlyOnceWith(promote, { path_params: { project: "pilot-1" }, body: { from: "staging", to: "production" } });
    for (const text of ["Planned changes", "Create", "Update", "Unchanged", "Target-only entries listed", "Blocked", "0", "1", "2", "3", "4", "8"])
      expect(await screen.findByText(text)).toBeVisible();
    expect(screen.queryByText(/hidden|private-record/)).toBeNull();
  });
  it.each(["/tmp", "a/../b", "team//prod", "x/", "./root", " db", "x".repeat(257)])("rejects unsupported folder %s", async (folder) => {
    const { user, invoke } = start(promote);
    fill("Target environment", "production");
    fill("Relative folder", folder);
    expect(invoke).toBeDisabled();
    await user.click(invoke);
    expect(callMCPTool).not.toHaveBeenCalled();
  });
  it("does not reinterpret a denied, mixed or changed project as the reviewed scope", async () => {
    const { user, invoke, view } = start(promote);
    fill("Target environment", "production");
    fill("Project slug", "Alpha");
    expect(invoke).toBeDisabled();
    fill("Project slug", "pilot-1");
    view.rerender(form(promote, false));
    expect(invoke).toBeDisabled();
    await user.click(invoke);
    expect(callMCPTool).not.toHaveBeenCalled();
    view.rerender(form(restore));
    expect(screen.getByLabelText("Project slug")).toHaveValue("");
    view.rerender(form(promote, true, false));
    expect(screen.queryByRole("button", { name: "Invoke" })).toBeNull();
  });
});
