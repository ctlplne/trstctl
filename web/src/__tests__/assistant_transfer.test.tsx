import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { AssistantTools } from "@/pages/AssistantTools";

const { callMCPTool } = vi.hoisted(() => ({ callMCPTool: vi.fn() }));
vi.mock("@/lib/api", async (orig) => ({ ...(await orig<typeof import("@/lib/api")>()), api: { callMCPTool } }));
const id = "a104f43d-6425-4c09-82fe-6b91833a12cf";
const second = "eb858bdf-b9f7-425c-a29c-c685a6abb112";
const rowTool = "rest_list_switching_import_rows";
const form = (tool: string, runnable = true, readOnly = true) => (
  <MemoryRouter>
    <AssistantTools catalog={{ read_only: readOnly, tools: [tool] }} runnable={runnable} recheck={vi.fn()} />
  </MemoryRouter>
);
function start(tool: string) {
  const user = userEvent.setup();
  render(form(tool));
  callMCPTool.mockResolvedValue({ tool, text: "Read only." });
  const invoke = screen.getByRole("button", { name: "Invoke" });
  expect(screen.queryByLabelText("Subject")).toBeNull();
  return { user, invoke };
}
const fill = (name: string, value: string) => fireEvent.change(screen.getByLabelText(name), { target: { value } });
describe("Product help import and renewal previews", () => {
  beforeEach(() => {
    callMCPTool.mockReset();
  });
  it.each([
    ["rest_list_switching_imports", "", { query: { limit: "100" } }],
    ["rest_get_switching_import", "Import ID", { path_params: { id } }],
    ["rest_list_switching_waves", "Import ID", { path_params: { id } }],
    ["rest_get_switching_wave", "Transfer ID", { path_params: { id } }],
  ] as const)("sends only the allowed identifiers for %s", async (tool, label, args) => {
    const { user, invoke } = start(tool);
    if (label) {
      expect(invoke).toBeDisabled();
      fill(label, "not-an-id");
      expect(invoke).toBeDisabled();
      fill(label, id);
    }
    await user.click(invoke);
    expect(callMCPTool).toHaveBeenCalledExactlyOnceWith(tool, args);
    await screen.findByText("Read only.");
  });
  it("retains both filters through numeric row cursors and starts over after edits", async () => {
    const { user, invoke } = start(rowTool);
    const result = (n: number) => ({
      tool: rowTool,
      text: "Intake",
      truncated: true,
      next_cursor: String(n),
      findings: [
        {
          kind: "switching_import_row",
          finding_id: "row-" + n,
          summary: "Row " + n,
          attributes: {
            import_id: id,
            outcome: "expired",
            watch_status: "serves_other",
            owner_assigned: "false",
            certificate_recorded: "true",
            row_number: String(n),
            gaps: "0",
            raw: "must stay hidden",
            fingerprint: "unexpected value",
          },
        },
      ],
    });
    callMCPTool.mockResolvedValueOnce(result(23)).mockResolvedValueOnce(result(33)).mockResolvedValueOnce(result(23));
    fill("Import ID", id);
    await user.selectOptions(screen.getByLabelText("Import outcome"), "expired");
    await user.selectOptions(screen.getByLabelText("Endpoint observation"), "serves_other");
    await user.click(invoke);
    const query = { limit: "20", outcome: "expired", watch_status: "serves_other" };
    expect(callMCPTool).toHaveBeenLastCalledWith(rowTool, { path_params: { id }, query });
    for (const text of ["Row 23", "Owner assigned", "No", "Yes", "23", "0"]) expect(await screen.findByText(text)).toBeVisible();
    expect(screen.getByText("Serves another certificate", { selector: "dd" })).toBeVisible();
    expect(screen.queryByText(/must stay hidden|unexpected value/)).toBeNull();
    await user.click(screen.getByRole("button", { name: "Next page" }));
    expect(callMCPTool).toHaveBeenLastCalledWith(rowTool, { path_params: { id }, query: { ...query, after: "23" } });
    await user.click(await screen.findByRole("button", { name: "Previous page" }));
    expect(callMCPTool).toHaveBeenLastCalledWith(rowTool, { path_params: { id }, query });
    await screen.findByText("Row 23");
    await user.selectOptions(screen.getByLabelText("Endpoint observation"), "matched");
    expect(screen.queryByText("Row 23")).toBeNull();
    expect(screen.queryByRole("button", { name: "Next page" })).toBeNull();
    await user.click(invoke);
    expect(callMCPTool).toHaveBeenLastCalledWith(rowTool, { path_params: { id }, query: { ...query, watch_status: "matched" } });
  });
  it.each(["invalid", "0", "21", "16", "2147483648"])("refuses an unsafe continuation %s", async (next_cursor) => {
    const { user, invoke } = start(rowTool);
    callMCPTool
      .mockResolvedValueOnce({ tool: rowTool, text: "first", next_cursor: "21" })
      .mockResolvedValueOnce({ tool: rowTool, text: "second", next_cursor });
    fill("Import ID", id);
    await user.click(invoke);
    await user.click(await screen.findByRole("button", { name: "Next page" }));
    expect(await screen.findByText(/cannot safely continue/)).toBeVisible();
    expect(screen.queryByRole("button", { name: "Next page" })).toBeNull();
    expect(screen.getByRole("button", { name: "Previous page" })).toBeEnabled();
    expect(callMCPTool).toHaveBeenCalledTimes(2);
  });
  it("previews public inventory without changing the original content or accepting private keys", async () => {
    const tool = "rest_preview_switching_import";
    const { user, invoke } = start(tool);
    fill("Import name", "Pilot");
    fill("Public inventory", "-----BEGIN PRIVATE KEY-----");
    expect(invoke).toBeDisabled();
    expect(screen.getByText(/Remove private keys/)).toBeVisible();
    const csv = "Hostname,serial\na.example.test,12345\n";
    fill("Public inventory", csv);
    fill("Column mapping", "Hostname=common_name\nHostname=issuer");
    expect(invoke).toBeDisabled();
    fill("Column mapping", "Hostname=common_name");
    callMCPTool.mockResolvedValueOnce({
      tool,
      text: "Preview",
      findings: [
        {
          kind: "switching_import_preview",
          finding_id: "preview",
          summary: "Counts",
          attributes: { rows_total: "1", mapped_with_gaps: "1", new_owners: "0", sample_truncated: "false", preview_digest: "unreviewed" },
        },
      ],
    });
    await user.click(invoke);
    expect(callMCPTool).toHaveBeenCalledExactlyOnceWith(tool, { body: { name: "Pilot", export: csv, column_map: { Hostname: "common_name" } } });
    for (const text of ["Mapped with gaps", "New owners", "0", "No"]) expect(await screen.findByText(text)).toBeVisible();
    expect(screen.queryByText("unreviewed")).toBeNull();
  });
  it.each([
    '{"results":[{"key":"not-a-permitted-inventory-field"}]}',
    '{"results":[{"dynamic_params":["skip"]}]}',
    '{"results":[],"results":[]}',
    '{"results":',
  ])("enforces the native public export checks before submitting %s", async (body) => {
    const { user, invoke } = start("rest_preview_switching_import");
    fill("Import name", "QA import");
    fill("Public inventory", body);
    expect(screen.getByRole("alert")).toBeVisible();
    expect(invoke).toBeDisabled();
    await user.click(invoke);
    expect(callMCPTool).not.toHaveBeenCalled();
  });
  it("uses exactly the chosen account order or export with no leftover fields", async () => {
    const tool = "rest_preview_switching_import";
    const { user, invoke } = start(tool);
    fill("Import name", "Order example");
    fill("Public inventory", "old");
    await user.selectOptions(screen.getByLabelText("Inventory source"), "order");
    expect(screen.queryByLabelText("Public inventory")).toBeNull();
    fill("Discovery run ID", id);
    fill("CA order number", "77");
    fill("Owner ID", second);
    expect(invoke).toBeDisabled();
    fill("Certificate fingerprint (SHA-256)", "7".repeat(64));
    await user.click(invoke);
    expect(callMCPTool).toHaveBeenCalledExactlyOnceWith(tool, {
      body: { name: "Order example", account_order: { run_id: id, order_id: "77", owner_id: second, fingerprint: "7".repeat(64) } },
    });
  });
  it("requires an explicit issuer and unique assignments for a transfer preview", async () => {
    const tool = "rest_preview_switching_wave";
    const { user, invoke } = start(tool);
    fill("Import ID", id);
    fill("Transfer name", "East fleet");
    fill("Row number", "4");
    fill("Deployment target ID", second);
    expect(invoke).toBeDisabled();
    await user.selectOptions(screen.getByLabelText("Issuer source"), "external");
    fill("Issuer ID", "external-east");
    await user.click(screen.getByRole("button", { name: "Add assignment" }));
    const rows = screen.getAllByLabelText("Row number");
    fireEvent.change(rows[1], { target: { value: "4" } });
    fireEvent.change(screen.getAllByLabelText("Deployment target ID")[1], { target: { value: id } });
    expect(invoke).toBeDisabled();
    fireEvent.change(rows[1], { target: { value: "7" } });
    fireEvent.change(screen.getAllByLabelText("Profile name")[1], { target: { value: "internal" } });
    await user.click(invoke);
    expect(callMCPTool).toHaveBeenCalledExactlyOnceWith(tool, {
      path_params: { id },
      body: {
        name: "East fleet",
        assignments: [
          { row_number: 4, target_id: second },
          { row_number: 7, target_id: id, profile_name: "internal" },
        ],
        issuer: { source: "external", id: "external-east" },
      },
    });
  });
  it.each<[unknown, string]>([
    ["0", "0"],
    ["3", "3"],
    [undefined, "Unknown for this rollback"],
    [{ count: "7" }, "Unknown for this rollback"],
    ["-1", "Unknown for this rollback"],
  ])("distinguishes deployment withdrawal count %s from missing history", async (deploys_withdrawn, label) => {
    const tool = "rest_get_switching_wave";
    const { user, invoke } = start(tool);
    fill("Transfer ID", id);
    callMCPTool.mockResolvedValueOnce({
      tool,
      text: "Reviewed",
      findings: [
        {
          kind: "switching_wave",
          finding_id: id,
          summary: "Recorded",
          attributes: { status: "rolled_back", import_id: second, wave_id: id, deploys_withdrawn },
        },
      ],
    });
    await user.click(invoke);
    expect(await screen.findByText("Deployment jobs withdrawn or recalled")).toBeVisible();
    expect(screen.getByText(label)).toBeVisible();
    expect(screen.getByText("Rolled back")).toBeVisible();
  });
  it("keeps mixed catalogs closed and unavailable invocations disabled", () => {
    const view = render(form(rowTool, true, false));
    expect(screen.queryByRole("button", { name: "Invoke" })).toBeNull();
    view.rerender(form(rowTool, false));
    fill("Import ID", id);
    expect(screen.getByRole("button", { name: "Invoke" })).toBeDisabled();
    expect(callMCPTool).not.toHaveBeenCalled();
  });
});
