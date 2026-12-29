import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { axe } from "vitest-axe";
import { RbacProvider } from "@/components/rbac";
import { ApiError } from "@/lib/api";
import type { RehearsalRun, RehearsalScenario } from "@/lib/api-types.gen";
import { AppQueryProvider } from "@/lib/query";
import { RehearsalsPanel } from "@/pages/incidents/RehearsalsPanel";

const { listScenariosMock, listRunsMock, startMock, saveMock, reviseMock, identitiesMock, profilesMock } = vi.hoisted(() => ({
  listScenariosMock: vi.fn(),
  listRunsMock: vi.fn(),
  startMock: vi.fn(),
  saveMock: vi.fn(),
  reviseMock: vi.fn(),
  identitiesMock: vi.fn(),
  profilesMock: vi.fn(),
}));
vi.mock("@/lib/rehearsalsApi", async (original) => {
  const actual = await original<typeof import("@/lib/rehearsalsApi")>();
  return {
    ...actual,
    listRehearsalScenarios: listScenariosMock,
    listRehearsalRuns: listRunsMock,
    startRehearsalRun: startMock,
    saveRehearsalScenario: saveMock,
    reviseRehearsalScenario: reviseMock,
  };
});
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return {
    ...actual,
    api: {
      ...actual.api,
      identities: identitiesMock,
      issuers: vi.fn().mockResolvedValue([]),
      profiles: profilesMock,
      connectorTargets: vi.fn().mockResolvedValue({ items: [] }),
    },
  };
});

const identityID = "33333333-3333-4333-8333-333333333333";
const scenario: RehearsalScenario = {
  id: "44444444-4444-4444-8444-444444444444",
  name: "Edge outage",
  kind: "target_outage",
  revision: 2,
  candidate: { kind: "target", ref: "edge-1" },
  data_set: { kind: "identities", identity_ids: [identityID] },
  steps: [
    { action: "deliver_to_unreachable_target", expect: "retried_with_backoff" },
    { action: "exhaust_retries", expect: "dead_lettered_and_alerted" },
  ],
  created_at: "2026-12-01T10:00:00Z",
  updated_at: "2026-12-02T10:00:00Z",
};

function run(patch: Partial<RehearsalRun>): RehearsalRun {
  return {
    id: "run-1",
    scenario_id: scenario.id,
    scenario_revision: 2,
    mode: "mocked_rehearsal",
    status: "completed",
    verdict: "matched",
    label: "mocked: matched",
    candidate: scenario.candidate,
    connector_versions: {},
    data_set_digest: "d".repeat(64),
    expected: scenario.steps,
    observations: [
      { step: 1, effect: "retried_with_backoff", source: "mock" },
      { step: 2, effect: "dead_lettered_and_alerted", source: "mock" },
    ],
    tool_version: "0.8.0",
    started_at: "2026-12-03T09:00:00Z",
    completed_at: "2026-12-03T09:00:01Z",
    started_by: "operator@example.com",
    detail: "every one of 2 steps had its expected effect",
    ...patch,
  };
}

const all = ["incidents:read", "incidents:write", "incidents:game-day", "connectors:write"];

function mount(permissions: string[] = all) {
  return render(
    <RbacProvider permissions={permissions}>
      <AppQueryProvider>
        <RehearsalsPanel />
      </AppQueryProvider>
    </RbacProvider>,
  );
}

async function openScenario(user: ReturnType<typeof userEvent.setup>) {
  await user.click(await screen.findByRole("button", { name: "Open Edge outage" }));
  return screen.findByRole("heading", { name: "Edge outage" });
}

beforeEach(() => {
  for (const mock of [listScenariosMock, listRunsMock, startMock, saveMock, reviseMock, identitiesMock, profilesMock]) mock.mockReset();
  profilesMock.mockResolvedValue([]);
  listScenariosMock.mockResolvedValue({ scenarios: [scenario] });
  listRunsMock.mockResolvedValue({ runs: [] });
  identitiesMock.mockResolvedValue([{ id: identityID, name: "web-1", kind: "workload", status: "active" }]);
});

describe("Failure rehearsals", () => {
  it("lists the saved scenarios in plain words", async () => {
    mount();
    const grid = await screen.findByRole("table", { name: "Saved rehearsal scenarios" });
    expect(within(grid).getByText("Edge outage")).toBeInTheDocument();
    expect(within(grid).getByText("Target outage")).toBeInTheDocument();
    expect(within(grid).getByText("Deployment target")).toBeInTheDocument();
  });

  it("says so when there are no scenarios", async () => {
    listScenariosMock.mockResolvedValue({ scenarios: [] });
    mount();
    expect(await screen.findByText("No scenarios yet")).toBeInTheDocument();
  });

  it("names a refused read", async () => {
    listScenariosMock.mockRejectedValue(new ApiError(403, JSON.stringify({ detail: "forbidden" })));
    mount();
    expect(await screen.findByText(/Reading scenarios and runs needs the incidents:read permission/)).toBeInTheDocument();
    expect(screen.getByText("Permission denied")).toBeInTheDocument();
  });

  it("treats a switched-off feature as unavailable, not as a fault", async () => {
    listScenariosMock.mockRejectedValue(new ApiError(501, JSON.stringify({ detail: "not enabled" })));
    mount();
    expect(await screen.findByText("Rehearsals are not switched on")).toBeInTheDocument();
    expect(screen.queryByText("Could not load the scenarios")).not.toBeInTheDocument();
  });

  it("shows a failed read as a failure", async () => {
    listScenariosMock.mockRejectedValue(new ApiError(500, JSON.stringify({ detail: "database unavailable" })));
    mount();
    expect(await screen.findByText("Could not load the scenarios")).toBeInTheDocument();
  });

  it("offers saving only with incidents:write and running only with incidents:game-day", async () => {
    const user = userEvent.setup();
    mount(["incidents:read"]);
    await screen.findByRole("table", { name: "Saved rehearsal scenarios" });
    expect(screen.queryByRole("button", { name: "New scenario" })).not.toBeInTheDocument();
    expect(screen.getByText(/needs the incidents:write permission/)).toBeInTheDocument();
    await openScenario(user);
    expect(screen.queryByRole("button", { name: "Revise" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Run rehearsal" })).not.toBeInTheDocument();
    expect(screen.getByText(/needs the incidents:game-day permission/)).toBeInTheDocument();
  });

  it("starts a mocked run after a confirmation and reads it as expected against observed, labeled mocked", async () => {
    const user = userEvent.setup();
    startMock.mockResolvedValue(run({}));
    listRunsMock.mockResolvedValueOnce({ runs: [] }).mockResolvedValue({ runs: [run({})] });
    mount();
    await openScenario(user);
    await user.click(screen.getByRole("button", { name: "Run rehearsal" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/Nothing real runs/)).toBeInTheDocument();
    expect(startMock).not.toHaveBeenCalled();
    await user.dblClick(within(dialog).getByRole("button", { name: "Start Mocked run" }));
    await waitFor(() => expect(startMock).toHaveBeenCalledTimes(1));
    expect(startMock).toHaveBeenCalledWith(scenario.id, "mocked_rehearsal", expect.any(String));

    const region = await screen.findByRole("region", { name: "Expected and observed" });
    expect(within(region).getByText("mocked: matched")).toBeInTheDocument();
    expect(within(region).queryByText(/^live/)).not.toBeInTheDocument();
    const steps = within(region).getByRole("table", { name: "Expected and observed effect of each step" });
    expect(within(steps).getAllByText("Mock")).toHaveLength(2);
    expect(within(steps).getAllByText("dead_lettered_and_alerted")).toHaveLength(2);
    expect(within(region).getAllByText("Same")).toHaveLength(2);
  });

  it("marks a step that differs from what was expected", async () => {
    const user = userEvent.setup();
    listRunsMock.mockResolvedValue({
      runs: [
        run({
          verdict: "diverged",
          label: "mocked: diverged",
          detail: "step 2 (exhaust_retries) expected dead_lettered_and_alerted, observed retried_with_backoff",
          observations: [
            { step: 1, effect: "retried_with_backoff", source: "mock" },
            { step: 2, effect: "retried_with_backoff", source: "mock" },
          ],
        }),
      ],
    });
    mount();
    await openScenario(user);
    const region = await screen.findByRole("region", { name: "Expected and observed" });
    expect(within(region).getByText("mocked: diverged")).toBeInTheDocument();
    expect(within(region).getByText("Differs")).toBeInTheDocument();
    expect(within(region).getByText(/step 2 \(exhaust_retries\) expected/)).toBeInTheDocument();
  });

  it("never shows a live label for observations that are not live receipts", async () => {
    const user = userEvent.setup();
    listRunsMock.mockResolvedValue({ runs: [run({ mode: "live_observation", label: "live: matched" })] });
    mount();
    await openScenario(user);
    expect(await screen.findByRole("alert")).toHaveTextContent(/Do not treat it as production evidence/);
  });

  it("shows a live run backed by live receipts without a warning", async () => {
    const user = userEvent.setup();
    listRunsMock.mockResolvedValue({
      runs: [
        run({
          mode: "live_observation",
          label: "live: matched",
          observations: [
            { step: 1, effect: "retried_with_backoff", source: "live_receipt", receipt: "r".repeat(40) },
            { step: 2, effect: "dead_lettered_and_alerted", source: "live_receipt", receipt: "s".repeat(40) },
          ],
        }),
      ],
    });
    mount();
    await openScenario(user);
    const region = await screen.findByRole("region", { name: "Expected and observed" });
    expect(within(region).getAllByText("live: matched").length).toBeGreaterThan(0);
    expect(within(region).queryByRole("alert")).not.toBeInTheDocument();
  });

  it("shows the server's refusal of a sandbox run and keeps the key for the retry", async () => {
    const user = userEvent.setup();
    startMock.mockRejectedValueOnce(
      new ApiError(
        409,
        JSON.stringify({
          detail:
            'rehearsal: a sandbox replay cannot reach production or reuse production secrets: step 1 targets edge-1, whose environment "production" is not non-production',
        }),
      ),
    );
    startMock.mockResolvedValueOnce(run({ mode: "sandbox_execution", label: "sandbox: blocked", verdict: "blocked" }));
    mount();
    await openScenario(user);
    await user.click(screen.getByRole("button", { name: "Run rehearsal" }));
    const dialog = await screen.findByRole("dialog");
    await user.selectOptions(within(dialog).getByLabelText("Mode"), "sandbox_execution");
    await user.click(within(dialog).getByRole("button", { name: "Start Sandbox run" }));
    expect(await within(dialog).findByText(/is not non-production/)).toBeInTheDocument();
    expect(within(dialog).getByText("The server did not start the run")).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Start Sandbox run" }));
    await waitFor(() => expect(startMock).toHaveBeenCalledTimes(2));
    expect(startMock.mock.calls[1][2]).toBe(startMock.mock.calls[0][2]);
  });

  it("cannot choose the sandbox mode without connectors:write", async () => {
    const user = userEvent.setup();
    mount(["incidents:read", "incidents:game-day"]);
    await openScenario(user);
    await user.click(screen.getByRole("button", { name: "Run rehearsal" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("option", { name: "Sandbox" })).toBeDisabled();
    expect(within(dialog).getByText(/also needs the connectors:write permission/)).toBeInTheDocument();
  });

  it("saves a new scenario in five steps with the server's proposed steps, after a review", async () => {
    const user = userEvent.setup();
    listScenariosMock.mockResolvedValueOnce({ scenarios: [] }).mockResolvedValue({ scenarios: [scenario] });
    saveMock.mockResolvedValue(scenario);
    mount();
    await user.click(await screen.findByRole("button", { name: "New scenario" }));

    await user.type(screen.getByLabelText(/^Name/), "Edge outage");
    await user.click(screen.getByRole("button", { name: "Next" }));

    await user.type(screen.getByLabelText("Identity"), identityID);
    await user.click(screen.getByRole("button", { name: "Next" }));

    await user.type(screen.getByLabelText("Add an identity"), identityID);
    await user.click(screen.getByRole("button", { name: "Add" }));
    expect(within(screen.getByRole("list", { name: "Chosen identities" })).getByText("web-1")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Next" }));

    expect(screen.getByText(/the server writes the steps it proposes for Target outage/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Next" }));

    expect(screen.getByText("The steps the server proposes for Target outage")).toBeInTheDocument();
    expect(saveMock).not.toHaveBeenCalled();
    await user.dblClick(screen.getByRole("button", { name: "Save scenario" }));
    await waitFor(() => expect(saveMock).toHaveBeenCalledTimes(1));
    const [request, key] = saveMock.mock.calls[0];
    expect(request).toEqual({
      name: "Edge outage",
      kind: "target_outage",
      candidate: { kind: "identity", ref: identityID },
      data_set: { kind: "identities", identity_ids: [identityID] },
    });
    expect(key).toEqual(expect.any(String));
    expect(await screen.findByText(/The steps below are the ones the product proposed/)).toBeInTheDocument();
    expect(screen.getByText("exhaust_retries")).toBeInTheDocument();
  });

  it("will not go on without a name, and says what is missing", async () => {
    const user = userEvent.setup();
    mount();
    await user.click(await screen.findByRole("button", { name: "New scenario" }));
    expect(screen.getByRole("button", { name: "Next" })).toBeDisabled();
    expect(screen.getByText("Enter a name.")).toBeInTheDocument();
  });

  it("shows the server's refusal when saving fails", async () => {
    const user = userEvent.setup();
    saveMock.mockRejectedValue(new ApiError(400, JSON.stringify({ detail: "a scenario has at most 32 steps" })));
    mount();
    await user.click(await screen.findByRole("button", { name: "New scenario" }));
    await user.type(screen.getByLabelText(/^Name/), "Too long");
    await user.click(screen.getByRole("button", { name: "Next" }));
    await user.selectOptions(screen.getByLabelText("What to test"), "binary");
    await user.type(screen.getByLabelText("Binary version"), "0.8.0");
    await user.click(screen.getByRole("button", { name: "Next" }));
    await user.click(screen.getByRole("button", { name: "Next" }));
    await user.click(screen.getByRole("button", { name: "Next" }));
    await user.click(screen.getByRole("button", { name: "Save scenario" }));
    expect(await screen.findByText(/a scenario has at most 32 steps/)).toBeInTheDocument();
    expect(screen.getByText("The server did not save the scenario")).toBeInTheDocument();
  });

  it("revises a scenario with its saved steps, which can be edited", async () => {
    const user = userEvent.setup();
    reviseMock.mockResolvedValue({ ...scenario, revision: 3 });
    mount();
    await openScenario(user);
    await user.click(screen.getByRole("button", { name: "Revise" }));
    expect(screen.getByLabelText(/^Name/)).toHaveValue("Edge outage");
    await user.click(screen.getByRole("button", { name: "Next" }));
    await user.click(screen.getByRole("button", { name: "Next" }));
    await user.click(screen.getByRole("button", { name: "Next" }));
    const expectField = screen.getAllByLabelText("Expected effect")[0];
    await user.clear(expectField);
    await user.type(expectField, "retried_twice");
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(screen.getByText(/Saving creates revision 3/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Save revision" }));
    await waitFor(() => expect(reviseMock).toHaveBeenCalledTimes(1));
    const [id, request] = reviseMock.mock.calls[0];
    expect(id).toBe(scenario.id);
    expect(request.steps).toEqual([
      { action: "deliver_to_unreachable_target", expect: "retried_twice" },
      { action: "exhaust_retries", expect: "dead_lettered_and_alerted" },
    ]);
    expect(request.data_set).toEqual({ kind: "identities", identity_ids: [identityID] });
  });

  it("has no accessibility violations in the list, a run and the wizard", async () => {
    const user = userEvent.setup();
    listRunsMock.mockResolvedValue({ runs: [run({})] });
    const view = mount();
    await screen.findByRole("table", { name: "Saved rehearsal scenarios" });
    expect(await axe(view.container)).toHaveNoViolations();
    await openScenario(user);
    await screen.findByRole("region", { name: "Expected and observed" });
    expect(await axe(view.container)).toHaveNoViolations();
    await user.click(screen.getByRole("button", { name: "Revise" }));
    expect(await axe(view.container)).toHaveNoViolations();
  });

  async function toCandidateStep(user: ReturnType<typeof userEvent.setup>) {
    await user.click(await screen.findByRole("button", { name: "New scenario" }));
    await user.type(screen.getByLabelText(/^Name/), "Profile drill");
    await user.click(screen.getByRole("button", { name: "Next" }));
    await user.selectOptions(screen.getByLabelText(/What to test/), "profile");
  }

  it("offers the existing profiles by name and says a profile is named", async () => {
    const user = userEvent.setup();
    profilesMock.mockResolvedValue([{ name: "web-server" }, { name: "short-lived" }]);
    saveMock.mockResolvedValue(scenario);
    mount();
    await toCandidateStep(user);
    expect(await screen.findByText("Choose a profile by its name. The rehearsal reads the active profile with that name.")).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Profile name"), "short-lived");
    expect(screen.getByRole("button", { name: "Next" })).toBeEnabled();
  });

  it("says no profile exists yet", async () => {
    const user = userEvent.setup();
    mount();
    await toCandidateStep(user);
    expect(await screen.findByText(/No profile exists yet\. Create one on the Policy page/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Next" })).toBeDisabled();
  });

  it("lets the name be typed when the profiles cannot be listed", async () => {
    const user = userEvent.setup();
    profilesMock.mockRejectedValue(new ApiError(500, JSON.stringify({ detail: "database unavailable" })));
    mount();
    await toCandidateStep(user);
    const field = await screen.findByRole("textbox", { name: "Profile name" });
    expect(screen.getByText(/The profiles could not be listed\. Type the name of a profile/)).toBeInTheDocument();
    await user.type(field, "web-server");
    expect(screen.getByRole("button", { name: "Next" })).toBeEnabled();
  });
});
