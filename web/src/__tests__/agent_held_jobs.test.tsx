import { beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { IntlProvider } from "@/i18n/I18nProvider";
import { RbacProvider } from "@/components/rbac";
import { ErrorState } from "@/components/StatePrimitives";
import type { Agent } from "@/lib/api";
import { AgentHeldJobs } from "@/pages/agents/AgentHeldJobs";

const { end } = vi.hoisted(() => ({ end: vi.fn() }));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, endAgentJob: end } };
});

const agent = {
  id: "agent-1",
  name: "web-2",
  held_jobs: [
    {
      job_id: 41,
      kind: "connector.deploy",
      identity: "shop.example.test",
      held_since: "2030-01-01T10:00:00Z",
      lease_ends_at: "2030-01-01T10:10:00Z",
      can_end: true,
    },
    { job_id: 42, kind: "endpoint.renew", held_since: "2030-01-01T11:00:00Z", lease_ends_at: "2030-01-01T11:10:00Z", can_end: false },
  ],
} as unknown as Agent;

function wrap(node: React.ReactNode) {
  return render(
    <MemoryRouter>
      <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
        <RbacProvider permissions={["agents:write"]}>{node}</RbacProvider>
      </IntlProvider>
    </MemoryRouter>,
  );
}

describe("jobs an agent holds", () => {
  beforeEach(() => {
    cleanup();
    end.mockReset();
  });

  it("says that the site of a job is hidden from a viewer who may not read sites", () => {
    const hidden = {
      id: "agent-2",
      name: "web-3",
      held_jobs: [{ job_id: 43, kind: "endpoint.renew", identity_hidden: true, held_since: "2030-01-01T11:00:00Z", can_end: false }],
    } as unknown as Agent;
    wrap(<AgentHeldJobs agent={hidden} onChanged={vi.fn()} />);
    expect(screen.getByText("for a site you may not read")).toBeInTheDocument();
  });

  it("offers to end only a job the agent can no longer finish, with a reason", async () => {
    end.mockResolvedValue({ agent_id: "agent-1", job_id: 41, kind: "connector.deploy", state: "ended", detail: "The job is ended." });
    const onChanged = vi.fn();
    wrap(<AgentHeldJobs agent={agent} onChanged={onChanged} />);
    expect(screen.getAllByRole("button", { name: "End this job" })).toHaveLength(1);
    expect(screen.getByText("for shop.example.test")).toBeInTheDocument();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "End this job" }));
    expect(screen.getByText(/may already have done this on its host/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "End the job" })).toBeDisabled();
    await user.type(screen.getByLabelText(/Why do you end it/), "host rebuilt");
    await user.click(screen.getByRole("button", { name: "End the job" }));
    await waitFor(() => expect(end).toHaveBeenCalledWith("agent-1", 41, { reason: "host rebuilt" }, expect.any(String)));
    expect(await screen.findByRole("status")).toHaveTextContent("The job is ended.");
    expect(onChanged).toHaveBeenCalled();
  });

  it("links a refusal that names the holding agent to its page", () => {
    wrap(
      <ErrorState title="Not now">
        {
          'earlier lifecycle or destination work is pending: job 41 is held by agent web-2. If that agent is gone, end the job: trstctl-cli agents end-job 6f1c 41 --reason "<why>"'
        }
      </ErrorState>,
    );
    expect(screen.getByRole("link", { name: "Open the jobs of this agent" })).toHaveAttribute("href", "/agents?agent=6f1c");
  });
});
