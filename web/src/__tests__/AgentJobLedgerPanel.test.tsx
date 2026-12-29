import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { RbacProvider } from "@/components/rbac";
import { AgentJobLedgerPanel } from "@/pages/operations/AgentJobLedgerPanel";
import type { AgentJobPosture } from "@/lib/api";

// The receipt readout on Operations (epic A1).
//
// The signature gate is enforced in the binary whether or not anyone can see
// it, which is exactly why it needs a panel: a refused receipt means an agent
// believes it did work this control plane will not record, and that work is
// neither done nor requeued in anybody's understanding until someone notices.
// These assert the operator actually sees it, and — the part that is easy to
// get wrong — that they can tell the two causes apart.

const { apiMock } = vi.hoisted(() => ({ apiMock: { agentJobPosture: vi.fn() } }));

vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

function posture(overrides: Partial<AgentJobPosture> = {}): AgentJobPosture {
  return {
    served: true,
    claimable_kinds: ["connector.deploy"],
    generated_at: "2026-08-03T12:00:00Z",
    queues: [],
    redemptions: { live: 0, total: 0 },
    receipts: { verified: 0, rejected: 0 },
    ...overrides,
  } as AgentJobPosture;
}

// valueFor reads the <dd> beside a labeled <dt>. Matching on text alone would
// pick up the redemption counters, which are legitimately zero at the same time.
function valueFor(label: string): HTMLElement {
  const term = screen.getByText(label);
  const value = term.parentElement?.querySelector("dd");
  if (!value) throw new Error(`no value rendered for ${label}`);
  return value as HTMLElement;
}

function renderPanel() {
  return render(
    <MemoryRouter>
      <AgentJobLedgerPanel />
    </MemoryRouter>,
  );
}

describe("agent job receipt health", () => {
  beforeEach(() => {
    apiMock.agentJobPosture.mockReset();
  });

  it("reads renewal permission from the server list when tenant queue counts are withheld", () => {
    const view = render(<AgentJobLedgerPanel posture={posture()} />);
    expect(screen.getByText(/The server does not allow endpoint\.renew/)).toBeVisible();
    view.rerender(<AgentJobLedgerPanel posture={posture({ claimable_kinds: ["endpoint.renew"] })} />);
    expect(screen.getByText(/The server allows endpoint\.renew/)).toHaveTextContent("Check the assigned host separately");
    expect(screen.queryByText(/The server does not allow endpoint\.renew/)).toBeNull();
    expect(apiMock.agentJobPosture).not.toHaveBeenCalled();
  });

  it("keeps an empty permission list, an unmounted channel and inconclusive evidence separate", () => {
    const view = render(<AgentJobLedgerPanel posture={posture({ claimable_kinds: [] })} />);
    expect(screen.getByText(/No job kind is enabled/)).toBeVisible();
    expect(screen.getByText(/The server does not allow endpoint\.renew/)).toBeVisible();
    view.rerender(<AgentJobLedgerPanel posture={posture({ served: false, claimable_kinds: ["endpoint.renew"] })} />);
    expect(screen.getByText(/The agent channel is not mounted/)).toBeVisible();
    expect(screen.queryByText(/The server allows endpoint\.renew/)).toBeNull();
    view.rerender(<AgentJobLedgerPanel posture={posture({ claimable_kinds: undefined })} />);
    expect(screen.getByText(/Cannot confirm whether the server allows endpoint\.renew/)).toBeVisible();
    expect(screen.queryByText(/No job kind is enabled/)).toBeNull();
    const mismatch = posture({ claimable_kinds: ["endpoint.renew"], queues: [{ kind: "endpoint.renew", enabled: false, pending: 2, claimed: 0 }] });
    view.rerender(<AgentJobLedgerPanel posture={mismatch} />);
    expect(screen.getByText(/Cannot confirm whether the server allows endpoint\.renew/)).toBeVisible();
    expect(screen.queryByText(/The server allows endpoint\.renew/)).toBeNull();
  });

  it("withdraws old permissions and counts after a failed refresh and withholds the panel without access", () => {
    const enabled = posture({ claimable_kinds: ["endpoint.renew"], receipts: { verified: 43, rejected: 0 } });
    const view = render(<AgentJobLedgerPanel posture={enabled} />);
    expect(screen.getByText(/The server allows endpoint\.renew/)).toBeVisible();
    expect(valueFor("Receipts verified")).toHaveTextContent("43");
    view.rerender(<AgentJobLedgerPanel posture={enabled} unavailable />);
    expect(screen.getByText(/Cannot confirm whether the server allows endpoint\.renew/)).toBeVisible();
    expect(screen.queryByText(/The agent channel is not mounted/)).toBeNull();
    expect(screen.queryByText("Receipts verified")).toBeNull();
    expect(screen.queryByText(/The server allows endpoint\.renew/)).toBeNull();
    view.rerender(
      <RbacProvider permissions={["lifecycle:read"]}>
        <AgentJobLedgerPanel />
      </RbacProvider>,
    );
    expect(screen.queryByText("Agent job ledger")).toBeNull();
    expect(apiMock.agentJobPosture).not.toHaveBeenCalled();
  });

  it("treats a failed ledger read as unknown without claiming that the channel is off", async () => {
    apiMock.agentJobPosture.mockRejectedValue(new Error("unavailable"));
    renderPanel();
    expect(await screen.findByText(/Cannot confirm whether the server allows endpoint\.renew/)).toBeVisible();
    expect(screen.queryByText(/The agent channel is not mounted/)).toBeNull();
    expect(screen.queryByText(/The server does not allow endpoint\.renew/)).toBeNull();
  });

  it("names the cause of the most recent refusal, not just that one happened", async () => {
    apiMock.agentJobPosture.mockResolvedValue(
      posture({
        receipts: {
          verified: 41,
          rejected: 3,
          last_rejected_reason: "issued-at outside the accepted window",
          last_rejected_at: "2026-08-03T11:58:00Z",
        },
      }),
    );
    renderPanel();

    expect(await screen.findByText("Receipts verified")).toBeInTheDocument();
    expect(valueFor("Receipts verified")).toHaveTextContent("41");
    expect(valueFor("Receipts refused")).toHaveTextContent("3");
    // A drifting clock and a wrong signing key need opposite responses. A panel
    // that showed only "3 refused" would send an operator to check certificates
    // when the answer is NTP.
    expect(screen.getByText("issued-at outside the accepted window")).toBeInTheDocument();
  });

  it("marks refusals as needing attention, and leaves a clean fabric unmarked", async () => {
    apiMock.agentJobPosture.mockResolvedValue(posture({ receipts: { verified: 12, rejected: 1, last_rejected_reason: "unsigned" } }));
    const { unmount } = renderPanel();
    await waitFor(() => expect(screen.getByText("Receipts refused")).toBeInTheDocument());
    expect(valueFor("Receipts refused")).toHaveClass("text-status-warning");
    unmount();

    apiMock.agentJobPosture.mockResolvedValue(posture({ receipts: { verified: 12, rejected: 0 } }));
    renderPanel();
    // Zero refusals is the normal state and must not be styled as a problem, or
    // the warning stops meaning anything on the day it is real.
    await waitFor(() => expect(screen.getByText("Most recent refusal")).toBeInTheDocument());
    expect(valueFor("Receipts refused")).toHaveTextContent("0");
    expect(valueFor("Receipts refused")).not.toHaveClass("text-status-warning");
    expect(valueFor("Most recent refusal")).toHaveTextContent("None");
  });
});
