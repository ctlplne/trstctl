import { externalCAUnavailableRuntime } from "./externalCAFixture";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { AppQueryProvider } from "@/lib/query";
import { CapabilityFixtureProvider } from "@/lib/capabilities";
import { ApiError } from "@/lib/api";
import { EndpointBindingWorkflow } from "@/pages/connectors/EndpointBindingWorkflow";

const { mock } = vi.hoisted(() => ({ mock: { owners: vi.fn(), caAuthorities: vi.fn(), profiles: vi.fn(), externalCAs: vi.fn() } }));
vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...mock } };
});

function renderWorkflow(state: "optional" | "denied" | "unknown" | "allowed" | "scoped") {
  const view = externalCAUnavailableRuntime();
  if (state !== "optional" && state !== "unknown") {
    const a = view.items[0].actions;
    a.unavailable = [];
    a[state].push("listExternalCAs");
  }
  return render(
    <MemoryRouter>
      <AppQueryProvider>
        <CapabilityFixtureProvider view={state === "unknown" ? null : view}>
          <EndpointBindingWorkflow targets={[]} identities={[]} onComplete={() => {}} />
        </CapabilityFixtureProvider>
      </AppQueryProvider>
    </MemoryRouter>,
  );
}

describe("external CA choices during endpoint setup", () => {
  beforeEach(() => {
    mock.owners.mockReset().mockResolvedValue([]);
    mock.caAuthorities.mockReset().mockResolvedValue({ items: [] });
    mock.profiles.mockReset().mockResolvedValue([]);
    mock.externalCAs.mockReset().mockRejectedValue(new Error("provider not reachable"));
  });
  it("guides first setup without probing an absent optional service", async () => {
    renderWorkflow("optional");
    expect(await screen.findByRole("link", { name: "Set up an external CA" })).toHaveAttribute("href", "/ca-hierarchy?tab=authorities");
    expect(mock.externalCAs).not.toHaveBeenCalled();
    expect(screen.queryByText("External CA choices could not be loaded.")).not.toBeInTheDocument();
    expect(mock.caAuthorities).toHaveBeenCalledOnce();
  });
  it.each(["denied", "unknown"] as const)("keeps %s separate from missing configuration", async (state) => {
    renderWorkflow(state);
    expect(await screen.findByText(state === "denied" ? /permission to list external CAs/i : /could not confirm access to external CAs/i)).toBeInTheDocument();
    expect(mock.externalCAs).not.toHaveBeenCalled();
    expect(screen.queryByRole("link", { name: "Set up an external CA" })).not.toBeInTheDocument();
  });
  it("keeps a scoped denial distinct from an outage", async () => {
    mock.externalCAs.mockRejectedValueOnce(new ApiError(403, "{}"));
    renderWorkflow("scoped");
    expect(await screen.findByText(/permission to list external CAs/i)).toBeInTheDocument();
    expect(mock.externalCAs).toHaveBeenCalledOnce();
    expect(screen.queryByRole("button", { name: "Retry external CA list" })).not.toBeInTheDocument();
  });
  it("lets an operator retry a real failure without resubmitting the form", async () => {
    mock.externalCAs.mockRejectedValueOnce(new ApiError(503, "{}")).mockResolvedValueOnce([]);
    renderWorkflow("allowed");
    expect(await screen.findByText("External CA choices could not be loaded.")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Enrollment reason"), { target: { value: "Preserve this draft" } });
    fireEvent.click(screen.getByRole("button", { name: "Retry external CA list" }));
    await waitFor(() => expect(mock.externalCAs).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.queryByText("External CA choices could not be loaded.")).not.toBeInTheDocument());
    expect(mock.owners).toHaveBeenCalledOnce();
    expect(screen.getByLabelText("Enrollment reason")).toHaveValue("Preserve this draft");
  });
});
