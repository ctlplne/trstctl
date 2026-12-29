import { externalCAUnavailableRuntime } from "./externalCAFixture";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { AppQueryProvider } from "@/lib/query";
import { CapabilityFixtureProvider } from "@/lib/capabilities";
import { ApiError } from "@/lib/api";
import { EndpointBindingWorkflow } from "@/pages/connectors/EndpointBindingWorkflow";

const { mock } = vi.hoisted(() => ({
  mock: { owners: vi.fn(), caAuthorities: vi.fn(), profiles: vi.fn(), externalCAs: vi.fn(), updateConnectorTarget: vi.fn() },
}));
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

// A destination is saved without lifecycle actions unless the operator ticks
// them. The form that needs it says so and enables it there.
describe("a saved destination that is not enabled", () => {
  const target = { id: "target-a", name: "edge/shop", connector: "nginx", config: { cert_path: "/etc/nginx/tls/server.crt" }, enabled: false };
  beforeEach(() => {
    mock.owners.mockReset().mockResolvedValue([{ id: "owner-a", name: "Payments", kind: "team" }]);
    mock.caAuthorities.mockReset().mockResolvedValue({ items: [] });
    mock.profiles.mockReset().mockResolvedValue([]);
    mock.externalCAs.mockReset().mockResolvedValue([]);
    mock.updateConnectorTarget.mockReset().mockResolvedValue({ ...target, enabled: true });
  });
  function renderTargets(onTargetEnabled?: () => void) {
    return render(
      <MemoryRouter>
        <AppQueryProvider>
          <EndpointBindingWorkflow targets={[target] as never} identities={[]} onComplete={() => {}} onTargetEnabled={onTargetEnabled} />
        </AppQueryProvider>
      </MemoryRouter>,
    );
  }
  it("is enabled with its own configuration, and the destinations reload", async () => {
    const reloaded = vi.fn();
    renderTargets(reloaded);
    fireEvent.click(await screen.findByRole("button", { name: "Enable edge/shop" }));
    await waitFor(() => expect(reloaded).toHaveBeenCalledOnce());
    expect(mock.updateConnectorTarget).toHaveBeenCalledWith("target-a", { name: "edge/shop", connector: "nginx", config: target.config, enabled: true });
  });
  it("shows why enabling was refused", async () => {
    mock.updateConnectorTarget.mockRejectedValue(new Error("the destination has no agent"));
    const reloaded = vi.fn();
    renderTargets(reloaded);
    fireEvent.click(await screen.findByRole("button", { name: "Enable edge/shop" }));
    expect(await screen.findByText("the destination has no agent")).toBeInTheDocument();
    expect(reloaded).not.toHaveBeenCalled();
  });
  it("is not offered where the page cannot reload its destinations", async () => {
    renderTargets();
    await screen.findByText("edge/shop — nginx — Disabled — prepared only");
    expect(screen.queryByRole("button", { name: "Enable edge/shop" })).toBeNull();
  });
});

// A wildcard takes one person's acceptance, and a destination that is checked
// under one host name can still carry the wildcard above it.
describe("a wildcard certificate on a site", () => {
  const target = {
    id: "target-w",
    name: "edge/apps",
    connector: "nginx",
    enabled: true,
    config: { executor: "agent", verify_address: "127.0.0.1:443", verify_server_name: "app.wild.example.com" },
  };
  beforeEach(() => {
    mock.owners.mockReset().mockResolvedValue([{ id: "owner-a", name: "Payments", kind: "team" }]);
    mock.caAuthorities.mockReset().mockResolvedValue({ items: [] });
    mock.profiles.mockReset().mockResolvedValue([]);
    mock.externalCAs.mockReset().mockResolvedValue([]);
  });
  it("offers the wildcard and says what accepting it means", async () => {
    render(
      <MemoryRouter>
        <AppQueryProvider>
          <EndpointBindingWorkflow targets={[target] as never} identities={[]} onComplete={() => {}} />
        </AppQueryProvider>
      </MemoryRouter>,
    );
    fireEvent.change(await screen.findByRole("combobox", { name: /^Destination/ }), { target: { value: "target-w" } });
    fireEvent.click(await screen.findByRole("checkbox", { name: "Use the wildcard *.wild.example.com instead" }));
    expect(screen.getByRole("textbox", { name: /^DNS name/ })).toHaveValue("*.wild.example.com");
    const accept = screen.getByRole("checkbox", { name: /works for every host directly under wild\.example\.com/ });
    expect(accept).not.toBeChecked();
    fireEvent.click(accept);
    expect(accept).toBeChecked();
  });
});
