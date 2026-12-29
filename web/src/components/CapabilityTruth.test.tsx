import { describe, expect, it, vi } from "vitest";
import { bootstrapApi } from "@/lib/bootstrapApi";
import { AppQueryProvider } from "@/lib/query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { RbacProvider } from "@/components/rbac";
import { CapabilityNavStatus, CapabilityRouteNotice } from "@/components/CapabilityTruth";
import { IntlProvider } from "@/i18n/I18nProvider";
import { CapabilityFixtureProvider, CapabilityProvider, useRuntimeOperationExecution } from "@/lib/capabilities";
import type { CapabilityView, CapabilityViewItem } from "@/lib/api-types.gen";
import { featureIdsForPath } from "@/lib/navigation";

function item(overrides: Partial<CapabilityViewItem>): CapabilityViewItem {
  return {
    capability_id: "F31",
    name: "Credential compromise workflow",
    purpose: "Contain and repair a compromised credential.",
    tool: "operations",
    classification: "primary",
    console_route: "/incidents",
    maturity: "partial_workflow",
    release_blocking: true,
    edition: "core",
    runtime_state: "partially_available",
    authorization_state: "partial",
    dependency_state: "documented_not_runtime_verified",
    dependencies: ["response connector"],
    stages: [{ name: "execute", completion: "blocked", reason: "No response connector is configured." }],
    actions: {
      allowed: ["listIncidents"],
      scoped: [],
      denied: [],
      unavailable: [{ operation_id: "executeIncident", code: "dependency_not_configured", detail: "No response connector is configured." }],
    },
    ...overrides,
  };
}

const runtime: CapabilityView = {
  schema_version: 2,
  contract_schema_version: 3,
  enforcement_note: "The server checks again at execution.",
  license: { tier: "community", state: "community" },
  operations: [],
  items: [
    item({}),
    item({
      capability_id: "F32",
      name: "Fleet re-issuance",
      runtime_state: "unavailable",
      authorization_state: "none",
      actions: {
        allowed: [],
        scoped: [],
        denied: [],
        unavailable: [{ operation_id: "startFleetReissuance", code: "dependency_not_configured", detail: "Fleet orchestration is not configured." }],
      },
    }),
    item({
      capability_id: "F34",
      name: "Incident response orchestration",
      maturity: "complete_vertical_slice",
      runtime_state: "available",
      authorization_state: "full",
      dependency_state: "none",
      dependencies: [],
      stages: [{ name: "execute", completion: "complete" }],
      actions: { allowed: ["listIncidents"], scoped: [], denied: [], unavailable: [] },
    }),
  ],
};

function renderNotice(view: CapabilityView | null, options?: { error?: boolean; loading?: boolean; path?: string }) {
  return render(
    <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
      <CapabilityFixtureProvider view={view} error={options?.error} loading={options?.loading}>
        <MemoryRouter initialEntries={[options?.path ?? "/incidents"]}>
          <CapabilityRouteNotice />
        </MemoryRouter>
      </CapabilityFixtureProvider>
    </IntlProvider>,
  );
}

describe("capability truth UI", () => {
  it("does not greet a role without capability access on Home", () => {
    const reader = vi.spyOn(bootstrapApi, "capabilities").mockResolvedValue(runtime);
    try {
      render(
        <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
          <MemoryRouter initialEntries={["/"]}>
            <AppQueryProvider>
              <RbacProvider permissions={["identities:read"]}>
                <CapabilityProvider>
                  <CapabilityRouteNotice />
                </CapabilityProvider>
              </RbacProvider>
            </AppQueryProvider>
          </MemoryRouter>
        </IntlProvider>,
      );
      expect(screen.queryByRole("status")).toBeNull();
    } finally {
      reader.mockRestore();
    }
  });

  it("explains a restricted catalog without fetching it or allowing unchecked operations", () => {
    function Probe() {
      const operation = useRuntimeOperationExecution("executeIncident");
      return (
        <button disabled={!operation.enforced || !operation.runnable} data-enforced={operation.enforced}>
          Run
        </button>
      );
    }
    const reader = vi.spyOn(bootstrapApi, "capabilities").mockResolvedValue(runtime);
    try {
      render(
        <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
          <MemoryRouter initialEntries={["/incidents"]}>
            <AppQueryProvider>
              <RbacProvider permissions={["identities:read"]}>
                <CapabilityProvider>
                  <CapabilityRouteNotice />
                  <Probe />
                </CapabilityProvider>
              </RbacProvider>
            </AppQueryProvider>
          </MemoryRouter>
        </IntlProvider>,
      );
      expect(reader).not.toHaveBeenCalled();
      expect(screen.getByRole("status")).toHaveTextContent("capabilities:read");
      expect(screen.queryByRole("button", { name: /retry/i })).toBeNull();
      const button = screen.getByRole("button", { name: "Run" });
      expect(button).toHaveAttribute("data-enforced", "true");
      expect(button).toBeDisabled();
    } finally {
      reader.mockRestore();
    }
  });

  it("keeps unavailable federation on System health without blocking license inspection", async () => {
    const federation: CapabilityView = {
      ...runtime,
      license: { tier: "provider", state: "active" },
      items: [item({ capability_id: "F41", name: "Cross-cluster / multi-region federation", console_route: "/admin/system", runtime_state: "unavailable" })],
    };
    const license = renderNotice(federation, { path: "/admin/editions" });
    expect(license.container.querySelector("[data-capability-route-state]")).toBeNull();
    license.unmount();
    const nav = render(
      <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
        <CapabilityFixtureProvider view={federation}>
          <CapabilityNavStatus featureIds={featureIdsForPath("/admin/editions")} />
        </CapabilityFixtureProvider>
      </IntlProvider>,
    );
    expect(nav.container.querySelector("[data-capability-nav-state]")).toBeNull();
    nav.unmount();
    renderNotice(federation, { path: "/admin/system" });
    await userEvent.setup().click(screen.getByText(/need a setting or a permission/));
    expect(screen.getByText("Cross-cluster / multi-region federation · Unavailable")).toBeInTheDocument();
  });

  it("shows exact runtime limits without blocking the ready part of a route", async () => {
    const user = userEvent.setup();
    renderNotice(runtime);
    expect(screen.queryByRole("heading")).not.toBeInTheDocument();
    await user.click(screen.getByText("Some actions here need a setting or a permission (2)"));
    expect(screen.getByText("No response connector is configured.")).toBeInTheDocument();
    expect(screen.getByText("Fleet orchestration is not configured.")).toBeInTheDocument();
  });

  it("describes a partly available capability by its usable actions instead of calling it zero ready", async () => {
    const user = userEvent.setup();
    const developerAccess: CapabilityView = {
      ...runtime,
      items: [
        item({
          capability_id: "F64",
          name: "Developer secret access",
          console_route: "/secrets/developer",
          runtime_state: "partially_available",
          authorization_state: "full",
          stages: [{ name: "execute", completion: "complete" }],
          actions: {
            allowed: ["previewSecretAccess"],
            scoped: [],
            denied: [],
            unavailable: [{ operation_id: "importSecrets", code: "not_implemented", detail: "Atomic bulk import is not implemented." }],
          },
        }),
      ],
    };

    renderNotice(developerAccess, { path: "/secrets/developer" });
    expect(screen.queryByText(/0 of 1 capabilities/i)).not.toBeInTheDocument();
    await user.click(screen.getByText("Some actions here need a setting or a permission (1)"));
    expect(screen.getByText("Atomic bulk import is not implemented.")).toBeInTheDocument();
  });

  it("marks a menu entry only when nothing behind it can be used", () => {
    const mark = (view: CapabilityView, path: string) => {
      const nav = render(
        <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
          <CapabilityFixtureProvider view={view}>
            <CapabilityNavStatus featureIds={featureIdsForPath(path)} />
          </CapabilityFixtureProvider>
        </IntlProvider>,
      );
      const text = nav.container.textContent;
      nav.unmount();
      return text;
    };
    // Two of its three features have something that is not set up, and the page works.
    expect(mark(runtime, "/incidents")).toBe("");
    const nothing = { allowed: [], scoped: [], denied: ["listIncidents"], unavailable: [] };
    const blocked = runtime.items.map((row) => ({ ...row, runtime_state: "available" as const, authorization_state: "none" as const, actions: nothing }));
    expect(mark({ ...runtime, items: blocked }, "/incidents")).toBe("Permission needed");
    expect(
      mark(
        { ...runtime, items: runtime.items.map((row) => ({ ...row, runtime_state: "unavailable" as const, actions: { ...nothing, denied: [] } })) },
        "/incidents",
      ),
    ).toBe("Unavailable");
  });

  it("does not expose a raw read error while explaining the fail-closed boundary", () => {
    renderNotice(null, { error: true });
    expect(screen.getByRole("heading", { name: "Capability status is temporarily unavailable" })).toBeInTheDocument();
    expect(screen.getByText(/browser will not guess or unlock anything/i)).toBeInTheDocument();
    expect(screen.queryByText(/private|stack trace|\/Users\//i)).not.toBeInTheDocument();
  });

  it("uses a status announcement while runtime truth is loading", () => {
    renderNotice(null, { loading: true });
    expect(screen.getByRole("status")).toHaveTextContent("Checking what this server and your role can do");
  });
});
