// SPDX-License-Identifier: BUSL-1.1
import { render } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { MemoryRouter } from "react-router-dom";
import { CapabilityRouteNotice } from "@/components/CapabilityTruth";
import { I18nProvider } from "@/i18n/I18nProvider";

const state = vi.hoisted(() => ({ workspaceStopped: false }));
vi.mock("@/lib/capabilities", async (original) => ({
  ...(await original<object>()),
  featureIdsForPath: () => ["F1"],
  useCapabilities: () => ({
    view: null,
    loading: false,
    error: true,
    enabled: true,
    restricted: false,
    workspaceStopped: state.workspaceStopped,
    refetch: () => {},
  }),
}));

const show = () =>
  render(
    <I18nProvider>
      <MemoryRouter initialEntries={["/certificates"]}>
        <CapabilityRouteNotice />
      </MemoryRouter>
    </I18nProvider>,
  );

describe("a stopped workspace", () => {
  it("gets no second reason about capability status", () => {
    const failed = show();
    expect(failed.container).toHaveTextContent("Capability status is temporarily unavailable");
    failed.unmount();
    state.workspaceStopped = true;
    expect(show().container).toBeEmptyDOMElement();
  });
});
