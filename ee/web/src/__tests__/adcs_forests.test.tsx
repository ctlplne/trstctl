// SPDX-License-Identifier: LicenseRef-trstctl-EE

import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { ADCSForest, ADCSProgram } from "@/lib/api-types.gen";
import { I18nProvider } from "@/i18n/I18nProvider";
import { AdcsForests } from "../pages/AdcsForests";
import { adcsForestsApi } from "../lib/adcsForestsApi";

vi.mock("../lib/adcsForestsApi", () => ({
  adcsForestsApi: {
    forests: vi.fn(),
    programs: vi.fn(),
    program: vi.fn(),
    decide: vi.fn(),
    start: vi.fn(),
  },
}));
vi.mock("@/lib/api", () => ({
  api: {
    discoverySources: vi.fn(async () => ({ items: [] })),
    caAuthorities: vi.fn(async () => ({ items: [] })),
  },
}));
vi.mock("@/lib/useExternalCAChoices", () => ({
  useExternalCAChoices: () => ({ items: [] }),
}));

const api = vi.mocked(adcsForestsApi);
const page = () =>
  render(
    <MemoryRouter>
      <QueryClientProvider client={new QueryClient()}>
        <I18nProvider>
          <AdcsForests />
        </I18nProvider>
      </QueryClientProvider>
    </MemoryRouter>,
  );

const unknown: ADCSForest = {
  id: "f1",
  name: "beta",
  dns_name: "b.example",
  source_id: "s1",
  ca_configs: ["ca.b.example\\Issuing CA"],
  reach: {
    known: false,
    since: "2026-12-20T10:00:00Z",
    why: "The forest's relay is not connected.",
  },
  reading: false,
};

const program: ADCSProgram = {
  id: "p1",
  name: "Acquisition",
  created_by: "operator",
  created_at: "2026-12-20T10:00:00Z",
  windows: [{ wave: 1, from: "2026-12-21T10:00:00Z", until: "2026-12-22T10:00:00Z" }],
  groups: [
    {
      id: "g1",
      name: "beta: Issuing CA",
      forest_id: "f1",
      ca_config: "ca.b.example\\Issuing CA",
      wave: 1,
      approver: "bert",
      forest: "beta",
      reach: unknown.reach,
      state: "waiting_approval",
      why: "bert has not approved this group.",
      digest: "sha256:abc",
      to_move: [{ key: "k", name: "web01", place: "host-b", state: "to_move" }],
      cannot_move: [],
      moved: [],
      unplaced: 2,
    },
  ],
};

describe("the forest migration page", () => {
  beforeEach(() => vi.resetAllMocks());

  it("says why it is refused without a license", async () => {
    api.forests.mockRejectedValue(new Error(JSON.stringify({ detail: "It needs an Enterprise license." })));
    api.programs.mockReturnValue(new Promise(() => {}));
    page();
    expect(await screen.findByText("It needs an Enterprise license.")).toBeVisible();
  });

  it("shows an unreachable forest as unknown since a time, with the reason and no count", async () => {
    api.forests.mockResolvedValue({ items: [unknown] });
    api.programs.mockResolvedValue({ items: [] });
    page();
    expect(await screen.findByText(/Unknown since/)).toHaveTextContent("The forest's relay is not connected.");
    expect(screen.getByText(/How many certificates it has is not known yet/)).toBeVisible();
  });

  it("approves exactly what the approver was shown", async () => {
    api.forests.mockResolvedValue({ items: [unknown] });
    api.programs.mockResolvedValue({
      items: [
        {
          id: "p1",
          name: "Acquisition",
          created_by: "operator",
          created_at: program.created_at,
          groups: 1,
        },
      ],
    });
    api.program.mockResolvedValue(program);
    api.decide.mockResolvedValue(program);
    page();
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Open Acquisition" }));
    expect(await screen.findByText(/2 certificates of this authority were found at no site/)).toBeVisible();
    await user.type(screen.getByLabelText("Reason for beta: Issuing CA"), "checked");
    await user.click(screen.getByRole("button", { name: "Approve beta: Issuing CA" }));
    expect(api.decide).toHaveBeenCalledWith("p1", "g1", true, "checked", "sha256:abc");
  });
});
