// SPDX-License-Identifier: LicenseRef-trstctl-EE

import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { AppRoutes } from "@/App";

vi.mock("@/auth/AuthProvider", () => ({
  useAuth: () => ({ user: { permissions: [] }, loading: false, preview: true }),
}));

vi.mock("../lib/providerApi", async (original) => ({
  ...(await original<typeof import("../lib/providerApi")>()),
  providerApi: { availability: async () => false },
  providerToken: () => null,
}));

describe("the provider route", () => {
  it("checks availability outside the tenant shell", async () => {
    render(
      <MemoryRouter initialEntries={["/provider"]}>
        <AppRoutes />
      </MemoryRouter>,
    );
    expect(await screen.findByText(/This deployment does not include the Provider plane/)).toBeVisible();
  });
});
