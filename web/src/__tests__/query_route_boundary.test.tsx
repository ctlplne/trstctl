// SPDX-License-Identifier: BUSL-1.1

import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Link, MemoryRouter } from "react-router-dom";
import { useQueryClient } from "@tanstack/react-query";
import { AppRoutes } from "@/App";
import { useHasAppQueryProvider } from "@/lib/query";

vi.mock("@/auth/AuthProvider", () => ({
  useAuth: () => ({ user: { permissions: [] }, loading: false, preview: true }),
}));

vi.mock("@/pages/Login", () => ({
  Login: function LoginProbe() {
    return <Link to="/">{useHasAppQueryProvider() ? "cache mounted" : "sign in"}</Link>;
  },
}));

vi.mock("@/components/AppShell", () => ({
  AppShell: function ShellProbe() {
    const client = useQueryClient();
    const prior = client.getQueryData(["route-trial"]);
    return (
      <Link to="/login" onClick={() => client.setQueryData(["route-trial"], true)}>
        {prior ? "prior cache" : "fresh cache"}
      </Link>
    );
  },
}));

vi.mock("@/lib/providerApi", async (original) => ({
  ...(await original<typeof import("@/lib/providerApi")>()),
  providerApi: { availability: async () => false },
  providerToken: () => null,
}));

describe("route-scoped query clients", () => {
  it("keeps the public sign-in screen outside the signed-in cache", () => {
    render(
      <MemoryRouter initialEntries={["/login"]}>
        <AppRoutes />
      </MemoryRouter>,
    );
    expect(screen.getByRole("link", { name: "sign in" })).toBeVisible();
  });

  it("discards the prior tenant cache when leaving the shell through sign-in", async () => {
    const user = userEvent.setup();
    render(
      <MemoryRouter>
        <AppRoutes />
      </MemoryRouter>,
    );
    await user.click(await screen.findByRole("link", { name: "fresh cache" }));
    await user.click(await screen.findByRole("link"));
    expect(await screen.findByRole("link", { name: "fresh cache" })).toBeVisible();
  });

  it("lets the provider route check availability outside the tenant shell", async () => {
    render(
      <MemoryRouter initialEntries={["/provider"]}>
        <AppRoutes />
      </MemoryRouter>,
    );
    expect(await screen.findByText(/This deployment does not include the Provider plane/)).toBeVisible();
  });
});
