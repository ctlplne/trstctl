// SPDX-License-Identifier: BUSL-1.1
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { I18nProvider } from "@/i18n/I18nProvider";
import { SignInChecksPanel } from "@/pages/access/SignInChecksPanel";

const view = {
  interval_minutes: 15,
  silence_minutes: 60,
  asked_again: "not_possible",
  waiting_sessions: 2,
  backchannel_announced: true,
  backchannel_path: "/auth/oidc/back-channel-logout",
  scim_members: false,
};

afterEach(() => vi.unstubAllGlobals());

describe("When somebody leaves", () => {
  it("says what happens with this provider and asks it on demand", async () => {
    const calls: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (path: string, init?: RequestInit) => {
        calls.push(`${init?.method ?? "GET"} ${path}`);
        const body = init?.method === "POST" ? { way: "refresh", answer: "yes" } : view;
        return new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
      }),
    );
    render(
      <I18nProvider>
        <QueryClientProvider client={new QueryClient()}>
          <SignInChecksPanel canManage formatPolicy={{ locale: "en-US", timeZone: "UTC" }} />
        </QueryClientProvider>
      </I18nProvider>,
    );
    expect(await screen.findByText(/gave nothing to ask it again with/)).toBeInTheDocument();
    expect(screen.getByText(/Sessions waiting for an answer: 2/)).toBeInTheDocument();
    expect(screen.getByText(/\/auth\/oidc\/back-channel-logout/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Ask now about my session" }));
    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("Asked: Still allowed."));
    expect(calls).toContain("POST /api/v1/access/sign-in-checks/test");
  });
});
