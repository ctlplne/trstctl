import { beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { QueryClientProvider } from "@tanstack/react-query";
import { createAppQueryClient } from "@/lib/query";
import { IntlProvider } from "@/i18n/I18nProvider";
import { ChangeProfileDialog } from "@/pages/identities/ChangeProfileDialog";

const { change, profiles } = vi.hoisted(() => ({ change: vi.fn(), profiles: vi.fn() }));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, changeIdentityProfile: change, profiles } };
});

const answer = (preview: boolean) => ({
  identity_id: "id-1",
  name: "a.example.test",
  preview,
  profile_name: "six-minutes",
  changed: true,
  approval_required: false,
  effective_ttl_seconds: 360,
  steps: ["The next issuance and every renewal follow the profile six-minutes."],
});

describe("changing the certificate profile of an identity", () => {
  beforeEach(() => {
    cleanup();
    change.mockReset();
    profiles.mockReset().mockResolvedValue([{ id: "p1", name: "six-minutes", version: 1 }]);
  });

  it("reviews the change first and applies it with the same words", async () => {
    const onChanged = vi.fn();
    change.mockResolvedValueOnce(answer(true)).mockResolvedValueOnce(answer(false));
    render(
      <QueryClientProvider client={createAppQueryClient()}>
        <MemoryRouter>
          <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
            <ChangeProfileDialog identity={{ id: "id-1", name: "a.example.test" }} onClose={() => undefined} onChanged={onChanged} />
          </IntlProvider>
        </MemoryRouter>
      </QueryClientProvider>,
    );
    const user = userEvent.setup();
    expect(screen.getByRole("button", { name: "Review the change" })).toBeDisabled();
    await user.type(screen.getByLabelText("Certificate profile"), "six-minutes");
    await user.type(screen.getByLabelText("Why does this identity change profile?"), "short lifetimes");
    await user.click(screen.getByRole("button", { name: "Review the change" }));
    expect(await screen.findByText(/follow the profile six-minutes/)).toBeInTheDocument();
    expect(change.mock.calls[0][1]).toEqual({ profile_name: "six-minutes", reason: "short lifetimes", preview: true });
    expect(onChanged).not.toHaveBeenCalled();
    expect(document.querySelector('datalist option[value="six-minutes"]')).not.toBeNull();
    await user.click(screen.getByRole("button", { name: "Change the profile" }));
    expect(await screen.findByText("What was changed")).toBeInTheDocument();
    expect(change.mock.calls[1][1]).toEqual({ profile_name: "six-minutes", reason: "short lifetimes", preview: false });
    expect(onChanged).toHaveBeenCalledOnce();
  });

  it("shows the request that the change waits for and repeats the same command after it", async () => {
    const refusal = new Error("dual control: approval_required:identity_profile request_id=11111111-2222-3333-4444-555555555555 intent_digest=ab: waits");
    change
      .mockResolvedValueOnce({ ...answer(true), change_approval_required: true })
      .mockRejectedValueOnce(refusal)
      .mockResolvedValueOnce(answer(false));
    render(
      <QueryClientProvider client={createAppQueryClient()}>
        <MemoryRouter>
          <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
            <ChangeProfileDialog identity={{ id: "id-1", name: "a.example.test" }} onClose={() => undefined} />
          </IntlProvider>
        </MemoryRouter>
      </QueryClientProvider>,
    );
    const user = userEvent.setup();
    await user.type(screen.getByLabelText("Certificate profile"), "six-minutes");
    await user.type(screen.getByLabelText("Why does this identity change profile?"), "short lifetimes");
    await user.click(screen.getByRole("button", { name: "Review the change" }));
    expect(await screen.findByText("A second person must approve this change before it applies.")).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Change the profile" }));
    expect(await screen.findByText(/Waiting for approval of request 11111111-2222-3333-4444-555555555555/)).toBeVisible();
    expect(screen.getByRole("link", { name: "Open approvals" })).toHaveAttribute("href", "/approvals");
    await user.click(screen.getByRole("button", { name: "Change the profile" }));
    expect(await screen.findByText("What was changed")).toBeInTheDocument();
    expect(change.mock.calls[2][2]).toBe(change.mock.calls[1][2]);
  });
});
