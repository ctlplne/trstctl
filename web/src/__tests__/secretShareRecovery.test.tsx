import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import SecretSharingWorkflow from "@/pages/secrets/SecretSharingWorkflow";
import { ApiError } from "@/lib/api";
import { IntlProvider } from "@/i18n/I18nProvider";

const { redeem, previewShare, createShare } = vi.hoisted(() => ({ redeem: vi.fn(), previewShare: vi.fn(), createShare: vi.fn() }));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, redeemShare: redeem, previewShare, createShare } };
});

function openSharing() {
  render(
    <SecretSharingWorkflow
      approvalItems={[]}
      approvalBusyKey={null}
      canRetryApproval={() => false}
      onApprove={() => {}}
      onRetryApproval={() => {}}
      blocked={false}
    />,
  );
  return userEvent.setup();
}

describe("one-time share redemption recovery", () => {
  beforeEach(() => {
    redeem.mockReset();
    localStorage.clear();
    sessionStorage.clear();
  });
  afterEach(cleanup);

  it.each([new TypeError("response lost"), new ApiError(502, "upstream interrupted")])(
    "recovers the exact request after an ambiguous result: %s",
    async (error) => {
      redeem.mockRejectedValueOnce(error).mockResolvedValueOnce({ value: "recovered-fixture-value" });
      const user = openSharing();
      await user.type(screen.getByLabelText("Share token"), "fixture-share-token");
      await user.click(screen.getByRole("button", { name: "Redeem share" }));
      expect(redeem.mock.calls[0]?.[1]).toEqual(expect.any(String));
      expect(await screen.findByText(/The server may have consumed the share/)).toBeInTheDocument();
      await user.click(screen.getByRole("button", { name: "Retry same redemption" }));
      expect(await screen.findByText("recovered-fixture-value")).toBeInTheDocument();
      expect(redeem.mock.calls[1]).toEqual(redeem.mock.calls[0]);
      expect(localStorage.length).toBe(0);
      expect(sessionStorage.length).toBe(0);
    },
  );

  it("uses a new request when the token changes after an ambiguous result", async () => {
    redeem.mockRejectedValueOnce(new TypeError("response lost")).mockResolvedValueOnce({ value: "second-fixture-value" });
    const user = openSharing();
    const token = screen.getByLabelText("Share token");
    await user.type(token, "first-fixture-token");
    await user.click(screen.getByRole("button", { name: "Redeem share" }));
    await screen.findByText(/The server may have consumed the share/);
    await user.clear(token);
    await user.type(token, "second-fixture-token");
    expect(screen.queryByText(/The server may have consumed the share/)).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Redeem share" }));
    expect(await screen.findByText("second-fixture-value")).toBeInTheDocument();
    expect(redeem.mock.calls[1]?.[0]).toEqual({ token: "second-fixture-token" });
    expect(redeem.mock.calls[1]?.[1]).not.toBe(redeem.mock.calls[0]?.[1]);
  });

  it("keeps a definite refusal visible without offering ambiguous recovery", async () => {
    redeem.mockRejectedValue(new ApiError(404, JSON.stringify({ detail: "share not found or already consumed" })));
    const user = openSharing();
    await user.type(screen.getByLabelText("Share token"), "consumed-fixture-token");
    await user.click(screen.getByRole("button", { name: "Redeem share" }));
    expect(await screen.findByText("share not found or already consumed")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Retry same redemption" })).not.toBeInTheDocument();
  });

  it("shows the time zone beside the expiry of a new share token", async () => {
    previewShare.mockResolvedValue({
      effect_free: true,
      ready: true,
      blockers: [],
      request_fingerprint: "fp",
      effective_ttl_seconds: 300,
      required_permission: "secrets:write",
      secret_data_handling: "Nothing is stored.",
    });
    createShare.mockResolvedValue({ token: "fixture-share-token", expires_at: "2026-06-19T12:00:00Z" });
    render(
      <IntlProvider initialLocale="en-US" initialTimeZone="Asia/Kolkata">
        <SecretSharingWorkflow
          approvalItems={[]}
          approvalBusyKey={null}
          canRetryApproval={() => false}
          onApprove={() => {}}
          onRetryApproval={() => {}}
          blocked={false}
        />
      </IntlProvider>,
    );
    const user = userEvent.setup();
    await user.type(screen.getByLabelText("Value to share"), "fixture-value");
    await user.click(screen.getByRole("button", { name: "Review without creating" }));
    await user.click(await screen.findByRole("button", { name: "Create reviewed share" }));
    expect(await screen.findByText(/Expires Jun 19, 2026, 5:30 PM GMT\+5:30\./)).toBeInTheDocument();
  });
});
