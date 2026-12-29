import { beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { FailedInstallations } from "@/components/certs/FailedInstallations";
import { IntlProvider } from "@/i18n/I18nProvider";
import { AppQueryProvider } from "@/lib/query";

const { attention, retry } = vi.hoisted(() => ({ attention: vi.fn(), retry: vi.fn() }));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, homeAttention: attention, retryFirstIssuance: retry } };
});
vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => ({ user: { tenant_id: "t", subject: "adam" } }) }));
vi.mock("@/components/rbac", () => ({ Can: ({ children }: { children: React.ReactNode }) => <>{children}</> }));

const site = {
  identity_id: "identity-1",
  name: "www.example.test",
  destination: "www nginx",
  renewal: false,
  detail: "nobody vouches for the certificate",
  at: "2030-01-01T10:00:00Z",
  ended: true,
  destination_certificate: {
    host: "web-01",
    path: "/etc/nginx/tls/www.crt",
    certificate_sha256: "ab".repeat(32),
    names: ["www.example.test"],
    issuer: "CN=www.example.test",
    self_signed: true,
    authority_known: false,
    host_can_prove_key: true,
    question: "",
    confirmed: false,
  },
};

const show = () =>
  render(
    <MemoryRouter>
      <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
        <AppQueryProvider>
          <FailedInstallations />
        </AppQueryProvider>
      </IntlProvider>
    </MemoryRouter>,
  );

describe("failed installations", () => {
  beforeEach(() => {
    cleanup();
    attention.mockReset();
    retry.mockReset();
    retry.mockResolvedValue({});
  });

  it("asks about the certificate before it tries again", async () => {
    attention.mockResolvedValue({ installations_refused: [site] });
    show();
    expect(await screen.findByText("1 installation failed")).toBeInTheDocument();
    expect(screen.getByText("Issued by: it signed itself.")).toBeInTheDocument();
    const again = screen.getByRole("button", { name: "Try again" });
    expect(again).toBeDisabled();
    await userEvent.click(screen.getByRole("checkbox"));
    await userEvent.click(again);
    await waitFor(() => expect(retry).toHaveBeenCalledTimes(1));
    expect(retry.mock.calls[0][0]).toBe("identity-1");
    expect(retry.mock.calls[0][1]).toMatchObject({ confirmed_certificate_sha256: "ab".repeat(32) });
  });

  it("offers no button while an attempt is still due", async () => {
    attention.mockResolvedValue({
      installations_refused: [{ ...site, ended: false, next_attempt_at: "2030-01-01T11:00:00Z", destination_certificate: undefined }],
    });
    show();
    expect(await screen.findByText(/Tried again by itself at/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Try again" })).not.toBeInTheDocument();
  });
});
