// SPDX-License-Identifier: BUSL-1.1
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { MemoryRouter } from "react-router-dom";
import { ProviderWorkSettings } from "@/components/ProviderWorkSettings";
import { ProviderWorkBanner } from "@/components/ProviderWorkBanner";
import { CeremonyReviewFacts } from "@/components/CeremonyReviewFacts";
import { I18nProvider } from "@/i18n/I18nProvider";
import type { CAKeyCeremony, Me } from "@/lib/api";
import type { ProviderPermissions } from "@/lib/api-types.gen";

const auth = vi.hoisted(() => ({ user: null as unknown }));
vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => ({ user: auth.user, preview: false }) }));
const sent = vi.hoisted(() => vi.fn(async () => ({})));
const read = vi.hoisted(() => vi.fn(async () => ({ items: [{ at: "2026-10-01T10:00:00Z", action: "The fifty-first change", path: "/y" }] })));
vi.mock("@/lib/apiTransport", async (original) => ({ ...(await original<object>()), mutate: sent, req: read }));

const actor = { subject: "alice", tenant_id: "t1" } as Me;
const soon = new Date(Date.now() + 3_600_000).toISOString();
const settings = {
  work_roles: [],
  max_host_token_hours: 24,
  role_choices: [
    { name: "operator", custom: false, can: ["read_secrets", "enroll_hosts"] },
    { name: "admin", custom: false, can: ["issue_certificates"] },
  ],
  work: [
    {
      id: "w1",
      operator_id: "o",
      operator: "omar@msp.example",
      role: "operator",
      reason: "renew",
      opened_at: soon,
      expires_at: soon,
      made: [{ at: soon, action: "Mint an agent enrollment token", path: "/x" }],
    },
  ],
} as unknown as ProviderPermissions;

const show = (node: React.ReactNode) =>
  render(
    <I18nProvider>
      <MemoryRouter>{node}</MemoryRouter>
    </I18nProvider>,
  );

afterEach(() => {
  auth.user = null;
  sent.mockClear();
});

describe("provider work screens", () => {
  it("says what each role lets the provider do and preselects none", async () => {
    show(<ProviderWorkSettings actor={actor} settings={settings} admin onChanged={() => {}} />);
    for (const box of screen.getAllByRole("checkbox")) expect(box).not.toBeChecked();
    expect(screen.getByText("With this role the provider can read secret values, enroll hosts.")).toBeInTheDocument();
    expect(screen.getByText("Suggested")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("checkbox", { name: /operator/ }));
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(sent).toHaveBeenCalled());
    expect(sent.mock.calls[0]).toContainEqual({ work_roles: ["operator"], max_host_token_hours: 24 });
  });

  it("lists an open session with what was made in it and ends it", async () => {
    show(<ProviderWorkSettings actor={actor} settings={settings} admin onChanged={() => {}} />);
    expect(screen.getByText(/Mint an agent enrollment token/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "End now" }));
    await waitFor(() => expect(sent).toHaveBeenCalledWith("POST", "/api/v1/tenant/provider-work/w1/end", undefined, undefined, actor));
  });

  it("keeps an ended session with every one of its changes", async () => {
    const made = Array.from({ length: 50 }, (_, index) => ({ at: soon, action: `change ${index}`, path: "/x" }));
    const ended = { ...settings, work: [{ ...settings.work![0], ended_at: soon, made }] } as ProviderPermissions;
    show(<ProviderWorkSettings actor={actor} settings={ended} admin onChanged={() => {}} />);
    expect(screen.getByText("Ended sessions")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "End now" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Show all changes" }));
    await waitFor(() => expect(screen.getByText(/The fifty-first change/)).toBeInTheDocument());
    expect(read).toHaveBeenCalledWith("/api/v1/tenant/provider-work/w1/changes?limit=100");
  });

  it("shows whose workspace a work session is in, and nothing otherwise", () => {
    const none = show(<ProviderWorkBanner />);
    expect(none.container).toBeEmptyDOMElement();
    none.unmount();
    auth.user = { provider_work: { workspace: "Acme Robotics", role: "operator", expires_at: soon } };
    show(<ProviderWorkBanner />);
    expect(screen.getByRole("status")).toHaveTextContent("Acme Robotics");
  });

  it("shows an approver what a ceremony asks for", () => {
    const ceremony = {
      opener: "pia",
      review: {
        operation: "create_root",
        common_name: "Acme Root CA",
        key_algorithm: "ecdsa-p256",
        ttl_seconds: 86400,
        permitted_dns_domains: ["acme.example.test"],
        max_path_len: 1,
        extended_key_usages: ["serverAuth"],
      },
    } as unknown as CAKeyCeremony;
    show(<CeremonyReviewFacts ceremony={ceremony} />);
    for (const fact of ["Acme Root CA", "ECDSA-P256", "acme.example.test", "serverAuth", "pia"]) expect(screen.getByText(fact)).toBeInTheDocument();
  });
});
