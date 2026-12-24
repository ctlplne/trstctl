import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { ThemeProvider } from "@/components/ThemeProvider";
import { AuthProvider } from "@/auth/AuthProvider";
import { AppQueryProvider } from "@/lib/query";
import { ToastProvider } from "@/components/ToastProvider";
import { OwnerResponsibility } from "@/components/ownership/OwnerResponsibility";
import { OwnerRoleRequests } from "@/components/ownership/OwnerRoleRequests";
import { SecretValue } from "@/components/SecretValue";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    me: vi.fn(),
    authMethods: vi.fn(),
    ownerResponsibility: vi.fn(),
    answerOwnerRole: vi.fn(),
    askOwnerRoles: vi.fn(),
    ownerRoleRequests: vi.fn(),
  },
}));

vi.mock("@/lib/bootstrapApi", async (original) => {
  const actual = await original<typeof import("@/lib/bootstrapApi")>();
  return { ...actual, bootstrapApi: { ...actual.bootstrapApi, ...apiMock } };
});

vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

function renderWith(node: React.ReactNode) {
  return render(
    <ThemeProvider>
      <AuthProvider>
        <AppQueryProvider>
          <ToastProvider>
            <MemoryRouter>{node}</MemoryRouter>
          </ToastProvider>
        </AppQueryProvider>
      </AuthProvider>
    </ThemeProvider>,
  );
}

const view = {
  owner_id: "owner-1",
  state: "declined",
  assets: 3,
  mail: "console_only",
  people: [
    { role: "owner", name: "ana@lab.example", display_name: "Ana", state: "declined", reason: "Not my team.", answered_at: "2026-12-01T10:00:00Z", mine: true },
    { role: "backup", name: "ben@lab.example", display_name: "Ben", state: "not_answered", since: "2026-12-01T09:00:00Z" },
    {
      role: "backup",
      name: "viv@lab.example",
      state: "nobody_to_ask",
      problem: "cannot_answer",
      repair: "grant_rights",
      missing_rights: ["notifications:write"],
    },
    { role: "backup", name: "ghost@lab.example", state: "nobody_to_ask", problem: "no_account", repair: "invite_person" },
    { role: "backup", name: "old@lab.example", state: "offboarded", problem: "offboarded", repair: "choose_another_person" },
  ],
};

describe("standing acceptance in the console", () => {
  beforeEach(() => {
    for (const mock of Object.values(apiMock)) mock.mockReset();
    apiMock.authMethods.mockResolvedValue({ oidc: true, saml: false, ldap: false });
    apiMock.me.mockResolvedValue({ permissions: ["*"], subject: "ana", tenant_id: "tenant-1" });
  });

  it("says for each person why they can or cannot answer, and what repairs it", async () => {
    apiMock.ownerResponsibility.mockResolvedValue(view);
    renderWith(<OwnerResponsibility ownerID="owner-1" />);
    expect(await screen.findByText(/Declined on .*Not my team\./)).toBeInTheDocument();
    expect(screen.getByText(/Not answered yet\. Asked on/)).toBeInTheDocument();
    expect(screen.getByText("This account may not answer. Missing: notifications:write.")).toBeInTheDocument();
    expect(screen.getByText("Give the account the missing rights in Access.")).toBeInTheDocument();
    expect(screen.getByText("No account has this address.")).toBeInTheDocument();
    expect(screen.getByText("Invite this person to trstctl.")).toBeInTheDocument();
    expect(screen.getByText("This person left. Their answer no longer counts.")).toBeInTheDocument();
    expect(screen.getByText("No mail channel is set up, so only the console asks.")).toBeInTheDocument();
  });

  it("lets only the named person answer, and asks for a reason to decline", async () => {
    apiMock.ownerResponsibility.mockResolvedValue({
      ...view,
      state: "not_answered",
      people: [
        { ...view.people[1], mine: true },
        { ...view.people[0], mine: false },
      ],
    });
    apiMock.answerOwnerRole.mockResolvedValue({ ...view, told: false });
    const user = userEvent.setup();
    renderWith(<OwnerResponsibility ownerID="owner-1" />);
    await screen.findByText(/Not answered yet/);
    expect(screen.getAllByRole("button", { name: "Accept" })).toHaveLength(1);
    await user.click(screen.getByRole("button", { name: "Decline" }));
    expect(screen.getByRole("button", { name: "Send reason" })).toBeDisabled();
    await user.type(screen.getByLabelText("Why not"), "Wrong team");
    await user.click(screen.getByRole("button", { name: "Send reason" }));
    await waitFor(() =>
      expect(apiMock.answerOwnerRole).toHaveBeenCalledWith("owner-1", { role: "backup", answer: "declined", reason: "Wrong team" }, expect.any(String)),
    );
  });

  it("shows the request with the deputy on Home and Alerts, and nothing when nobody asked", async () => {
    apiMock.ownerRoleRequests.mockResolvedValue({
      items: [{ owner_id: "owner-1", owner_name: "Booking", role: "owner", since: "2026-12-01T09:00:00Z", assigned_by: "Ana", assets: 3, other: "Ben" }],
    });
    const user = userEvent.setup();
    renderWith(<OwnerRoleRequests />);
    expect(await screen.findByText("Ana named you responsible for Booking (assets: 3).")).toBeInTheDocument();
    expect(screen.getByText("Your deputy is Ben.")).toBeInTheDocument();
    apiMock.answerOwnerRole.mockResolvedValue({});
    await user.click(screen.getByRole("button", { name: "Accept" }));
    await waitFor(() =>
      expect(apiMock.answerOwnerRole).toHaveBeenCalledWith("owner-1", { role: "owner", answer: "accepted", reason: undefined }, expect.any(String)),
    );
  });

  it("renders nothing when nobody asked", async () => {
    apiMock.ownerRoleRequests.mockResolvedValue({ items: [] });
    renderWith(<OwnerRoleRequests />);
    await waitFor(() => expect(apiMock.ownerRoleRequests).toHaveBeenCalled());
    expect(screen.queryByText("Asked of you")).not.toBeInTheDocument();
  });

  it("keeps a once-only value hidden until Show or Copy", async () => {
    const user = userEvent.setup();
    render(<SecretValue value="https://trstctl.test/setup#code=abc" label="Private invitation link" />);
    expect(screen.queryByText(/code=abc/)).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Show" }));
    expect(screen.getByText("https://trstctl.test/setup#code=abc")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Hide" }));
    expect(screen.queryByText(/code=abc/)).not.toBeInTheDocument();
  });
});
