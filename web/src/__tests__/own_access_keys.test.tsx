import { createRef } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MyAccessKeysDialog } from "@/components/MyAccessKeysDialog";
import { IntlProvider } from "@/i18n/I18nProvider";
import { ApiError } from "@/lib/api";
import { PersonalKeyRule } from "@/pages/access/PersonalKeyRule";

const { apiMock, auth } = vi.hoisted(() => ({
  apiMock: { ownAPIKeys: vi.fn(), createOwnAPIKey: vi.fn(), revokeOwnAPIKey: vi.fn(), personalKeys: vi.fn(), setPersonalKeys: vi.fn() },
  auth: { user: { tenant_id: "tenant-a", subject: "dev@example.test", permissions: ["certs:read", "certs:request"] } },
}));
vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => auth }));
vi.mock("@/lib/api", async (orig) => ({ ...(await orig<typeof import("@/lib/api")>()), api: apiMock }));

function show(element: React.ReactElement) {
  render(
    <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
      {element}
    </IntlProvider>,
  );
}

const key = { id: "k1", tenant_id: "tenant-a", subject: "dev@example.test", scopes: ["certs:read"], expires_at: "2027-01-20T00:00:00Z" };

describe("a person's own access keys", () => {
  beforeEach(() => {
    for (const mock of Object.values(apiMock)) mock.mockReset();
    auth.user.permissions = ["certs:read", "certs:request"];
  });

  it("says why a key rests", async () => {
    apiMock.ownAPIKeys.mockResolvedValue({ items: [{ ...key, effective_scopes: [], rests_because: "sign_in_too_old" }] });
    show(<MyAccessKeysDialog onClose={vi.fn()} returnFocusRef={createRef()} />);
    expect(await screen.findByText(/Rests: the last sign-in of its person is too old/)).toBeInTheDocument();
  });

  it("offers only the person's own rights, shows a new key once and revokes it", async () => {
    apiMock.ownAPIKeys
      .mockResolvedValueOnce({ items: [] })
      .mockResolvedValue({ items: [{ ...key, scopes: ["certs:read", "certs:issue"], effective_scopes: ["certs:read"] }] });
    apiMock.createOwnAPIKey.mockResolvedValue({ ...key, token: "shown-once" });
    apiMock.revokeOwnAPIKey.mockResolvedValue(undefined);
    const user = userEvent.setup();
    show(<MyAccessKeysDialog onClose={vi.fn()} returnFocusRef={createRef()} />);
    const dialog = screen.getByRole("dialog", { name: "My access keys" });
    expect(await within(dialog).findByText("You have no access keys.")).toBeInTheDocument();
    expect(within(dialog).queryByLabelText(/secrets:write/)).not.toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: "Create key" })).toBeDisabled();
    await user.click(within(dialog).getByLabelText(/certs:read/));
    await user.click(within(dialog).getByRole("button", { name: "Create key" }));
    expect(await within(dialog).findByText("shown-once")).toBeInTheDocument();
    expect(apiMock.createOwnAPIKey).toHaveBeenCalledWith({ scopes: ["certs:read"] }, expect.any(String));
    await user.click(within(dialog).getByRole("button", { name: "Done, hide it" }));
    expect(within(dialog).queryByText("shown-once")).not.toBeInTheDocument();
    expect(within(dialog).getByText("Your roles allow only: certs:read")).toBeInTheDocument();
    apiMock.ownAPIKeys.mockResolvedValue({ items: [] });
    await user.click(within(dialog).getByRole("button", { name: "Revoke" }));
    expect(apiMock.revokeOwnAPIKey).toHaveBeenCalledWith("k1");
    expect(await within(dialog).findByText("You have no access keys.")).toBeInTheDocument();
  });

  it("makes a key for the person's own assistant, which reads only", async () => {
    apiMock.ownAPIKeys.mockResolvedValueOnce({ items: [] }).mockResolvedValue({ items: [{ ...key, subject: "assistant:chat" }] });
    apiMock.createOwnAPIKey.mockResolvedValue({ ...key, token: "shown-once" });
    const user = userEvent.setup();
    show(<MyAccessKeysDialog onClose={vi.fn()} returnFocusRef={createRef()} />);
    await user.click(screen.getByLabelText("For my own assistant"));
    await user.type(screen.getByLabelText("Name of the assistant"), "chat");
    expect(screen.queryByLabelText(/certs:request/)).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Create key" }));
    expect(apiMock.createOwnAPIKey).toHaveBeenCalledWith({ assistant: true, name: "chat", scopes: [] }, expect.any(String));
    expect(await screen.findByText("For the assistant chat")).toBeInTheDocument();
  });

  it("says who makes assistant keys when people may not", async () => {
    auth.user.permissions = ["access:read"];
    apiMock.ownAPIKeys.mockResolvedValue({ items: [] });
    apiMock.personalKeys.mockResolvedValue({ enabled: true, assistant_keys: "off" });
    show(<MyAccessKeysDialog onClose={vi.fn()} returnFocusRef={createRef()} />);
    expect(await screen.findByText(/only administrators make keys for assistants/)).toBeInTheDocument();
    expect(screen.queryByLabelText("For my own assistant")).not.toBeInTheDocument();
  });

  it("repeats a request whose answer was lost under the same key and says why it was refused", async () => {
    apiMock.ownAPIKeys.mockResolvedValue({ items: [] });
    apiMock.createOwnAPIKey.mockRejectedValue(new ApiError(403, JSON.stringify({ detail: "your organization has switched personal access keys off" })));
    const user = userEvent.setup();
    show(<MyAccessKeysDialog onClose={vi.fn()} returnFocusRef={createRef()} />);
    await user.click(screen.getByLabelText(/certs:request/));
    await user.click(screen.getByRole("button", { name: "Create key" }));
    expect(await screen.findByText(/switched personal access keys off/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Create key" }));
    await waitFor(() => expect(apiMock.createOwnAPIKey).toHaveBeenCalledTimes(2));
    expect(apiMock.createOwnAPIKey.mock.calls[0][1]).toBe(apiMock.createOwnAPIKey.mock.calls[1][1]);
  });

  it("lets an administrator set the rule and shows it to nobody else", async () => {
    apiMock.personalKeys.mockResolvedValue({ enabled: true, max_lifetime_days: 30 });
    apiMock.setPersonalKeys.mockImplementation((input: unknown) => Promise.resolve(input));
    show(<PersonalKeyRule />);
    expect(apiMock.personalKeys).not.toHaveBeenCalled();
    auth.user.permissions = ["access:write"];
    const user = userEvent.setup();
    show(<PersonalKeyRule />);
    await user.click(await screen.findByLabelText("People may create their own access keys"));
    await user.click(screen.getByRole("button", { name: "Save rule" }));
    expect(await screen.findByText("The rule is saved.")).toBeInTheDocument();
    expect(apiMock.setPersonalKeys).toHaveBeenCalledWith({ enabled: false, max_lifetime_days: 30 }, expect.any(String));
  });
});
