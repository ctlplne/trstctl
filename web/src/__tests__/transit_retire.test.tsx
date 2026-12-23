import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { axe } from "vitest-axe";
import { RbacProvider } from "@/components/rbac";
import { ApiError, type TransitKey } from "@/lib/api";
import { TransitRetirePanel } from "@/pages/secrets/TransitRetirePanel";

const { trimMock, deleteMock } = vi.hoisted(() => ({ trimMock: vi.fn(), deleteMock: vi.fn() }));
vi.mock("@/lib/transitRetireApi", () => ({ trimTransitKey: trimMock, deleteTransitKey: deleteMock }));

const keys: TransitKey[] = [
  { name: "payments", kind: "aead", version: 4, min_available_version: 1 },
  { name: "audit-signing", kind: "sign", version: 1, min_available_version: 1 },
];

function mount(permissions: string[] = ["keys:read", "keys:approve"], list: TransitKey[] = keys) {
  const onTrimmed = vi.fn();
  const onDeleted = vi.fn();
  const view = render(
    <RbacProvider permissions={permissions}>
      <TransitRetirePanel keys={list} canApprove={permissions.includes("keys:approve")} onTrimmed={onTrimmed} onDeleted={onDeleted} />
    </RbacProvider>,
  );
  return { ...view, onTrimmed, onDeleted };
}

async function openTrim(user: ReturnType<typeof userEvent.setup>) {
  await user.selectOptions(screen.getByLabelText("Key"), "payments");
  await user.click(screen.getByRole("button", { name: "Destroy old versions" }));
  return screen.findByRole("alertdialog");
}

beforeEach(() => {
  trimMock.mockReset();
  deleteMock.mockReset();
});

describe("Transit key destruction", () => {
  it("says that destroying cannot be undone, and destroys only after the key name is typed", async () => {
    const user = userEvent.setup();
    trimMock.mockResolvedValue({ name: "payments", kind: "aead", version: 4, min_available_version: 4 });
    const { onTrimmed } = mount();
    expect(screen.getByText(/cannot be undone/i)).toBeInTheDocument();

    const dialog = await openTrim(user);
    expect(within(dialog).getByText(/ends the ability to decrypt/i)).toBeInTheDocument();
    expect(within(dialog).getByText(/Destroys versions 1 to 3\. Keeps versions 4 to 4\./)).toBeInTheDocument();
    const confirm = within(dialog).getByRole("button", { name: "Destroy the old versions" });
    expect(confirm).toBeDisabled();

    await user.type(within(dialog).getByLabelText(/Type the key name to confirm/), "payment");
    expect(confirm).toBeDisabled();
    await user.type(within(dialog).getByLabelText(/Type the key name to confirm/), "s");
    expect(confirm).toBeEnabled();
    await user.click(confirm);

    await waitFor(() => expect(trimMock).toHaveBeenCalledTimes(1));
    expect(trimMock).toHaveBeenCalledWith({ name: "payments", min_available_version: 4 }, expect.any(String));
    expect(onTrimmed).toHaveBeenCalledWith(expect.objectContaining({ name: "payments", min_available_version: 4 }));
    expect(await screen.findByText("Destroyed every version of payments below 4.")).toBeInTheDocument();
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  });

  it("lets the operator pick the first version to keep", async () => {
    const user = userEvent.setup();
    trimMock.mockResolvedValue({ name: "payments", kind: "aead", version: 4, min_available_version: 2 });
    mount();
    const dialog = await openTrim(user);
    await user.selectOptions(within(dialog).getByLabelText("Destroy every version below"), "2");
    expect(within(dialog).getByText(/Destroys versions 1 to 1\. Keeps versions 2 to 4\./)).toBeInTheDocument();
    await user.type(within(dialog).getByLabelText(/Type the key name to confirm/), "payments");
    await user.click(within(dialog).getByRole("button", { name: "Destroy the old versions" }));
    await waitFor(() => expect(trimMock).toHaveBeenCalledWith({ name: "payments", min_available_version: 2 }, expect.any(String)));
  });

  it("shows the server's refusal with its reason and reuses the same Idempotency-Key when asked again", async () => {
    const user = userEvent.setup();
    trimMock.mockRejectedValueOnce(
      new ApiError(400, JSON.stringify({ detail: "min_available_version must be above the oldest retained version and at most the current version" })),
    );
    trimMock.mockResolvedValueOnce({ name: "payments", kind: "aead", version: 4, min_available_version: 4 });
    mount();
    const dialog = await openTrim(user);
    await user.type(within(dialog).getByLabelText(/Type the key name to confirm/), "payments");
    await user.click(within(dialog).getByRole("button", { name: "Destroy the old versions" }));

    const refusal = await within(dialog).findByRole("alert");
    expect(refusal).toHaveTextContent("The server refused this");
    expect(refusal).toHaveTextContent(/must be above the oldest retained version/);
    expect(screen.getByRole("alertdialog")).toBeInTheDocument();

    await user.click(within(dialog).getByRole("button", { name: "Destroy the old versions" }));
    await waitFor(() => expect(trimMock).toHaveBeenCalledTimes(2));
    expect(trimMock.mock.calls[1][1]).toBe(trimMock.mock.calls[0][1]);
  });

  it("sends a double click once", async () => {
    const user = userEvent.setup();
    let release: (value: TransitKey) => void = () => undefined;
    trimMock.mockReturnValue(new Promise<TransitKey>((resolve) => (release = resolve)));
    mount();
    const dialog = await openTrim(user);
    await user.type(within(dialog).getByLabelText(/Type the key name to confirm/), "payments");
    await user.dblClick(within(dialog).getByRole("button", { name: "Destroy the old versions" }));
    expect(trimMock).toHaveBeenCalledTimes(1);
    release({ name: "payments", kind: "aead", version: 4, min_available_version: 4 });
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument());
  });

  it("destroys a whole key after its name is typed and tells the page", async () => {
    const user = userEvent.setup();
    deleteMock.mockResolvedValue({ name: "payments", deleted: true });
    const { onDeleted } = mount();
    await user.selectOptions(screen.getByLabelText("Key"), "payments");
    await user.click(screen.getByRole("button", { name: "Destroy this key" }));
    const dialog = await screen.findByRole("alertdialog");
    expect(within(dialog).getByText(/destroys the key and every version of it/i)).toBeInTheDocument();
    expect(within(dialog).getByText("All 4 retained versions are destroyed.")).toBeInTheDocument();
    await user.type(within(dialog).getByLabelText(/Type the key name to confirm/), "payments");
    await user.click(within(dialog).getByRole("button", { name: "Destroy the key" }));
    await waitFor(() => expect(deleteMock).toHaveBeenCalledWith({ name: "payments", confirm_name: "payments" }, expect.any(String)));
    expect(onDeleted).toHaveBeenCalledWith("payments");
    expect(await screen.findByText("Destroyed the key payments and every version of it.")).toBeInTheDocument();
  });

  it("shows why the server refused a key it does not know", async () => {
    const user = userEvent.setup();
    deleteMock.mockRejectedValue(new ApiError(404, JSON.stringify({ detail: "no such transit key for this tenant" })));
    mount();
    await user.selectOptions(screen.getByLabelText("Key"), "audit-signing");
    await user.click(screen.getByRole("button", { name: "Destroy this key" }));
    const dialog = await screen.findByRole("alertdialog");
    await user.type(within(dialog).getByLabelText(/Type the key name to confirm/), "audit-signing");
    await user.click(within(dialog).getByRole("button", { name: "Destroy the key" }));
    expect(await within(dialog).findByText(/no such transit key for this tenant/)).toBeInTheDocument();
  });

  it("offers no old versions to destroy when only the current version is kept", async () => {
    const user = userEvent.setup();
    mount();
    await user.selectOptions(screen.getByLabelText("Key"), "audit-signing");
    expect(screen.getByRole("button", { name: "Destroy old versions" })).toBeDisabled();
    expect(screen.getByText(/no older versions to destroy/i)).toBeInTheDocument();
  });

  it("hides the actions without keys:approve and says what is missing", () => {
    mount(["keys:read", "keys:write"]);
    expect(screen.getByText("Destroying needs more access")).toBeInTheDocument();
    expect(screen.getByText(/keys:approve/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Destroy/ })).not.toBeInTheDocument();
  });

  it("says so when there are no keys", () => {
    mount(["keys:approve"], []);
    expect(screen.getByText("There are no keys to destroy.")).toBeInTheDocument();
  });

  it("has no accessibility violations, closed or confirming", async () => {
    const user = userEvent.setup();
    const view = mount();
    expect(await axe(view.container)).toHaveNoViolations();
    const dialog = await openTrim(user);
    expect(await axe(dialog)).toHaveNoViolations();
  });
});
