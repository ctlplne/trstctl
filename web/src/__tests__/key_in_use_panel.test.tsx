import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { DeploymentTarget } from "@/lib/api";
import { KeyInUsePanel } from "@/pages/connectors/KeyInUsePanel";

const { perms, mocks } = vi.hoisted(() => ({
  perms: { allowed: new Set<string>() },
  mocks: { allowSoftwareKey: vi.fn(), withdrawSoftwareKey: vi.fn() },
}));

vi.mock("@/components/rbac", () => ({ useCan: (permission: string) => perms.allowed.has(permission) }));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...mocks } };
});

const destination = (key_storage: DeploymentTarget["key_storage"], connector = "f5") =>
  ({ id: "t1", connector, name: "edge-vip", key_storage }) as DeploymentTarget;

describe("the key in use of a destination", () => {
  beforeEach(() => {
    perms.allowed = new Set(["*"]);
    for (const mock of Object.values(mocks)) mock.mockReset();
  });

  it("says what stops a delivery and offers no permission for a key in hardware", () => {
    render(<KeyInUsePanel target={destination({ storage: "hardware", said: "fips", stops: "Held in the FIPS card." })} onChanged={vi.fn()} />);
    expect(screen.getByRole("status")).toHaveTextContent("Held in the FIPS card.");
    expect(screen.queryByRole("button", { name: "Allow a software key" })).not.toBeInTheDocument();
  });

  it("lets an administrator allow a software key with a reason when the device does not tell", async () => {
    mocks.allowSoftwareKey.mockResolvedValue({});
    const changed = vi.fn();
    render(<KeyInUsePanel target={destination({ storage: "unknown", why: "forbidden" })} onChanged={changed} />);
    const allow = screen.getByRole("button", { name: "Allow a software key" });
    expect(allow).toBeDisabled();
    await userEvent.type(screen.getByRole("textbox"), "the account may not read keys");
    await userEvent.click(allow);
    expect(mocks.allowSoftwareKey).toHaveBeenCalledWith("t1", { reason: "the account may not read keys" });
    await waitFor(() => expect(changed).toHaveBeenCalled());
  });

  it("shows who allowed it, lets an administrator withdraw it, and shows a refusal", async () => {
    mocks.withdrawSoftwareKey.mockRejectedValue(new Error("try again"));
    const permission = { allowed_by: "u-1", allowed_by_person: "Alex", allowed_at: "2026-12-28T10:00:00Z", reason: "read right missing" };
    render(<KeyInUsePanel target={destination({ storage: "unknown", software_key_permission: permission })} onChanged={vi.fn()} />);
    expect(screen.getByText(/Allowed by Alex/)).toHaveTextContent("read right missing");
    await userEvent.click(screen.getByRole("button", { name: "Withdraw this permission" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("try again");
  });

  it("tells somebody without the right whom to ask, and does not call an A10 key software", () => {
    perms.allowed = new Set();
    const { unmount } = render(<KeyInUsePanel target={destination({ storage: "unknown" })} onChanged={vi.fn()} />);
    expect(screen.getByText("An administrator can allow a software key for this destination.")).toBeInTheDocument();
    unmount();
    render(<KeyInUsePanel target={destination({ storage: "software" }, "a10")} onChanged={vi.fn()} />);
    expect(screen.getByText(/names no HSM/)).toBeInTheDocument();
  });
});
