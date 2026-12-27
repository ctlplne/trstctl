import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, expect, it, vi } from "vitest";
import { LocalSigninPolicyPanel } from "@/components/LocalSigninPolicyPanel";
import { RbacProvider } from "@/components/rbac";
import { AppQueryProvider } from "@/lib/query";

const service = vi.hoisted(() => ({ tenantLocalSignin: vi.fn(), setTenantLocalSignin: vi.fn() }));
vi.mock("@/lib/api", async (original) => ({ ...(await original<typeof import("@/lib/api")>()), api: service }));
const initial = { enabled: true, local_account_available: true, identity_provider_configured: true, identity_provider_session: true };
function mount(permissions: string[] = ["*"]) {
  return render(
    <AppQueryProvider>
      <RbacProvider permissions={permissions}>
        <LocalSigninPolicyPanel tenant="a" subject="admin" />
      </RbacProvider>
    </AppQueryProvider>,
  );
}
beforeEach(() => {
  vi.resetAllMocks();
  service.tenantLocalSignin.mockResolvedValue(initial);
});
it.each(["unconfigured", "local session"] as const)("explains why %s cannot disable the local account", async (kind) => {
  service.tenantLocalSignin.mockResolvedValue({ ...initial, identity_provider_configured: kind !== "unconfigured", identity_provider_session: false });
  mount();
  expect(await screen.findByRole("button", { name: "Turn off local sign-in" })).toBeDisabled();
  expect(service.setTenantLocalSignin).not.toHaveBeenCalled();
});
it("leaves the policy read-only for a viewer", async () => {
  mount(["certs:read"]);
  await screen.findByText("Local passphrase sign-in is enabled for this tenant.");
  expect(screen.queryByRole("button")).not.toBeInTheDocument();
});
it("confirms the impact, preserves the retry key and refreshes the durable result", async () => {
  const disabled = { ...initial, enabled: false };
  service.setTenantLocalSignin.mockRejectedValueOnce(new Error("response interrupted")).mockResolvedValue(disabled);
  mount();
  fireEvent.click(await screen.findByRole("button", { name: "Turn off local sign-in" }));
  fireEvent.click(screen.getByRole("button", { name: "Keep local sign-in on" }));
  expect(service.setTenantLocalSignin).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Turn off local sign-in" }));
  const confirm = screen.getByRole("button", { name: "End local sessions and turn off local sign-in" });
  fireEvent.click(confirm);
  await screen.findByText("response interrupted");
  const key = service.setTenantLocalSignin.mock.calls[0][1];
  expect(typeof key).toBe("string");
  expect(key.length).toBeGreaterThan(0);
  service.tenantLocalSignin.mockResolvedValue(disabled);
  fireEvent.click(confirm);
  await screen.findByRole("button", { name: "Turn on local sign-in" });
  expect(service.setTenantLocalSignin.mock.calls).toEqual([
    [false, key, undefined],
    [false, key, undefined],
  ]);
  await waitFor(() => expect(service.tenantLocalSignin).toHaveBeenCalledTimes(2));
});
