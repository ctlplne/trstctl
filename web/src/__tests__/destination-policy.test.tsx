// SPDX-License-Identifier: BUSL-1.1

import { useState } from "react";
import { MemoryRouter } from "react-router-dom";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { RbacProvider } from "@/components/rbac";
import { AppQueryProvider } from "@/lib/query";
import type { ConnectorCatalogItem } from "@/lib/api";
import { DestinationFields, RenewalPolicy } from "@/pages/connectors/DestinationFields";

const { read, write } = vi.hoisted(() => ({ read: vi.fn(), write: vi.fn() }));
vi.mock("@/lib/api", async (orig) => ({ ...(await orig<typeof import("@/lib/api")>()), api: { controlPlaneKeygen: read, putControlPlaneKeygen: write } }));
vi.mock("@/auth/AuthProvider", async (orig) => ({
  ...(await orig<typeof import("@/auth/AuthProvider")>()),
  useAuth: () => ({ user: { tenant_id: "tenant-a", subject: "operator" }, preview: false }),
}));

function Editor({ name, initial }: { name: string; initial: string }) {
  const [config, update] = useState(initial);
  const item = {
    name,
    kind: ["f5", "netscaler", "fortigate", "kemp"].includes(name) ? "appliance" : "cloud",
    appliance_key_generation: ["f5", "netscaler"].includes(name),
  } as ConnectorCatalogItem;
  return (
    <>
      <DestinationFields item={item} config={config} onChange={update} required />
      <output data-testid="config">{config}</output>
    </>
  );
}
function page(name: string, permissions = ["*"], initial = "{}") {
  render(
    <MemoryRouter>
      <RbacProvider permissions={permissions}>
        <AppQueryProvider>{name === "setup" ? <RenewalPolicy setup /> : <Editor name={name} initial={initial} />}</AppQueryProvider>
      </RbacProvider>
    </MemoryRouter>,
  );
}
describe("renewal choices", () => {
  beforeEach(() => {
    read.mockReset().mockResolvedValue({ decided: true, enabled: false });
    write.mockReset();
  });
  it.each(["fortigate", "kemp", "aws-acm", "azure-keyvault", "gcp-certificate-manager", "f5"])(
    "warns before saving %s without offering a device-only path",
    async (name) => {
      page(name, ["access:read"], name === "f5" ? '{"peer_endpoint":"https://peer.example.test"}' : "{}");
      await screen.findByText(/renewal is blocked/i);
      expect(screen.queryByText(/choose appliance key generation/i)).not.toBeInTheDocument();
      expect(screen.queryByRole("link")).not.toBeInTheDocument();
      expect(screen.getByText(/Ask a tenant administrator/)).toBeInTheDocument();
      expect(write).not.toHaveBeenCalled();
    },
  );
  it.each(["azure-keyvault", "gcp-certificate-manager"])("keeps the selected credential type and only its reference for %s", async (name) => {
    const user = userEvent.setup();
    page(name, ["secrets:read"], '{"endpoint":"https://example.test","bearer_token_ref":"secret://ops/old"}');
    const mode = screen.getByRole("combobox", { name: "Cloud access" });
    expect(mode).toHaveValue("bearer_token_ref");
    expect(screen.getByText(/external process must replace/i)).toBeInTheDocument();
    await user.selectOptions(mode, "oauth_credentials_ref");
    expect(screen.getByText(name === "azure-keyvault" ? /Microsoft Entra IDs/ : /offline access/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Open Secrets/ })).toHaveAttribute("href", "/secrets");
    const ref = screen.getByLabelText(/Stored credential reference/);
    expect(ref).toHaveValue("");
    await user.click(ref);
    await user.paste('{"client_secret":"private-value"}');
    expect(screen.getByTestId("config")).not.toHaveTextContent("private-value");
    if (name === "azure-keyvault") await user.paste("secret://ops/renew");
    else await user.type(ref, "secret://ops/renew");
    expect(JSON.parse(screen.getByTestId("config").textContent ?? "")).toEqual({
      endpoint: "https://example.test",
      oauth_credentials_ref: "secret://ops/renew",
    });
    await user.selectOptions(mode, "bearer_token_ref");
    expect(JSON.parse(screen.getByTestId("config").textContent ?? "")).toEqual({ endpoint: "https://example.test", bearer_token_ref: "" });
    expect(write).not.toHaveBeenCalled();
  });
  it("requires a choice for a mixed configuration without advertising unavailable Secrets access", async () => {
    page("azure-keyvault", [], '{"bearer_token_ref":"secret://ops/a","oauth_credentials_ref":"secret://ops/b"}');
    expect(screen.getByRole("combobox", { name: "Cloud access" })).toHaveValue("");
    expect(screen.queryByRole("link", { name: /Open Secrets/ })).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/Stored credential reference/)).not.toBeInTheDocument();
  });
  it("does not request policy without permission", () => {
    page("setup", []);
    expect(screen.getByText(/policy is unconfirmed/)).toBeInTheDocument();
    expect(screen.getByText(/FortiGate, BIG-IP pairs/)).toBeInTheDocument();
    expect(read).not.toHaveBeenCalled();
    expect(screen.queryByRole("link")).not.toBeInTheDocument();
  });
  it("distinguishes a failed read from an off switch", async () => {
    read.mockRejectedValue(new Error("offline"));
    page("netscaler");
    await screen.findByText(/policy is unconfirmed/);
    expect(screen.queryByText(/renewal is blocked/i)).not.toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: /save after deployment/i })).toHaveValue("manual");
  });
  it("keeps the tenant policy read-only and preserves adjacent fields on a shared profile", async () => {
    const user = userEvent.setup();
    read.mockResolvedValue({ enabled: true, decided: true });
    page("f5", ["*"], '{"client_ssl_profile":"shop","password_ref":"secret://a"}');
    await screen.findByText(/tenant allows/i);
    await user.type(screen.getByLabelText(/Client SSL certificate entry/), "ecdsa");
    const save = screen.getByRole("combobox", { name: /save after deployment/i });
    expect(save).toHaveValue("manual");
    const values = () => JSON.parse(screen.getByTestId("config").textContent ?? "{}");
    expect(values().configuration_save).toBeUndefined();
    await user.selectOptions(save, "exclusive_device");
    expect(values()).toEqual({ client_ssl_profile: "shop", password_ref: "secret://a", cert_key_chain_name: "ecdsa", configuration_save: "exclusive_device" });
    await user.selectOptions(save, "manual");
    expect(values().configuration_save).toBe("manual");
    expect(write).not.toHaveBeenCalled();
  });
});
