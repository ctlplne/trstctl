import { beforeEach, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { AppQueryProvider } from "@/lib/query";
import { IntlProvider } from "@/i18n/I18nProvider";
import { PAMTargetsPanel } from "@/pages/PAMTargetsPanel";

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    pamTargets: vi.fn(),
    dynamicSecretProviders: vi.fn(),
    registerPAMTarget: vi.fn(),
    disablePAMTarget: vi.fn(),
    checkPAMTargetHealth: vi.fn(),
  },
}));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

beforeEach(() => {
  for (const mock of Object.values(apiMock)) mock.mockReset();
});
function mount(canManage: boolean, canReadProviders = false) {
  render(
    <AppQueryProvider>
      <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
        <PAMTargetsPanel canManage={canManage} canReadProviders={canReadProviders} />
      </IntlProvider>
    </AppQueryProvider>,
  );
}

it("lets a target registrar create, read back, and disable a tenant target", async () => {
  const user = userEvent.setup();
  let items: Array<Record<string, unknown>> = [];
  apiMock.pamTargets.mockImplementation(async () => ({ items }));
  apiMock.registerPAMTarget.mockImplementation(async () => {
    const created = { id: "incident-db", target_type: "postgres", provider_id: "tenant-pg", allowed_roles: ["readonly"], source: "tenant", enabled: true };
    items = [created];
    return created;
  });
  apiMock.disablePAMTarget.mockImplementation(async () => {
    items = [{ ...items[0], enabled: false }];
    return items[0];
  });
  mount(true);
  expect(await screen.findByText("No privileged access targets are registered.")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Register target" }));
  const form = screen.getByRole("dialog", { name: "Register target" });
  await user.type(within(form).getByRole("textbox", { name: "Target ID" }), "incident-db");
  await user.type(within(form).getByRole("combobox", { name: "PostgreSQL provider ID" }), "tenant-pg");
  await user.click(within(form).getByRole("button", { name: "Register target" }));
  await waitFor(() =>
    expect(apiMock.registerPAMTarget).toHaveBeenCalledWith(
      { id: "incident-db", target_type: "postgres", provider_id: "tenant-pg", allowed_roles: ["readonly"] },
      expect.any(String),
    ),
  );
  expect(await screen.findByText("postgres/incident-db")).toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Disable target" }));
  const disableDialog = screen.getByRole("dialog", { name: "Disable target" });
  await user.type(within(disableDialog).getByRole("textbox", { name: "Reason for disabling" }), "retired");
  await user.click(within(disableDialog).getByRole("button", { name: "Disable target" }));
  await waitFor(() => expect(apiMock.disablePAMTarget).toHaveBeenCalledWith("postgres", "incident-db", "retired", expect.any(String)));
  expect(await screen.findByText("Target incident-db disabled for new requests.")).toBeInTheDocument();
});

it("offers the guided PostgreSQL role and requires the selected provider to support that exact role", async () => {
  const user = userEvent.setup();
  apiMock.pamTargets.mockResolvedValue({ items: [] });
  apiMock.dynamicSecretProviders.mockResolvedValue({
    configured_providers: [
      { id: "guided", type: "postgresql", ready: true, allowed_roles: ["reader"] },
      { id: "legacy", type: "postgresql", ready: true, allowed_roles: ["readonly"] },
    ],
  });
  apiMock.registerPAMTarget.mockImplementation(async (input) => ({ ...input, source: "tenant", enabled: true }));
  mount(true, true);
  await user.click(await screen.findByRole("button", { name: "Register target" }));
  const form = within(screen.getByRole("dialog", { name: "Register target" }));
  await user.type(form.getByRole("textbox", { name: "Target ID" }), "reports");
  const provider = form.getByRole("combobox", { name: "PostgreSQL provider ID" });
  const roles = form.getByRole("textbox", { name: "Allowed roles or principals" });
  const submit = form.getByRole("button", { name: "Register target" });
  await user.type(provider, "guided");
  const select = await form.findByRole("button", { name: "Use reader" });
  expect(roles).toHaveValue("readonly");
  await user.click(submit);
  expect(await form.findByText(/Choose only roles enabled on this provider/)).toBeInTheDocument();
  expect(apiMock.registerPAMTarget).not.toHaveBeenCalled();
  await user.click(select);
  expect(roles).toHaveValue("reader");
  await user.clear(provider);
  await user.type(provider, "legacy");
  expect(form.queryByRole("button", { name: "Use reader" })).not.toBeInTheDocument();
  await user.click(submit);
  expect(await form.findByText(/Choose only roles enabled on this provider/)).toBeInTheDocument();
  expect(apiMock.registerPAMTarget).not.toHaveBeenCalled();
  await user.clear(provider);
  await user.type(provider, "guided");
  await user.click(submit);
  await waitFor(() =>
    expect(apiMock.registerPAMTarget).toHaveBeenCalledWith(
      { id: "reports", target_type: "postgres", provider_id: "guided", allowed_roles: ["reader"] },
      expect.any(String),
    ),
  );
  expect(apiMock.registerPAMTarget).toHaveBeenCalledTimes(1);
});

it("supports the exact source role without requiring provider directory access", async () => {
  const user = userEvent.setup();
  apiMock.pamTargets.mockResolvedValue({ items: [] });
  apiMock.registerPAMTarget.mockImplementation(async (input) => ({ ...input, source: "tenant", enabled: true }));
  mount(true);
  await user.click(await screen.findByRole("button", { name: "Register target" }));
  const form = within(screen.getByRole("dialog", { name: "Register target" }));
  await user.type(form.getByRole("textbox", { name: "Target ID" }), "reports");
  await user.type(form.getByRole("combobox", { name: "PostgreSQL provider ID" }), "guided");
  const roles = form.getByRole("textbox", { name: "Allowed roles or principals" });
  expect(roles).toHaveAccessibleDescription(/Guided setup uses reader/);
  await user.clear(roles);
  await user.type(roles, "reader");
  await user.click(form.getByRole("button", { name: "Register target" }));
  await waitFor(() =>
    expect(apiMock.registerPAMTarget).toHaveBeenCalledWith(
      { id: "reports", target_type: "postgres", provider_id: "guided", allowed_roles: ["reader"] },
      expect.any(String),
    ),
  );
  expect(apiMock.dynamicSecretProviders).not.toHaveBeenCalled();
});

it("shows target inventory but no registration controls to a session requester", async () => {
  apiMock.pamTargets.mockResolvedValue({
    items: [{ id: "incident-db", target_type: "postgres", provider_id: "tenant-pg", allowed_roles: ["readonly"], source: "tenant", enabled: true }],
  });
  mount(false);
  expect(await screen.findByText("postgres/incident-db")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Register target" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Disable target" })).not.toBeInTheDocument();
});

it("lists a gateway-served Redis target by its provider and roles", async () => {
  apiMock.pamTargets.mockResolvedValue({
    items: [{ id: "cache", target_type: "redis", provider_id: "tenant-redis", allowed_roles: ["redis-writer"], source: "operator", enabled: true }],
  });
  mount(false);
  expect(await screen.findByText("redis/cache")).toBeInTheDocument();
  expect(screen.getByText("tenant-redis")).toBeInTheDocument();
  expect(screen.getByText("redis-writer")).toBeInTheDocument();
});

it("previews direct or gateway PostgreSQL delivery independently of personal sign-in", async () => {
  const user = userEvent.setup();
  let items: Array<Record<string, unknown>> = [];
  apiMock.pamTargets.mockImplementation(async () => ({ items }));
  apiMock.registerPAMTarget.mockImplementation(async (input) => {
    const created = { ...input, source: "tenant", enabled: true };
    items = [created];
    return created;
  });
  mount(true);
  await user.click(await screen.findByRole("button", { name: "Register target" }));
  const form = within(screen.getByRole("dialog", { name: "Register target" }));
  await user.type(form.getByRole("textbox", { name: "Target ID" }), "reports-web");
  await user.type(form.getByRole("combobox", { name: "PostgreSQL provider ID" }), "reports-pg");
  const agent = form.getByRole("textbox", { name: "Gateway agent ID" });
  const address = form.getByRole("textbox", { name: "Gateway address (host:port)" });
  const submit = form.getByRole("button", { name: "Register target" });
  const agentID = "c95d1689-17c5-4ce0-a73b-fe244e53e11f";
  expect(agent).toHaveAccessibleDescription(/leave both gateway fields blank.*Reveal one-time credential.*psql/i);
  expect(address).toHaveAccessibleDescription(/enrolled gateway.*Open in the browser.*gateway ticket/i);
  await user.click(form.getByLabelText("Allow personal sessions"));
  expect(form.getByRole("status")).toHaveTextContent("Direct connection with a PostgreSQL client");
  await user.type(agent, agentID);
  expect(form.getByRole("status")).toHaveTextContent("Incomplete gateway settings");
  await user.click(submit);
  await waitFor(() => expect(address).toHaveAccessibleDescription(/complete both gateway fields or clear both/i));
  expect(apiMock.registerPAMTarget).not.toHaveBeenCalled();
  await user.clear(agent);
  expect(form.getByRole("status")).toHaveTextContent("Direct connection with a PostgreSQL client");
  await waitFor(() => expect(address).not.toHaveAttribute("aria-invalid"));
  await user.type(address, "gateway.example:8443");
  await user.click(submit);
  await waitFor(() => expect(agent).toHaveAccessibleDescription(/complete both gateway fields or clear both/i));
  expect(apiMock.registerPAMTarget).not.toHaveBeenCalled();
  await user.type(agent, agentID);
  expect(form.getByRole("status")).toHaveTextContent("Gateway connection by browser or CLI");
  await user.click(submit);
  await waitFor(() =>
    expect(apiMock.registerPAMTarget).toHaveBeenCalledWith(
      {
        id: "reports-web",
        target_type: "postgres",
        provider_id: "reports-pg",
        allowed_roles: ["readonly"],
        allow_personal_sessions: true,
        gateway_agent_id: agentID,
        gateway_address: "gateway.example:8443",
      },
      expect.any(String),
    ),
  );
  expect(apiMock.registerPAMTarget).toHaveBeenCalledTimes(1);
  expect(await screen.findByRole("row", { name: /postgres\/reports-web/ })).toHaveTextContent("Gateway connection by browser or CLI");
});

it("labels each saved PostgreSQL connection from its binding without displaying gateway endpoint details", async () => {
  const base = { target_type: "postgres", provider_id: "reports-pg", allowed_roles: ["reader"], source: "tenant", enabled: true };
  const gateway = { gateway_agent_id: "c95d1689-17c5-4ce0-a73b-fe244e53e11f", gateway_address: "gateway.example:8443" };
  apiMock.pamTargets.mockResolvedValue({
    items: [
      { ...base, id: "direct-db", allow_personal_sessions: true },
      { ...base, id: "gateway-db", source: "operator", ...gateway },
      { ...base, id: "partial-db", gateway_agent_id: gateway.gateway_agent_id, enabled: false },
      { ...base, id: "other-db", target_type: "redis", ...gateway },
    ],
  });
  mount(false);
  const direct = await screen.findByRole("row", { name: /postgres\/direct-db/ });
  expect(direct).toHaveTextContent("Direct connection with a PostgreSQL client");
  expect(direct).toHaveTextContent("Personal sessions allowed");
  const bound = screen.getByRole("row", { name: /postgres\/gateway-db/ });
  expect(bound).toHaveTextContent("Gateway connection by browser or CLI");
  expect(bound).not.toHaveTextContent("Personal sessions allowed");
  expect(bound).not.toHaveTextContent(gateway.gateway_agent_id);
  expect(bound).not.toHaveTextContent(gateway.gateway_address);
  expect(screen.getByRole("row", { name: /postgres\/partial-db/ })).toHaveTextContent("Incomplete gateway settings");
  expect(screen.getByRole("row", { name: /redis\/other-db/ })).not.toHaveTextContent(/Gateway connection|Direct connection|Incomplete gateway settings/);
  expect(screen.queryByRole("button", { name: "Register target" })).not.toBeInTheDocument();
  expect(apiMock.dynamicSecretProviders).not.toHaveBeenCalled();
});

it("tells the registrar a PostgreSQL target's private CA travels with each gateway session (A256-L1)", async () => {
  const user = userEvent.setup();
  apiMock.pamTargets.mockResolvedValue({ items: [] });
  mount(true);
  await user.click(await screen.findByRole("button", { name: "Register target" }));
  const form = screen.getByRole("dialog", { name: "Register target" });
  expect(within(form).getByRole("combobox", { name: "Target type" })).toHaveValue("postgres");
  expect(within(form).getByText(/a private CA needs no copy on the gateway's host/)).toBeInTheDocument();
  await user.selectOptions(within(form).getByRole("combobox", { name: "Target type" }), "ssh");
  expect(within(form).queryByText(/a private CA needs no copy on the gateway's host/)).not.toBeInTheDocument();
});

async function sshRegistration() {
  const user = userEvent.setup();
  apiMock.pamTargets.mockResolvedValue({ items: [] });
  apiMock.registerPAMTarget.mockImplementation(async (input) => ({ ...input, source: "tenant", enabled: true }));
  mount(true);
  await user.click(await screen.findByRole("button", { name: "Register target" }));
  const form = within(screen.getByRole("dialog", { name: "Register target" }));
  await user.selectOptions(form.getByLabelText("Target type"), "ssh");
  await user.type(form.getByLabelText("Target ID"), "reports");
  await user.type(form.getByLabelText("SSH host"), "ssh.example");
  await user.type(form.getByLabelText("SSH principals"), "reporter");
  expect(form.queryByRole("textbox", { name: "SSH host key fingerprints" })).not.toBeInTheDocument();
  const agent = form.getByLabelText("Gateway agent ID");
  const address = form.getByLabelText("Gateway address (host:port)");
  const submit = form.getByRole("button", { name: "Register target" });
  const gatewayID = "85c46b78-26b1-401d-bdf4-3b09cadb19eb";
  await user.click(agent);
  await user.paste(gatewayID);
  return { user, form, agent, address, submit, gatewayID };
}

it("requires independently reviewed SSH host fingerprints for an enrolled gateway and sends exactly the reviewed list", async () => {
  const { user, form, address, submit, gatewayID } = await sshRegistration();
  await user.click(submit);
  await waitFor(() => expect(address).toHaveAttribute("aria-invalid", "true"));
  expect(apiMock.registerPAMTarget).not.toHaveBeenCalled();
  await user.type(address, "gateway.example:8443");
  const field = form.getByRole("textbox", { name: "SSH host key fingerprints" });
  expect(field).toHaveAttribute("aria-required", "true");
  expect(field).toHaveAccessibleDescription(/independently verified channel/i);
  expect(field).toHaveValue("");
  const pins = Array.from("ABCDEFGH", (letter) => "SHA256:" + letter.repeat(42) + "A");
  for (const value of ["", "SHA256:short", pins[0] + "=", pins.concat(pins[0]).join("\n")]) {
    await user.clear(field);
    if (value) {
      await user.click(field);
      await user.paste(value);
    }
    await user.click(submit);
    await waitFor(() => expect(field).toHaveAccessibleDescription(/Enter 1 to 8 reviewed fingerprints/));
    expect(apiMock.registerPAMTarget).not.toHaveBeenCalled();
  }
  await user.clear(field);
  await user.click(field);
  await user.paste(" " + pins.join(" \r\n ") + "\n");
  await user.click(submit);
  await waitFor(() =>
    expect(apiMock.registerPAMTarget).toHaveBeenCalledWith(
      {
        id: "reports",
        target_type: "ssh",
        host: "ssh.example",
        port: 22,
        principals: ["reporter"],
        gateway_agent_id: gatewayID,
        gateway_address: "gateway.example:8443",
        host_key_fingerprints: pins,
      },
      expect.any(String),
    ),
  );
  expect(apiMock.registerPAMTarget).toHaveBeenCalledTimes(1);
});

it("does not reuse SSH host fingerprints after a host or gateway change or send them for direct access", async () => {
  const { user, form, agent, address, submit } = await sshRegistration();
  await user.type(address, "gateway.example:443");
  const field = form.getByRole("textbox", { name: "SSH host key fingerprints" });
  for (const input of [form.getByLabelText("SSH host"), address]) {
    await user.click(field);
    await user.paste("SHA256:" + "A".repeat(43));
    await user.type(input, "2");
    expect(field).toHaveValue("");
    await user.click(submit);
    await waitFor(() => expect(field).toHaveAttribute("aria-invalid", "true"));
    expect(apiMock.registerPAMTarget).not.toHaveBeenCalled();
  }
  await user.click(field);
  await user.paste("SHA256:" + "A".repeat(43));
  await user.clear(agent);
  expect(form.queryByRole("textbox", { name: "SSH host key fingerprints" })).not.toBeInTheDocument();
  await user.click(submit);
  await waitFor(() => expect(agent).toHaveAttribute("aria-invalid", "true"));
  expect(apiMock.registerPAMTarget).not.toHaveBeenCalled();
  await user.clear(address);
  await user.click(submit);
  await waitFor(() =>
    expect(apiMock.registerPAMTarget).toHaveBeenCalledWith(
      { id: "reports", target_type: "ssh", host: "ssh.example2", port: 22, principals: ["reporter"] },
      expect.any(String),
    ),
  );
  expect(apiMock.registerPAMTarget).toHaveBeenCalledTimes(1);
});

it("requires a gateway for a Snowflake stand-in account and submits only references", async () => {
  const user = userEvent.setup();
  apiMock.pamTargets.mockResolvedValue({ items: [] });
  apiMock.registerPAMTarget.mockImplementation(async (input) => ({ ...input, source: "tenant", enabled: true }));
  mount(true);
  await user.click(await screen.findByRole("button", { name: "Register target" }));
  const form = screen.getByRole("dialog", { name: "Register target" });
  await user.type(within(form).getByRole("textbox", { name: "Target ID" }), "warehouse");
  await user.selectOptions(within(form).getByRole("combobox", { name: "Target type" }), "snowflake");
  await user.type(within(form).getByRole("combobox", { name: "Account provider ID" }), "tenant-snowflake");
  const roles = within(form).getByRole("textbox", { name: "Allowed roles or principals" });
  await user.clear(roles);
  await user.type(roles, "analyst");
  expect(within(form).getByText(/proven against a stand-in/)).toBeInTheDocument();
  await user.click(within(form).getByRole("button", { name: "Register target" }));
  expect(apiMock.registerPAMTarget).not.toHaveBeenCalled();
  await user.type(within(form).getByRole("textbox", { name: "Gateway agent ID" }), "gateway-agent");
  await user.type(within(form).getByRole("textbox", { name: "Gateway address (host:port)" }), "gateway.example:8443");
  await user.click(within(form).getByRole("button", { name: "Register target" }));
  await waitFor(() =>
    expect(apiMock.registerPAMTarget).toHaveBeenCalledWith(
      {
        id: "warehouse",
        target_type: "snowflake",
        provider_id: "tenant-snowflake",
        allowed_roles: ["analyst"],
        gateway_agent_id: "gateway-agent",
        gateway_address: "gateway.example:8443",
      },
      expect.any(String),
    ),
  );
});

it("registers an AWS API account using a provider and required gateway references", async () => {
  const user = userEvent.setup();
  apiMock.pamTargets.mockResolvedValue({ items: [] });
  apiMock.registerPAMTarget.mockImplementation(async (input) => ({ ...input, source: "tenant", enabled: true }));
  mount(true);
  await user.click(await screen.findByRole("button", { name: "Register target" }));
  const form = screen.getByRole("dialog", { name: "Register target" });
  await user.type(within(form).getByRole("textbox", { name: "Target ID" }), "cloud-reader");
  await user.selectOptions(within(form).getByRole("combobox", { name: "Target type" }), "aws");
  await user.type(within(form).getByRole("combobox", { name: "Account provider ID" }), "tenant-sts");
  const roles = within(form).getByRole("textbox", { name: "Allowed roles or principals" });
  await user.clear(roles);
  await user.type(roles, "reader");
  expect(within(form).getByText(/authorization uses a stand-in/)).toBeInTheDocument();
  await user.type(within(form).getByRole("textbox", { name: "Gateway agent ID" }), "gateway-agent");
  await user.type(within(form).getByRole("textbox", { name: "Gateway address (host:port)" }), "gateway.example:8443");
  await user.click(within(form).getByRole("button", { name: "Register target" }));
  await waitFor(() =>
    expect(apiMock.registerPAMTarget).toHaveBeenCalledWith(
      {
        id: "cloud-reader",
        target_type: "aws",
        provider_id: "tenant-sts",
        allowed_roles: ["reader"],
        gateway_agent_id: "gateway-agent",
        gateway_address: "gateway.example:8443",
      },
      expect.any(String),
    ),
  );
});

it("registers a Google Cloud API account using a provider and required gateway references", async () => {
  const user = userEvent.setup();
  apiMock.pamTargets.mockResolvedValue({ items: [] });
  apiMock.registerPAMTarget.mockImplementation(async (input) => ({ ...input, source: "tenant", enabled: true }));
  mount(true);
  await user.click(await screen.findByRole("button", { name: "Register target" }));
  const form = screen.getByRole("dialog", { name: "Register target" });
  await user.type(within(form).getByRole("textbox", { name: "Target ID" }), "cloud-reader");
  await user.selectOptions(within(form).getByRole("combobox", { name: "Target type" }), "gcp");
  await user.type(within(form).getByRole("combobox", { name: "Account provider ID" }), "tenant-gcp");
  const roles = within(form).getByRole("textbox", { name: "Allowed roles or principals" });
  await user.clear(roles);
  await user.type(roles, "reader");
  expect(within(form).getByText(/existing tokens keep their native expiry/)).toBeInTheDocument();
  await user.type(within(form).getByRole("textbox", { name: "Gateway agent ID" }), "gateway-agent");
  await user.type(within(form).getByRole("textbox", { name: "Gateway address (host:port)" }), "gateway.example:8443");
  await user.click(within(form).getByRole("button", { name: "Register target" }));
  await waitFor(() =>
    expect(apiMock.registerPAMTarget).toHaveBeenCalledWith(
      {
        id: "cloud-reader",
        target_type: "gcp",
        provider_id: "tenant-gcp",
        allowed_roles: ["reader"],
        gateway_agent_id: "gateway-agent",
        gateway_address: "gateway.example:8443",
      },
      expect.any(String),
    ),
  );
});

it("registers a Azure application API account using a provider and required gateway references", async () => {
  const user = userEvent.setup();
  apiMock.pamTargets.mockResolvedValue({ items: [] });
  apiMock.registerPAMTarget.mockImplementation(async (input) => ({ ...input, source: "tenant", enabled: true }));
  mount(true);
  await user.click(await screen.findByRole("button", { name: "Register target" }));
  const form = screen.getByRole("dialog", { name: "Register target" });
  await user.type(within(form).getByRole("textbox", { name: "Target ID" }), "cloud-reader");
  await user.selectOptions(within(form).getByRole("combobox", { name: "Target type" }), "azure");
  await user.type(within(form).getByRole("combobox", { name: "Account provider ID" }), "tenant-entra");
  const roles = within(form).getByRole("textbox", { name: "Allowed roles or principals" });
  await user.clear(roles);
  await user.type(roles, "reader");
  expect(within(form).getByText(/issued tokens keep their native expiry/)).toBeInTheDocument();
  await user.type(within(form).getByRole("textbox", { name: "Gateway agent ID" }), "gateway-agent");
  await user.type(within(form).getByRole("textbox", { name: "Gateway address (host:port)" }), "gateway.example:8443");
  await user.click(within(form).getByRole("button", { name: "Register target" }));
  await waitFor(() =>
    expect(apiMock.registerPAMTarget).toHaveBeenCalledWith(
      {
        id: "cloud-reader",
        target_type: "azure",
        provider_id: "tenant-entra",
        allowed_roles: ["reader"],
        gateway_agent_id: "gateway-agent",
        gateway_address: "gateway.example:8443",
      },
      expect.any(String),
    ),
  );
});

it("registers an AWS native console handoff using a provider and required gateway references", async () => {
  const user = userEvent.setup();
  apiMock.pamTargets.mockResolvedValue({ items: [] });
  apiMock.registerPAMTarget.mockImplementation(async (input) => ({ ...input, source: "tenant", enabled: true }));
  mount(true);
  await user.click(await screen.findByRole("button", { name: "Register target" }));
  const form = screen.getByRole("dialog", { name: "Register target" });
  await user.type(within(form).getByRole("textbox", { name: "Target ID" }), "cloud-reader");
  await user.selectOptions(within(form).getByRole("combobox", { name: "Target type" }), "aws-console");
  await user.type(within(form).getByRole("combobox", { name: "Account provider ID" }), "tenant-sts");
  const roles = within(form).getByRole("textbox", { name: "Allowed roles or principals" });
  await user.clear(roles);
  await user.type(roles, "reader");
  expect(within(form).getByText(/native console activity and cookies remain outside gateway capture/)).toBeInTheDocument();
  await user.type(within(form).getByRole("textbox", { name: "Gateway agent ID" }), "gateway-agent");
  await user.type(within(form).getByRole("textbox", { name: "Gateway address (host:port)" }), "gateway.example:8443");
  await user.click(within(form).getByRole("button", { name: "Register target" }));
  await waitFor(() =>
    expect(apiMock.registerPAMTarget).toHaveBeenCalledWith(
      {
        id: "cloud-reader",
        target_type: "aws-console",
        provider_id: "tenant-sts",
        allowed_roles: ["reader"],
        gateway_agent_id: "gateway-agent",
        gateway_address: "gateway.example:8443",
      },
      expect.any(String),
    ),
  );
});

it("registers a vaulted desktop with one account secret and explicit gateway references", async () => {
  const user = userEvent.setup();
  apiMock.pamTargets.mockResolvedValue({ items: [] });
  apiMock.registerPAMTarget.mockImplementation(async (input) => ({ ...input, source: "tenant", enabled: true }));
  mount(true);
  await user.click(await screen.findByRole("button", { name: "Register target" }));
  const form = screen.getByRole("dialog", { name: "Register target" });
  await user.type(within(form).getByRole("textbox", { name: "Target ID" }), "desktop-lab");
  await user.selectOptions(within(form).getByRole("combobox", { name: "Target type" }), "rdp");
  await user.type(within(form).getByRole("combobox", { name: "Account provider ID" }), "desktop-provider");
  const role = within(form).getByRole("combobox", { name: "Account secret" });
  await user.clear(role);
  await user.type(role, "desktop/account");
  expect(within(form).getByText(/pixel masking is not automatic/)).toBeInTheDocument();
  await user.type(within(form).getByRole("textbox", { name: "Gateway agent ID" }), "gateway-agent");
  await user.type(within(form).getByRole("textbox", { name: "Gateway address (host:port)" }), "gateway.example:8443");
  await user.click(within(form).getByRole("button", { name: "Register target" }));
  await waitFor(() =>
    expect(apiMock.registerPAMTarget).toHaveBeenCalledWith(
      {
        id: "desktop-lab",
        target_type: "rdp",
        provider_id: "desktop-provider",
        allowed_roles: ["desktop/account"],
        account_secret: "desktop/account",
        gateway_agent_id: "gateway-agent",
        gateway_address: "gateway.example:8443",
      },
      expect.any(String),
    ),
  );
});

it("registers a vaulted network device with one account secret and explicit gateway references", async () => {
  const user = userEvent.setup();
  apiMock.pamTargets.mockResolvedValue({ items: [] });
  apiMock.registerPAMTarget.mockImplementation(async (input) => ({ ...input, source: "tenant", enabled: true }));
  mount(true);
  await user.click(await screen.findByRole("button", { name: "Register target" }));
  const form = screen.getByRole("dialog", { name: "Register target" });
  await user.type(within(form).getByRole("textbox", { name: "Target ID" }), "core-ops");
  await user.selectOptions(within(form).getByRole("combobox", { name: "Target type" }), "netdevice");
  await user.type(within(form).getByRole("combobox", { name: "Account provider ID" }), "core-device");
  const role = within(form).getByRole("combobox", { name: "Account secret" });
  await user.clear(role);
  await user.type(role, "net/core");
  expect(within(form).getByText(/no real device yet/)).toBeInTheDocument();
  await user.type(within(form).getByRole("textbox", { name: "Gateway agent ID" }), "gateway-agent");
  await user.type(within(form).getByRole("textbox", { name: "Gateway address (host:port)" }), "gateway.example:8443");
  await user.click(within(form).getByRole("button", { name: "Register target" }));
  await waitFor(() =>
    expect(apiMock.registerPAMTarget).toHaveBeenCalledWith(
      {
        id: "core-ops",
        target_type: "netdevice",
        provider_id: "core-device",
        allowed_roles: ["net/core"],
        account_secret: "net/core",
        gateway_agent_id: "gateway-agent",
        gateway_address: "gateway.example:8443",
      },
      expect.any(String),
    ),
  );
});

it("registers a web admin console with its vaulted account, its https origin and explicit gateway references (A273)", async () => {
  const user = userEvent.setup();
  apiMock.pamTargets.mockResolvedValue({ items: [] });
  apiMock.registerPAMTarget.mockImplementation(async (input) => ({ ...input, source: "tenant", enabled: true }));
  mount(true);
  await user.click(await screen.findByRole("button", { name: "Register target" }));
  const form = screen.getByRole("dialog", { name: "Register target" });
  await user.type(within(form).getByRole("textbox", { name: "Target ID" }), "grafana-admin");
  await user.selectOptions(within(form).getByRole("combobox", { name: "Target type" }), "webconsole");
  expect(within(form).queryByRole("combobox", { name: "Account provider ID" })).not.toBeInTheDocument();
  const secret = within(form).getByRole("textbox", { name: "Account secret" });
  await user.clear(secret);
  await user.type(secret, "consoles/grafana-admin");
  const address = within(form).getByRole("textbox", { name: "Console address" });
  await user.type(address, "http://grafana.internal.example/admin");
  expect(within(form).getByText(/the browser never receives the password/)).toBeInTheDocument();
  // A273-O2: the console's own absolute links stay on the tunnel.
  expect(within(form).getByText(/keep the browser on the session's tunnel/)).toBeInTheDocument();
  await user.type(within(form).getByRole("textbox", { name: "Gateway agent ID" }), "gateway-agent");
  await user.type(within(form).getByRole("textbox", { name: "Gateway address (host:port)" }), "gateway.example:8443");
  await user.click(within(form).getByRole("button", { name: "Register target" }));
  expect(await within(form).findByText(/the path it lives under/)).toBeInTheDocument();
  expect(apiMock.registerPAMTarget).not.toHaveBeenCalled();
  // A273-O3: a path may follow the origin, but not one that climbs out of it.
  await user.clear(address);
  await user.type(address, "https://apps.internal.example/grafana/../other");
  await user.click(within(form).getByRole("button", { name: "Register target" }));
  expect(apiMock.registerPAMTarget).not.toHaveBeenCalled();
  await user.clear(address);
  await user.type(address, "https://apps.internal.example/grafana/");
  await user.click(within(form).getByRole("button", { name: "Register target" }));
  await waitFor(() =>
    expect(apiMock.registerPAMTarget).toHaveBeenCalledWith(
      {
        id: "grafana-admin",
        target_type: "webconsole",
        allowed_roles: ["consoles/grafana-admin"],
        account_secret: "consoles/grafana-admin",
        web: { url: "https://apps.internal.example/grafana/" },
        gateway_agent_id: "gateway-agent",
        gateway_address: "gateway.example:8443",
      },
      expect.any(String),
    ),
  );
});

it("registers a web admin console whose account an in-place provider rotates after each session (A273-O4)", async () => {
  const user = userEvent.setup();
  apiMock.pamTargets.mockResolvedValue({ items: [] });
  apiMock.registerPAMTarget.mockImplementation(async (input) => ({ ...input, source: "tenant", enabled: true }));
  mount(true);
  await user.click(await screen.findByRole("button", { name: "Register target" }));
  const form = screen.getByRole("dialog", { name: "Register target" });
  await user.type(within(form).getByRole("textbox", { name: "Target ID" }), "bmc-console");
  await user.selectOptions(within(form).getByRole("combobox", { name: "Target type" }), "webconsole");
  const secret = within(form).getByRole("textbox", { name: "Account secret" });
  await user.clear(secret);
  await user.type(secret, "bmc/ops");
  await user.type(within(form).getByRole("textbox", { name: "Console address" }), "https://bmc.internal.example");
  expect(within(form).getByText(/the account rotates after each session ends/)).toBeInTheDocument();
  await user.type(within(form).getByRole("combobox", { name: "Rotation provider (optional)" }), "rack-bmc");
  await user.type(within(form).getByRole("textbox", { name: "Gateway agent ID" }), "gateway-agent");
  await user.type(within(form).getByRole("textbox", { name: "Gateway address (host:port)" }), "gateway.example:8443");
  await user.click(within(form).getByRole("button", { name: "Register target" }));
  await waitFor(() =>
    expect(apiMock.registerPAMTarget).toHaveBeenCalledWith(
      {
        id: "bmc-console",
        target_type: "webconsole",
        allowed_roles: ["bmc/ops"],
        account_secret: "bmc/ops",
        provider_id: "rack-bmc",
        web: { url: "https://bmc.internal.example" },
        gateway_agent_id: "gateway-agent",
        gateway_address: "gateway.example:8443",
      },
      expect.any(String),
    ),
  );
});

it("registers a web admin console that signs in through its identity provider (A273-O1)", async () => {
  const user = userEvent.setup();
  apiMock.pamTargets.mockResolvedValue({ items: [] });
  apiMock.registerPAMTarget.mockImplementation(async (input) => ({ ...input, source: "tenant", enabled: true }));
  mount(true);
  await user.click(await screen.findByRole("button", { name: "Register target" }));
  const form = screen.getByRole("dialog", { name: "Register target" });
  await user.type(within(form).getByRole("textbox", { name: "Target ID" }), "sso-console");
  await user.selectOptions(within(form).getByRole("combobox", { name: "Target type" }), "webconsole");
  const secret = within(form).getByRole("textbox", { name: "Account secret" });
  await user.clear(secret);
  await user.type(secret, "consoles/sso-admin");
  await user.type(within(form).getByRole("textbox", { name: "Console address" }), "https://console.internal.example");
  const idp = within(form).getByRole("textbox", { name: "Identity provider address (optional)" });
  await user.type(idp, "https://idp.internal.example/realms/lab");
  await user.type(within(form).getByRole("textbox", { name: "Gateway agent ID" }), "gateway-agent");
  await user.type(within(form).getByRole("textbox", { name: "Gateway address (host:port)" }), "gateway.example:8443");
  await user.click(within(form).getByRole("button", { name: "Register target" }));
  expect(await within(form).findByText(/A single sign-on template follows the sign-in there/)).toBeInTheDocument();
  expect(apiMock.registerPAMTarget).not.toHaveBeenCalled();
  await user.clear(idp);
  await user.type(idp, "https://idp.internal.example");
  await user.click(within(form).getByRole("button", { name: "Register target" }));
  await waitFor(() =>
    expect(apiMock.registerPAMTarget).toHaveBeenCalledWith(
      {
        id: "sso-console",
        target_type: "webconsole",
        allowed_roles: ["consoles/sso-admin"],
        account_secret: "consoles/sso-admin",
        web: { url: "https://console.internal.example", sign_in_url: "https://idp.internal.example" },
        gateway_agent_id: "gateway-agent",
        gateway_address: "gateway.example:8443",
      },
      expect.any(String),
    ),
  );
});

it("registers a Windows local administrator account for check-out with its native provider and no gateway (A268)", async () => {
  const user = userEvent.setup();
  apiMock.pamTargets.mockResolvedValue({ items: [] });
  apiMock.registerPAMTarget.mockImplementation(async (input) => ({ ...input, source: "tenant", enabled: true }));
  mount(true);
  await user.click(await screen.findByRole("button", { name: "Register target" }));
  const form = screen.getByRole("dialog", { name: "Register target" });
  await user.type(within(form).getByRole("textbox", { name: "Target ID" }), "host-admin");
  await user.type(within(form).getByRole("textbox", { name: "Gateway agent ID" }), "typed-before-the-type");
  await user.selectOptions(within(form).getByRole("combobox", { name: "Target type" }), "windows_local");
  expect(within(form).queryByRole("textbox", { name: "Gateway agent ID" })).not.toBeInTheDocument();
  expect(within(form).getByText(/never opened as a session/)).toBeInTheDocument();
  // A268-O1: a rotation whose outcome the host lost is settled by sign-in.
  expect(within(form).getByText(/settles it by sign-in without changing the password again/)).toBeInTheDocument();
  await user.type(within(form).getByRole("combobox", { name: "Account provider ID" }), "host-sam");
  const secret = within(form).getByRole("combobox", { name: "Account secret" });
  await user.clear(secret);
  await user.type(secret, "hosts/local-admin");
  await user.click(within(form).getByRole("button", { name: "Register target" }));
  await waitFor(() =>
    expect(apiMock.registerPAMTarget).toHaveBeenCalledWith(
      {
        id: "host-admin",
        target_type: "windows_local",
        provider_id: "host-sam",
        allowed_roles: ["hosts/local-admin"],
        account_secret: "hosts/local-admin",
      },
      expect.any(String),
    ),
  );
});

it("registers an account its provider rotates in place for check-out, with no gateway (A271)", async () => {
  const user = userEvent.setup();
  apiMock.pamTargets.mockResolvedValue({ items: [] });
  apiMock.registerPAMTarget.mockImplementation(async (input) => ({ ...input, source: "tenant", enabled: true }));
  mount(true);
  await user.click(await screen.findByRole("button", { name: "Register target" }));
  const form = screen.getByRole("dialog", { name: "Register target" });
  await user.type(within(form).getByRole("textbox", { name: "Target ID" }), "esxi-root");
  await user.selectOptions(within(form).getByRole("combobox", { name: "Target type" }), "account");
  expect(within(form).queryByRole("textbox", { name: "Gateway address (host:port)" })).not.toBeInTheDocument();
  expect(within(form).getByText(/a Redfish controller or a network device/)).toBeInTheDocument();
  await user.type(within(form).getByRole("combobox", { name: "Account provider ID" }), "esxi-host");
  const secret = within(form).getByRole("combobox", { name: "Account secret" });
  await user.clear(secret);
  await user.type(secret, "infra/esxi-root");
  await user.click(within(form).getByRole("button", { name: "Register target" }));
  await waitFor(() =>
    expect(apiMock.registerPAMTarget).toHaveBeenCalledWith(
      { id: "esxi-root", target_type: "account", provider_id: "esxi-host", allowed_roles: ["infra/esxi-root"], account_secret: "infra/esxi-root" },
      expect.any(String),
    ),
  );
});

it("registers a break-glass identity provider administrator with its provider and no gateway (A272)", async () => {
  const user = userEvent.setup();
  apiMock.pamTargets.mockResolvedValue({ items: [] });
  apiMock.registerPAMTarget.mockImplementation(async (input) => ({ ...input, source: "tenant", enabled: true }));
  mount(true);
  await user.click(await screen.findByRole("button", { name: "Register target" }));
  const form = screen.getByRole("dialog", { name: "Register target" });
  await user.type(within(form).getByRole("textbox", { name: "Target ID" }), "okta-bg");
  await user.selectOptions(within(form).getByRole("combobox", { name: "Target type" }), "breakglass");
  expect(within(form).queryByRole("textbox", { name: "Gateway agent ID" })).not.toBeInTheDocument();
  expect(within(form).getByText(/released only through emergency access/)).toBeInTheDocument();
  await user.type(within(form).getByRole("combobox", { name: "Account provider ID" }), "okta-org");
  const secret = within(form).getByRole("combobox", { name: "Account secret" });
  await user.clear(secret);
  await user.type(secret, "bg/okta");
  await user.click(within(form).getByRole("button", { name: "Register target" }));
  await waitFor(() =>
    expect(apiMock.registerPAMTarget).toHaveBeenCalledWith(
      { id: "okta-bg", target_type: "breakglass", provider_id: "okta-org", allowed_roles: ["bg/okta"], account_secret: "bg/okta" },
      expect.any(String),
    ),
  );
});

// A258-L1: a directory account one short of its lockout threshold reads as not
// checked, with why; an operator's check now reports its new status, and a
// refused credential says it is not tried again.
it("shows a directory account's lockout risk and checks it now", async () => {
  const user = userEvent.setup();
  const desktop = {
    id: "finance-desktop",
    target_type: "rdp",
    provider_id: "corp-ad",
    allowed_roles: ["desktop/finance"],
    account_secret: "desktop/finance",
    source: "tenant",
    enabled: true,
    health: { status: "lockout_risk", attempts: 0, checked_at: "2026-11-14T10:00:00Z", not_retried: false },
  };
  let items: Array<Record<string, unknown>> = [desktop];
  apiMock.pamTargets.mockImplementation(async () => ({ items }));
  apiMock.checkPAMTargetHealth.mockImplementation(async () => {
    items = [{ ...desktop, health: { status: "rejected", attempts: 1, checked_at: "2026-11-14T10:05:00Z", not_retried: true } }];
    return items[0];
  });
  mount(true);
  expect(await screen.findByText(/Not checked: one more failed sign-in would lock the account/)).toBeInTheDocument();
  expect(screen.getByText(/This account is one short of its lockout threshold, so no password was sent/)).toBeInTheDocument();
  expect(screen.queryByText(/Not tried again until the credential changes/)).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "Check finance-desktop's credential now" }));
  await waitFor(() => expect(apiMock.checkPAMTargetHealth).toHaveBeenCalledWith("rdp", "finance-desktop", expect.any(String)));
  expect(await screen.findByText("Checked finance-desktop: Credential refused.")).toBeInTheDocument();
  expect(await screen.findByText(/Not tried again until the credential changes or someone checks it now/)).toBeInTheDocument();
});

it("offers no credential check to a reader", async () => {
  apiMock.pamTargets.mockResolvedValue({
    items: [
      {
        id: "finance-desktop",
        target_type: "rdp",
        provider_id: "corp-ad",
        allowed_roles: ["desktop/finance"],
        source: "tenant",
        enabled: true,
        health: { status: "healthy", attempts: 1, checked_at: "2026-11-14T10:00:00Z", not_retried: false },
      },
    ],
  });
  mount(false);
  expect(await screen.findByText(/Credential signs in/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /credential now/ })).not.toBeInTheDocument();
});

it("lets a registrar explicitly enable reviewed requests by signed-in people", async () => {
  const user = userEvent.setup();
  apiMock.pamTargets.mockResolvedValue({ items: [] });
  apiMock.registerPAMTarget.mockImplementation(async (input) => ({ ...input, enabled: true, source: "tenant" }));
  mount(true);
  await user.click(await screen.findByRole("button", { name: "Register target" }));
  const form = within(screen.getByRole("dialog", { name: "Register target" }));
  const personal = form.getByLabelText("Allow personal sessions");
  expect(personal).not.toBeChecked();
  await user.click(personal);
  await user.type(form.getByRole("textbox", { name: "Target ID" }), "reports");
  await user.type(form.getByRole("combobox", { name: "PostgreSQL provider ID" }), "reports-pg");
  await user.click(form.getByRole("button", { name: "Register target" }));
  await waitFor(() =>
    expect(apiMock.registerPAMTarget).toHaveBeenCalledWith(
      { id: "reports", target_type: "postgres", provider_id: "reports-pg", allowed_roles: ["readonly"], allow_personal_sessions: true },
      expect.any(String),
    ),
  );
});
