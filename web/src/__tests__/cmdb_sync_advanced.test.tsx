// SPDX-License-Identifier: BUSL-1.1

import { beforeEach, expect, it, vi } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { RbacProvider } from "@/components/rbac";
import { CmdbSync } from "@/pages/CmdbSync";
import { cmdbSyncApi } from "@/lib/cmdbSyncApi";

vi.mock("@/lib/cmdbSyncApi", () => ({
  cmdbSyncApi: {
    ownerChoices: vi.fn(),
    list: vi.fn(),
    create: vi.fn(),
    update: vi.fn(),
    get: vi.fn(),
    items: vi.fn(),
    preview: vi.fn(),
    enable: vi.fn(),
    disable: vi.fn(),
    remove: vi.fn(),
    credential: vi.fn(),
    sync: vi.fn(),
    decide: vi.fn(),
  },
}));
const api = vi.mocked(cmdbSyncApi);
const draft = {
  id: "11111111-1111-4111-8111-111111111111",
  state: "off" as const,
  previewed: false,
  counts: {},
  waiting: 0,
  settings: {
    name: "Synthetic CMDB",
    url: "https://example.service-now.com",
    username: "integration",
    auth: "basic" as const,
    api: "cmdb_instance" as const,
    class: "cmdb_ci_certificate",
    source: "trstctl",
    mode: "update" as const,
  },
};
const page = () =>
  render(
    <MemoryRouter>
      <RbacProvider permissions={["*"]}>
        <CmdbSync />
      </RbacProvider>
    </MemoryRouter>,
  );
beforeEach(() => {
  vi.resetAllMocks();
  api.ownerChoices.mockResolvedValue({ items: [] });
});

it("lets an operator choose the supported authentication and write API in the console", async () => {
  api.list.mockResolvedValue({ items: [] });
  page();
  expect(await screen.findByRole("combobox", { name: "Authentication method" })).toBeVisible();
  const user = userEvent.setup();
  await user.type(screen.getByLabelText("Name"), "API-key destination");
  await user.type(screen.getByLabelText("Instance address"), "https://example.service-now.com");
  await user.selectOptions(screen.getByRole("combobox", { name: "Authentication method" }), "api_key");
  await user.type(await screen.findByLabelText("API key"), "synthetic-client-material");
  await user.click(screen.getByRole("button", { name: "Next" }));
  expect(await screen.findByRole("combobox", { name: "Write API" })).toBeVisible();
  await user.selectOptions(screen.getByRole("combobox", { name: "Write API" }), "table");
  await user.clear(screen.getByLabelText("Certificate table or class"));
  await user.type(screen.getByLabelText("Certificate table or class"), "u_certificates");
  await user.type(screen.getByLabelText(/Columns that are yours/), "name,state");
  await user.click(screen.getByRole("button", { name: "Next" }));
  expect(await screen.findByRole("button", { name: "Add" })).toBeVisible();
  expect(screen.queryByText("synthetic-client-material")).toBeNull();
  expect(api.create).not.toHaveBeenCalled();
  api.create.mockResolvedValue({ ...draft, id: "new" });
  await user.click(screen.getByRole("button", { name: "Add" }));
  expect(api.create).toHaveBeenCalledOnce();
  expect(api.create.mock.calls[0][0]).toMatchObject({ auth: "api_key", api: "table", class: "u_certificates" });
  expect(api.create.mock.calls[0][0].fields?.filter((field) => field.ownership === "customer").map((field) => field.column)).toEqual(["name", "state"]);
  expect(api.enable).not.toHaveBeenCalled();
});

it("lets an operator edit a stopped destination before getting fresh approval", async () => {
  api.list.mockResolvedValue({ items: [draft] });
  page();
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "Edit settings" }));
  expect(await within(screen.getByRole("form", { name: "Edit settings" })).findByLabelText("Name")).toHaveValue(draft.settings.name);
  expect(api.update).not.toHaveBeenCalled();
  expect(api.enable).not.toHaveBeenCalled();
});

it("preserves a complete custom mapping, scope and limits while editing without resending the credential", async () => {
  const settings = {
    ...draft.settings,
    auth: "bearer" as const,
    api: "table" as const,
    class: "u_certificates",
    username: "",
    scope: {
      include_imported: true,
      owner_ids: ["22222222-2222-4222-8222-222222222222"],
      issuer_contains: "Synthetic issuer",
      name_suffixes: ["example.test"],
    },
    fields: [
      { column: "u_fingerprint", value: "fingerprint", ownership: "trstctl" as const },
      { column: "name", ownership: "customer" as const },
      { column: "comments", ownership: "nobody" as const },
    ],
    check_minutes: 9,
    max_writes_per_minute: 17,
  };
  api.list.mockResolvedValue({ items: [{ ...draft, settings }] });
  api.update.mockResolvedValue({ ...draft, settings: { ...settings, name: "Edited destination" } });
  page();
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "Edit settings" }));
  const form = within(screen.getByRole("form", { name: "Edit settings" }));
  await user.clear(form.getByLabelText("Name"));
  await user.type(form.getByLabelText("Name"), "Edited destination");
  await user.click(form.getByRole("button", { name: "Next" }));
  expect(JSON.parse(((await form.findByLabelText("Custom field mapping, JSON (optional)")) as HTMLTextAreaElement).value)).toEqual(settings.fields);
  await user.click(form.getByRole("button", { name: "Next" }));
  await user.click(await form.findByRole("button", { name: "Save settings" }));
  expect(api.update).toHaveBeenCalledOnce();
  expect(api.update.mock.calls[0][0]).toBe(draft.id);
  expect(api.update.mock.calls[0][1]).toMatchObject({ ...settings, name: "Edited destination" });
  expect(api.update.mock.calls[0][1]).not.toHaveProperty("credential");
  expect(api.enable).not.toHaveBeenCalled();
});

it("requires the credential again for a changed address before advancing", async () => {
  api.list.mockResolvedValue({ items: [draft] });
  page();
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "Edit settings" }));
  const form = within(screen.getByRole("form", { name: "Edit settings" }));
  await user.clear(form.getByLabelText("Instance address"));
  await user.type(form.getByLabelText("Instance address"), "https://new-instance.service-now.com");
  await user.click(form.getByRole("button", { name: "Next" }));
  expect(await form.findByText("Give the credential for this destination and sign-in before continuing.")).toBeVisible();
  expect(api.update).not.toHaveBeenCalled();
});

it("keeps active destinations out of the editor", async () => {
  const enabled = { ...draft, state: "enabled" as const };
  api.list.mockResolvedValue({ items: [enabled] });
  api.get.mockResolvedValue(enabled);
  page();
  await screen.findByRole("heading", { name: draft.settings.name });
  expect(screen.queryByRole("button", { name: "Edit settings" })).toBeNull();
});

it.each([
  {
    name: "spaces, quotes, backslashes and a colon",
    credential: '  fixture "quoted" \\ path: only  ',
  },
  {
    name: "Unicode, a combining sequence and an astral character",
    credential: "  fixturé e\u0301 🔐 only  ",
  },
])("carries a password containing $name exactly through review and save", async ({ credential }) => {
  api.list.mockResolvedValue({ items: [] });
  api.create.mockResolvedValue({ ...draft, id: "new" });
  page();
  const user = userEvent.setup();
  await screen.findByRole("combobox", { name: "Authentication method" });
  await user.type(screen.getByLabelText("Name"), "Exact text fixture");
  await user.type(screen.getByLabelText("Instance address"), "https://example.service-now.com");
  await user.type(screen.getByLabelText("Integration user"), "integration");
  fireEvent.change(screen.getByLabelText("Password of the integration user"), { target: { value: credential } });
  expect(screen.getByLabelText("Password of the integration user")).toHaveValue(credential);
  await user.click(screen.getByRole("button", { name: "Next" }));
  await screen.findByRole("combobox", { name: "Write API" });
  await user.click(screen.getByRole("button", { name: "Next" }));
  await screen.findByRole("button", { name: "Add" });
  // Review omits the secret, including its value attribute and any normalization.
  expect(screen.queryByLabelText("Password of the integration user")).toBeNull();
  expect(document.body.innerHTML).not.toContain(credential);
  expect(api.create).not.toHaveBeenCalled();
  expect(api.update).not.toHaveBeenCalled();
  expect(api.enable).not.toHaveBeenCalled();
  await user.click(screen.getByRole("button", { name: "Add" }));
  expect(api.create).toHaveBeenCalledOnce();
  expect(api.create.mock.calls[0][0].credential).toBe(credential);
  expect(JSON.parse(JSON.stringify(api.create.mock.calls[0][0])).credential).toBe(credential);
  expect(api.enable).not.toHaveBeenCalled();
  expect(api.sync).not.toHaveBeenCalled();
});

it.each([
  { name: "NUL", character: "\u0000" },
  { name: "tab", character: "\t" },
  { name: "DEL", character: "\u007f" },
  { name: "C1 control", character: "\u0085" },
  { name: "unpaired high surrogate", character: "\ud800" },
  { name: "unpaired low surrogate", character: "\udfff" },
])("refuses a password containing $name before review or mutation", async ({ character }) => {
  api.list.mockResolvedValue({ items: [] });
  page();
  const user = userEvent.setup();
  await screen.findByRole("combobox", { name: "Authentication method" });
  await user.type(screen.getByLabelText("Name"), "Rejected text fixture");
  await user.type(screen.getByLabelText("Instance address"), "https://example.service-now.com");
  await user.type(screen.getByLabelText("Integration user"), "integration");
  const credential = `fixture${character}only`;
  fireEvent.change(screen.getByLabelText("Password of the integration user"), { target: { value: credential } });
  expect(screen.getByLabelText("Password of the integration user")).toHaveValue(credential);
  await user.click(screen.getByRole("button", { name: "Next" }));
  expect(await screen.findByText("Use valid Unicode text without control characters or unpaired surrogates.")).toBeVisible();
  expect(screen.queryByRole("combobox", { name: "Write API" })).toBeNull();
  expect(api.create).not.toHaveBeenCalled();
  expect(api.update).not.toHaveBeenCalled();
  expect(api.enable).not.toHaveBeenCalled();
  expect(api.sync).not.toHaveBeenCalled();
});

it.each(
  [
    { name: "LF", character: "\n" },
    { name: "CR", character: "\r" },
    { name: "CRLF", character: "\r\n" },
  ].flatMap((fixture) => [
    { ...fixture, method: "paste" },
    { ...fixture, method: "drop" },
  ]),
)("blocks a $name $method before native sanitization and requires deliberate correction", async ({ character, method }) => {
  api.list.mockResolvedValue({ items: [] });
  page();
  const user = userEvent.setup();
  await screen.findByRole("combobox", { name: "Authentication method" });
  await user.type(screen.getByLabelText("Name"), "Insertion refusal fixture");
  await user.type(screen.getByLabelText("Instance address"), "https://example.service-now.com");
  await user.type(screen.getByLabelText("Integration user"), "integration");
  const field = screen.getByLabelText("Password of the integration user");
  await user.type(field, "retained-fixture");
  if (method === "paste") await user.paste(`fixture${character}only`);
  else expect(fireEvent.drop(field, { dataTransfer: { getData: () => `fixture${character}only` } })).toBe(false);
  expect(field).toHaveValue("retained-fixture");
  const error = "Use valid Unicode text without control characters or unpaired surrogates.";
  expect(await screen.findByText(error)).toBeVisible();
  await user.click(screen.getByRole("button", { name: "Next" }));
  expect(screen.queryByRole("combobox", { name: "Write API" })).toBeNull();
  expect(screen.getByText(error)).toBeVisible();
  expect(api.create).not.toHaveBeenCalled();
  expect(api.update).not.toHaveBeenCalled();
  expect(api.enable).not.toHaveBeenCalled();
  expect(api.sync).not.toHaveBeenCalled();
  await user.clear(field);
  await user.type(field, "corrected-fixture");
  await user.click(screen.getByRole("button", { name: "Next" }));
  expect(await screen.findByRole("combobox", { name: "Write API" })).toBeVisible();
  expect(screen.queryByText(error)).toBeNull();
  expect(api.create).not.toHaveBeenCalled();
  expect(api.update).not.toHaveBeenCalled();
  expect(api.enable).not.toHaveBeenCalled();
  expect(api.sync).not.toHaveBeenCalled();
});

const credentialError = "Use valid Unicode text without control characters or unpaired surrogates.";
const replacementField = () => screen.getByLabelText(/New (password|credential) for Synthetic CMDB/);
const replacementSave = () => screen.getByRole("button", { name: /Save (password|credential)/ });

it.each(["off", "enabled"] as const)("validates rotation text and preserves a corrected complex password on a %s instance", async (state) => {
  const current = { ...draft, state };
  api.list.mockResolvedValue({ items: [current] });
  api.get.mockResolvedValue(current);
  api.credential.mockResolvedValue(current);
  page();
  const user = userEvent.setup();
  await screen.findByRole("heading", { name: draft.settings.name });
  const field = replacementField();
  for (const character of ["\u0000", "\t", "\u007f", "\u0085", "\ud800", "\udfff"]) {
    fireEvent.change(field, { target: { value: `fixture${character}only` } });
    await user.click(replacementSave());
    expect(await screen.findByText(credentialError)).toBeVisible();
    expect(api.credential).not.toHaveBeenCalled();
  }
  const credential = '  fixturé e\u0301 🔐 "quoted" \\ path: only  ';
  fireEvent.change(field, { target: { value: credential } });
  await user.click(replacementSave());
  expect(api.credential).toHaveBeenCalledOnce();
  expect(api.credential).toHaveBeenCalledWith(draft.id, credential);
  expect(field).toHaveValue("");
  expect(api.enable).not.toHaveBeenCalled();
  expect(api.sync).not.toHaveBeenCalled();
  expect(api.update).not.toHaveBeenCalled();
});

it.each(["off", "enabled"] as const)("blocks sanitized rotation insertion and old-value reuse on a %s instance", async (state) => {
  const current = { ...draft, state };
  api.list.mockResolvedValue({ items: [current] });
  api.get.mockResolvedValue(current);
  api.credential.mockResolvedValue(current);
  page();
  const user = userEvent.setup();
  await screen.findByRole("heading", { name: draft.settings.name });
  const field = replacementField();
  for (const character of ["\n", "\r", "\r\n"]) {
    for (const method of ["paste", "drop"]) {
      fireEvent.change(field, { target: { value: "retained-fixture" } });
      if (method === "paste") {
        await user.click(field);
        await user.paste(`fixture${character}only`);
      } else expect(fireEvent.drop(field, { dataTransfer: { getData: () => `fixture${character}only` } })).toBe(false);
      expect(field).toHaveValue("retained-fixture");
      expect(await screen.findByText(credentialError)).toBeVisible();
      await user.click(replacementSave());
      expect(screen.getByText(credentialError)).toBeVisible();
      expect(api.credential).not.toHaveBeenCalled();
      fireEvent.change(field, { target: { value: "corrected-fixture" } });
      expect(screen.queryByText(credentialError)).toBeNull();
    }
  }
  await user.click(replacementSave());
  expect(api.credential).toHaveBeenCalledOnce();
  expect(api.credential).toHaveBeenCalledWith(draft.id, "corrected-fixture");
  expect(api.enable).not.toHaveBeenCalled();
  expect(api.sync).not.toHaveBeenCalled();
  expect(api.update).not.toHaveBeenCalled();
});

it.each(["api_key", "bearer"] as const)("carries an issued %s token exactly in the active-instance rotation input", async (auth) => {
  const current = { ...draft, state: "enabled" as const, settings: { ...draft.settings, auth } };
  api.list.mockResolvedValue({ items: [current] });
  api.get.mockResolvedValue(current);
  api.credential.mockResolvedValue(current);
  page();
  const user = userEvent.setup();
  await screen.findByRole("heading", { name: draft.settings.name });
  const credential = "synthetic.issued-token_fixture~only+/=";
  fireEvent.change(replacementField(), { target: { value: credential } });
  await user.click(replacementSave());
  expect(api.credential).toHaveBeenCalledOnce();
  expect(api.credential).toHaveBeenCalledWith(draft.id, credential);
  expect(api.enable).not.toHaveBeenCalled();
  expect(api.sync).not.toHaveBeenCalled();
});
