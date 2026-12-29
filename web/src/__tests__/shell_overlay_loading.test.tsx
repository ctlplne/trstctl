import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { expect, it, vi } from "vitest";
import { AuthProvider } from "@/auth/AuthProvider";
import { AppShell } from "@/components/AppShell";
import { ThemeProvider } from "@/components/ThemeProvider";
import { AppQueryProvider } from "@/lib/query";

const delayed = vi.hoisted(() => {
  let release!: () => void;
  const pending = new Promise<void>((resolve) => {
    release = resolve;
  });
  return { pending, release, started: false, finished: false };
});
vi.mock("@/components/CommandPalette", async (original) => {
  delayed.started = true;
  await delayed.pending;
  const module = await original();
  delayed.finished = true;
  return module;
});
const delayedShortcuts = vi.hoisted(() => {
  let release!: () => void;
  const pending = new Promise<void>((resolve) => {
    release = resolve;
  });
  return { pending, release, started: false, finished: false };
});
vi.mock("@/components/ShortcutsHelp", async (original) => {
  delayedShortcuts.started = true;
  await delayedShortcuts.pending;
  const module = await original();
  delayedShortcuts.finished = true;
  return module;
});
const delayedKeys = vi.hoisted(() => {
  let release!: () => void;
  const pending = new Promise<void>((resolve) => {
    release = resolve;
  });
  return { pending, release, started: false, finished: false };
});
vi.mock("@/components/MyAccessKeysDialog", async () => {
  delayedKeys.started = true;
  await delayedKeys.pending;
  delayedKeys.finished = true;
  return {
    MyAccessKeysDialog: ({ onClose }: { onClose: () => void }) => (
      <div role="dialog" aria-label="My access keys">
        <button onClick={onClose}>Close</button>
      </div>
    ),
  };
});
vi.mock("@/lib/bootstrapApi", async (original) => {
  const module = await original<typeof import("@/lib/bootstrapApi")>();
  return {
    ...module,
    bootstrapApi: {
      ...module.bootstrapApi,
      me: vi.fn().mockResolvedValue({ subject: "overlay-test", tenant_id: "test-tenant", permissions: ["*"] }),
      authMethods: vi.fn().mockResolvedValue({ oidc: true, saml: false, ldap: false }),
      notifications: vi.fn().mockResolvedValue({ items: [] }),
    },
  };
});

it("does not fetch the palette before use or reopen it after Escape during its real module load", async () => {
  const user = userEvent.setup();
  render(
    <AppQueryProvider>
      <AuthProvider>
        <MemoryRouter>
          <AppShell />
        </MemoryRouter>
      </AuthProvider>
    </AppQueryProvider>,
  );
  const opener = (await screen.findAllByRole("button", { name: "Open task search" }))[0];
  expect(delayed.started).toBe(false);
  await user.click(opener);
  await waitFor(() => expect(delayed.started).toBe(true));
  expect(screen.queryByRole("dialog", { name: "What do you need?" })).not.toBeInTheDocument();
  fireEvent.keyDown(document, { key: "Escape" });
  await act(async () => {
    delayed.release();
  });
  await waitFor(() => expect(delayed.finished).toBe(true));
  expect(screen.queryByRole("dialog", { name: "What do you need?" })).not.toBeInTheDocument();
  expect(opener).toHaveFocus();
  await user.click(opener);
  const palette = await screen.findByRole("dialog", { name: "What do you need?" });
  expect(within(palette).getByRole("searchbox", { name: "Search or start a task" })).toHaveFocus();
  await user.keyboard("{Escape}");
  expect(screen.queryByRole("dialog", { name: "What do you need?" })).not.toBeInTheDocument();
  expect(opener).toHaveFocus();
});

it("cancels shortcuts while its module is loading and restores focus to the persistent account trigger", async () => {
  const user = userEvent.setup();
  render(
    <ThemeProvider>
      <AppQueryProvider>
        <AuthProvider>
          <MemoryRouter>
            <AppShell />
          </MemoryRouter>
        </AuthProvider>
      </AppQueryProvider>
    </ThemeProvider>,
  );
  const accountTrigger = await screen.findByRole("button", { name: "Account and preferences" });
  await user.click(accountTrigger);
  const opener = screen.getByRole("button", { name: "Open keyboard shortcuts" });
  expect(delayedShortcuts.started).toBe(false);
  await user.click(opener);
  await waitFor(() => expect(delayedShortcuts.started).toBe(true));
  expect(screen.getByRole("status")).toHaveTextContent("Loading");
  fireEvent.keyDown(document, { key: "Enter" });
  expect(screen.getByRole("status")).toHaveTextContent("Loading");
  fireEvent.keyDown(document, { key: "Escape" });
  await act(async () => {
    delayedShortcuts.release();
  });
  await waitFor(() => expect(delayedShortcuts.finished).toBe(true));
  expect(screen.queryByRole("dialog", { name: "Keyboard shortcuts" })).not.toBeInTheDocument();
  expect(accountTrigger).toHaveFocus();
});

it("opens a person's own access keys from the account menu, lets them cancel the load, and closes them", async () => {
  const user = userEvent.setup();
  render(
    <ThemeProvider>
      <AppQueryProvider>
        <AuthProvider>
          <MemoryRouter>
            <AppShell />
          </MemoryRouter>
        </AuthProvider>
      </AppQueryProvider>
    </ThemeProvider>,
  );
  const accountTrigger = await screen.findByRole("button", { name: "Account and preferences" });
  const open = async () => {
    await user.click(accountTrigger);
    await user.click(screen.getByRole("button", { name: "My access keys" }));
  };
  expect(delayedKeys.started).toBe(false);
  await open();
  await waitFor(() => expect(delayedKeys.started).toBe(true));
  expect(screen.getByRole("status")).toHaveTextContent("Loading");
  fireEvent.keyDown(document, { key: "Escape" });
  await act(async () => {
    delayedKeys.release();
  });
  await waitFor(() => expect(delayedKeys.finished).toBe(true));
  expect(screen.queryByRole("dialog", { name: "My access keys" })).not.toBeInTheDocument();
  await open();
  const dialog = await screen.findByRole("dialog", { name: "My access keys" });
  expect(screen.queryByRole("button", { name: "My access keys" })).not.toBeInTheDocument();
  await user.click(within(dialog).getByRole("button", { name: "Close" }));
  expect(screen.queryByRole("dialog", { name: "My access keys" })).not.toBeInTheDocument();
});

it("announces the page for a compromised CA by its own title", async () => {
  render(
    <ThemeProvider>
      <AppQueryProvider>
        <AuthProvider>
          <MemoryRouter initialEntries={["/ca-compromise"]}>
            <AppShell />
          </MemoryRouter>
        </AuthProvider>
      </AppQueryProvider>
    </ThemeProvider>,
  );
  await waitFor(() => expect(document.title).toBe("A compromised CA · trstctl"));
});
