import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { AppQueryProvider } from "@/lib/query";
import type { UpgradePreflight } from "@/lib/api";
import { UpgradePreflightPanel } from "@/components/UpgradePreflightPanel";

const { read } = vi.hoisted(() => ({ read: vi.fn() }));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, upgradePreflight: read } };
});

const verdict = (): UpgradePreflight => ({
  format: "trstctl.upgrade-preflight.v1",
  generated_at: "2026-11-12T06:00:00Z",
  ready: false,
  schema_version: 446,
  binary_version: 448,
  pending: [
    { version: 447, name: "0447_secret_scoped_sync_approved_mode.sql", destructive: false, transactional: true },
    { version: 448, name: "0448_drop_retired_snapshots.sql", destructive: true, transactional: false },
  ],
  checksum_mismatches: [],
  newer_than_binary: [],
  invalid_indexes: [],
  lock_held: false,
  backup: { configured: true, verified: true, taken_at: "2026-11-10T06:00:00Z", fresh: false },
  blockers: [{ code: "backup_required", detail: "no verified backup from the last 26 hours is visible to restore" }],
  warnings: [{ code: "outside_transaction", detail: "0448_drop_retired_snapshots.sql runs outside a transaction" }],
  rollback: { method: "restore_backup", detail: "destructive: 0448_drop_retired_snapshots.sql." },
});

function show() {
  return render(
    <AppQueryProvider>
      <UpgradePreflightPanel />
    </AppQueryProvider>,
  );
}

describe("upgrade readiness (A246-L1)", () => {
  afterEach(() => {
    cleanup();
    read.mockReset();
  });

  it("offers a copyable stopped-site procedure only for standalone storage", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    const original = Object.getOwnPropertyDescriptor(navigator, "clipboard");
    Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText } });
    try {
      read.mockResolvedValue({ ...verdict(), recovery_mode: "standalone" });
      show();
      expect(await screen.findByText("Standalone installation")).toBeInTheDocument();
      expect(screen.getByText("Not ready")).toBeInTheDocument();
      expect(screen.getByText("backup_required")).toBeInTheDocument();
      expect(screen.getByText(/Stop the service/)).toBeInTheDocument();
      expect(document.body.textContent).not.toContain("--upgrade-preflight");
      const script = screen.getByText(/standalone backup --home/).textContent!;
      expect(script).toContain("umask 077");
      expect(script).toContain("mktemp -d");
      expect(script).toContain("TRSTCTL_INSTALL_DIR");
      expect(script).toContain('openssl rand -out "$key" 32');
      expect(script).toContain('standalone verify --archive "$archive" --key-file "$key"');
      expect(script).toContain('standalone preflight --archive "$archive" --key-file "$key"');
      expect(script).not.toContain("standalone restore");
      fireEvent.click(screen.getByRole("button", { name: /copy/i }));
      expect(await screen.findByText("Copied")).toBeInTheDocument();
      expect(writeText).toHaveBeenCalledWith(script);
    } finally {
      if (original) Object.defineProperty(navigator, "clipboard", original);
      else Reflect.deleteProperty(navigator, "clipboard");
    }
  });

  it("keeps the target binary pipeline command available for external storage", async () => {
    read.mockResolvedValue({ ...verdict(), recovery_mode: "external" });
    show();
    expect(await screen.findByText(/trstctl --upgrade-preflight --upgrade-preflight-format json/)).toBeInTheDocument();
    expect(document.body.textContent).not.toContain("standalone backup");
  });

  it.each(["custom", undefined, "future"])("withholds storage commands for %s", async (mode) => {
    read.mockResolvedValue({ ...verdict(), recovery_mode: mode });
    show();
    expect(await screen.findByText("Not ready")).toBeInTheDocument();
    expect(screen.getByText(/recovery plan/i)).toBeInTheDocument();
    expect(document.body.textContent).not.toContain("--upgrade-preflight");
    expect(document.body.textContent).not.toContain("standalone backup");
    expect(screen.queryByRole("button", { name: /copy/i })).not.toBeInTheDocument();
  });

  it("shows what an upgrade would apply, what stops it and how it is rolled back", async () => {
    read.mockResolvedValue(verdict());
    show();
    expect(await screen.findByText("Not ready")).toBeInTheDocument();
    expect(screen.getByText("Schema 446, this build 448, 2 migration(s) to apply")).toBeInTheDocument();
    expect(screen.getByText("0448_drop_retired_snapshots.sql")).toBeInTheDocument();
    expect(screen.getByText("destructive")).toBeInTheDocument();
    expect(screen.getByText("outside a transaction")).toBeInTheDocument();
    expect(screen.getByText("backup_required")).toBeInTheDocument();
    expect(screen.getByText("Rolled back by restoring a backup.")).toBeInTheDocument();
    expect(screen.getByText("No verified backup from the last 26 hours is visible here.")).toBeInTheDocument();
  });

  it("says a database at this build's version is ready with nothing to apply", async () => {
    read.mockResolvedValue({
      ...verdict(),
      ready: true,
      schema_version: 448,
      pending: [],
      blockers: [],
      warnings: [],
      backup: { configured: true, verified: true, taken_at: "2026-11-12T05:00:00Z", fresh: true },
      rollback: { method: "none", detail: "this binary applies no migrations: rolling back is running the previous binary" },
    });
    show();
    expect(await screen.findByText("Ready")).toBeInTheDocument();
    expect(screen.getByText("Schema 448, this build 448, 0 migration(s) to apply")).toBeInTheDocument();
    expect(screen.getByText("Nothing to apply.")).toBeInTheDocument();
    expect(screen.getByText("Latest verified backup: 2026-11-12T05:00:00Z.")).toBeInTheDocument();
    expect(screen.queryByText("What stops it")).not.toBeInTheDocument();
  });
});
