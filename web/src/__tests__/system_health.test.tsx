import { describe, expect, it } from "vitest";
import { render, screen, within } from "@testing-library/react";
import { SystemChecksPanel, SystemExtensionList, SystemRegionPanel } from "@/components/SystemChecks";

const policy = { locale: "en-US", timeZone: "UTC" } as const;

describe("System health details", () => {
  it("shows each check with its state, since when, what stops and what to do", () => {
    render(
      <SystemChecksPanel
        formatPolicy={policy}
        dependencies={[
          { name: "db", ready: true, state: "ok", in_readiness: true, guide: "https://docs.trstctl.com/observability/#check-database" },
          { name: "organizations", ready: false, state: "degraded", in_readiness: true, since: "2026-12-28T10:00:00Z" },
        ]}
      />,
    );
    const items = within(screen.getByRole("region", { name: "Service readiness" })).getAllByRole("listitem");
    expect(items).toHaveLength(2);
    expect(items[0]).toHaveTextContent(/PostgreSQL database.*Ready.*Stops working if it fails: Everything.*What to do: Check that PostgreSQL runs/);
    expect(within(items[0]).getByRole("link", { name: "Read the guide for PostgreSQL database" })).toHaveAttribute(
      "href",
      "https://docs.trstctl.com/observability/#check-database",
    );
    expect(items[1]).toHaveTextContent(/Organizations.*Needs attention.*Since/);
  });

  it("shows how far behind the other region is and who is held back", () => {
    render(
      <SystemRegionPanel
        ownOnly={false}
        formatPolicy={policy}
        peers={[
          {
            id: "west",
            reachable: true,
            behind_records: 1200,
            behind_seconds: 300,
            problem: "Record 4 could not be imported.",
            held: [{ tenant_id: "org-b", reason: "Its records are sealed.", from_record: 4 }],
          },
        ]}
      />,
    );
    const region = screen.getByRole("region", { name: "The other region" });
    expect(region).toHaveTextContent("1,200 records, waiting for 5 minutes");
    expect(region).toHaveTextContent("Nothing imported yet");
    expect(region).toHaveTextContent("Record 4 could not be imported.");
    expect(region).toHaveTextContent("org-bIts records are sealed.");
  });

  it("lists an admitted module with its version, digest, publisher and rights", () => {
    render(
      <SystemExtensionList
        extensions={[{ name: "appliance", kind: "connector", version: "1.2.0", digest: "sha256:aa", publisher: "sha256:bb", rights: ["net.dial"] }]}
      />,
    );
    const item = screen.getByRole("listitem");
    for (const text of ["appliance · Connector", "1.2.0", "sha256:aa", "sha256:bb", "net.dial"]) expect(item).toHaveTextContent(text);
  });
});
