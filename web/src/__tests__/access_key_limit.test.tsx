import { expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { IntlProvider } from "@/i18n/I18nProvider";
import { AccessKeyLedger } from "@/components/AccessKeyLedger";
import type { APIToken } from "@/lib/api";

// An access key that is limited to one authority and one rule shows both, so a person who reads the
// list can tell it from a key that issues anywhere.
function token(overrides: Partial<APIToken>): APIToken {
  return {
    id: "6f1d2f5e-0c4a-4b43-8a7b-0f3d1c2b9a10",
    tenant_id: "tenant-a",
    subject: "cluster-issuer",
    minted_by: "alice",
    origin: "api",
    scopes: ["certs:issue"],
    ends_soon: false,
    created_at: "2026-12-01T10:00:00Z",
    ...overrides,
  } as APIToken;
}

function renderLedger(items: APIToken[]) {
  return render(
    <IntlProvider>
      <AccessKeyLedger page={{ items, next_cursor: "" }} renderRegion={(table) => table} canRevoke={false} onRefresh={() => {}} />
    </IntlProvider>,
  );
}

it("shows the authority and the rule that a limited access key issues under", () => {
  renderLedger([token({ authority_id: "ca-of-the-cluster", profile_name: "cluster-leaf" })]);
  expect(screen.getByText("Issues only from authority ca-of-the-cluster under the rule cluster-leaf")).toBeInTheDocument();
});

it("shows no limit for an access key without one", () => {
  renderLedger([token({})]);
  expect(screen.queryByText(/Issues only from authority/)).not.toBeInTheDocument();
});
