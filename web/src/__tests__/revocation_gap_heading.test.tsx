import { expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { RevocationGapNotice } from "@/components/RevocationGapNotice";
import { IntlProvider } from "@/i18n/I18nProvider";
import { AppQueryProvider } from "@/lib/query";

vi.mock("@/auth/AuthProvider", () => ({ useAuth: () => ({ user: { subject: "a", tenant_id: "t", permissions: [] } }) }));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return {
    ...actual,
    api: {
      ...actual.api,
      revocationNotices: () => Promise.resolve({ notices: ["Set the address."] }),
      certificateHealth: () => Promise.resolve({ summary: { total: 0 } }),
    },
  };
});

it("does not say that certificates cannot be checked where there are none", async () => {
  render(
    <AppQueryProvider>
      <IntlProvider>
        <RevocationGapNotice />
      </IntlProvider>
    </AppQueryProvider>,
  );
  expect(await screen.findByText("Set a revocation address before you issue certificates")).toBeInTheDocument();
  expect(screen.queryByText("Some certificates cannot be checked for revocation")).not.toBeInTheDocument();
});
