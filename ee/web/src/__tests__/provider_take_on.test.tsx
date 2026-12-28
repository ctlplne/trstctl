// SPDX-License-Identifier: LicenseRef-trstctl-EE

import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { IntlProvider } from "@/i18n/I18nProvider";
import { ProviderTakeOnPanel } from "../pages/provider/ProviderTakeOnPanel";
import { providerApi } from "../lib/providerApi";

const tenants = [
  {
    id: "alpha",
    slug: "alpha",
    name: "Alpha Dental",
    status: "active" as const,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
  },
];

// One page takes on a customer: it says what is done and what is missing, shows the record
// that proves a domain, and shows the administrator's link once.
describe("Take on a customer", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(providerApi, "customerNames").mockResolvedValue({
      fixed_names: [],
      requested: [],
      names: [
        {
          name: "alpha.example",
          state: "held",
          proven: false,
          proof_record: "_trstctl-domain.alpha.example",
          proof_value: "trstctl-domain=abc",
        },
      ],
    });
    vi.spyOn(providerApi, "customerSignIn").mockResolvedValue({
      fixed_mappings: [],
      tested: false,
      used: false,
      sign_in_path: "/s",
      test_path: "/t",
    });
    vi.spyOn(providerApi, "firstAdministrator").mockResolvedValue({
      has_administrator: false,
    });
    vi.spyOn(providerApi, "inviteAdministrator").mockResolvedValue({
      invitation_id: "i",
      username: "jane.doe",
      link: "https://trstctl.example/setup#invite=i",
      expires_at: "2026-12-31T00:00:00Z",
    });
  });

  it("shows each step's state and makes the administrator's link", async () => {
    const user = userEvent.setup();
    render(
      <IntlProvider initialLocale="en-US" initialTimeZone="UTC">
        <ProviderTakeOnPanel
          customers={tenants}
          canGrant={false}
          onChanged={vi.fn()}
          onAuthError={vi.fn()}
        />
      </IntlProvider>,
    );
    await user.click(
      screen.getByRole("button", { name: "Take on a customer" }),
    );
    await user.selectOptions(screen.getByLabelText("Customer"), "alpha");
    expect(
      await screen.findByText(
        /publish a TXT record _trstctl-domain\.alpha\.example/,
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { name: /5\. First administrator Missing/ }),
    ).toBeInTheDocument();
    await user.type(
      screen.getByLabelText("User name for the administrator"),
      "jane.doe",
    );
    await user.click(
      screen.getByRole("button", { name: "Make the one-time link" }),
    );
    expect(
      await screen.findByText(/It is shown once, works once/),
    ).toBeInTheDocument();
    expect(providerApi.inviteAdministrator).toHaveBeenCalledWith(
      "alpha",
      "jane.doe",
    );
  });
});
