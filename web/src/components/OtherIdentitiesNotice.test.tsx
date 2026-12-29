import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { OtherIdentitiesNotice } from "@/components/OtherIdentitiesNotice";
import { I18nProvider } from "@/i18n/I18nProvider";
import { api } from "@/lib/api";

function show(shown: number) {
  return render(
    <I18nProvider>
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter>
          <OtherIdentitiesNotice shown={shown} />
        </MemoryRouter>
      </QueryClientProvider>
    </I18nProvider>,
  );
}

describe("OtherIdentitiesNotice", () => {
  afterEach(() => vi.restoreAllMocks());

  it("links to the list of all identities when it holds more than the page", async () => {
    vi.spyOn(api, "nhiInventory").mockResolvedValue({ items_total: 20 } as Awaited<ReturnType<typeof api.nhiInventory>>);
    show(0);
    expect(await screen.findByRole("link", { name: "See all non-human identities" })).toHaveAttribute("href", "/identities/all");
    expect(screen.getByText(/20 identity records in all/)).toBeInTheDocument();
  });

  it("says nothing when the page already shows everything", async () => {
    const read = vi.spyOn(api, "nhiInventory").mockResolvedValue({ items_total: 2 } as Awaited<ReturnType<typeof api.nhiInventory>>);
    const view = show(2);
    await vi.waitFor(() => expect(read).toHaveBeenCalled());
    expect(view.container).toBeEmptyDOMElement();
  });
});
