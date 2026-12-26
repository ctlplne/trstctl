import { beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, renderHook, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { Certificates } from "@/pages/Certificates";
import { ToastProvider } from "@/components/ToastProvider";
import { QueryClientProvider } from "@tanstack/react-query";
import { createAppQueryClient } from "@/lib/query";
import { useCertificateInventory } from "@/pages/certificates/useCertificateInventory";
import type { CertificatePage } from "@/lib/api";

const { apiMock, account } = vi.hoisted(() => ({
  account: { tenant_id: "tenant-a", subject: "operator", permissions: ["owners:write", "owners:read", "certs:read"] },
  apiMock: { certificatePage: vi.fn(), getCertificate: vi.fn(), owners: vi.fn(), identities: vi.fn(), assignOwnership: vi.fn() },
}));
vi.mock("@/lib/api", async (original) => ({ ...(await original<typeof import("@/lib/api")>()), api: apiMock }));
vi.mock("@/auth/AuthProvider", () => ({
  useAuth: () => ({ user: account }),
}));
function page(name: string, next?: string): CertificatePage {
  return { items: [{ id: name, subject: `CN=${name}`, fingerprint: name, serial: name, status: "active" }], next_cursor: next } as CertificatePage;
}
function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}
function workspace() {
  return (
    <MemoryRouter>
      <ToastProvider>
        <Certificates />
      </ToastProvider>
    </MemoryRouter>
  );
}
const mount = () => render(workspace());
const search = () => screen.getByRole("searchbox", { name: /Search/ });
describe("certificate inventory server search", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    account.tenant_id = "tenant-a";
    account.subject = "operator";
    account.permissions = ["owners:write", "owners:read", "certs:read"];
    localStorage.clear();
    apiMock.owners.mockResolvedValue([]);
    apiMock.identities.mockResolvedValue([]);
  });
  it.each([
    ["expired", "Expired"],
    ["not_yet_valid", "Not yet valid"],
  ])("keeps %s visible in both inventory and detail", async (status, label) => {
    const certificate = { ...page("service.example.test").items[0], status, lifecycle_status: "active" };
    apiMock.certificatePage.mockResolvedValue({ items: [certificate] });
    apiMock.getCertificate.mockResolvedValue(certificate);
    mount();
    const row = await screen.findByRole("row", { name: /service.example.test/ });
    expect(within(row).getByText(label)).toBeVisible();
    fireEvent.click(within(row).getByRole("button", { name: /review/i }));
    const detail = await screen.findByRole("dialog");
    expect(await within(detail).findByText(label)).toBeVisible();
  });

  it("assigns the checked certificates to an existing owner in one attributed request", async () => {
    apiMock.certificatePage.mockResolvedValue({ items: [...page("one").items, ...page("two").items] });
    apiMock.owners.mockResolvedValue([{ id: "payments", name: "Payments", kind: "team" }]);
    // The first request after the owner is chosen is the review of what moves along; the next is the assignment.
    apiMock.assignOwnership
      .mockResolvedValueOnce({ owner_id: "payments", assigned: ["certificate/one", "certificate/two"], also_assigned: [], preview: true })
      .mockRejectedValueOnce(new Error("Receipt unavailable"))
      .mockResolvedValue({ owner_id: "payments", assigned: ["certificate/one", "certificate/two"] });
    mount();
    fireEvent.click(await screen.findByRole("checkbox", { name: "Select CN=one" }));
    fireEvent.click(screen.getByRole("checkbox", { name: "Select CN=two" }));
    fireEvent.click(screen.getByRole("button", { name: /Assign owner/i }));
    const form = within(screen.getByRole("dialog"));
    fireEvent.change(form.getByRole("combobox"), { target: { value: "payments" } });
    fireEvent.change(form.getByRole("textbox"), { target: { value: "Payments owns these listeners" } });
    fireEvent.click(form.getByRole("button", { name: /^Assign owner$/i }));
    await form.findByText("Receipt unavailable");
    const firstKey = apiMock.assignOwnership.mock.calls[1][1];
    expect(firstKey).toEqual(expect.any(String));
    fireEvent.click(form.getByRole("button", { name: /^Assign owner$/i }));
    await waitFor(() =>
      expect(apiMock.assignOwnership).toHaveBeenCalledWith(
        { owner_id: "payments", inventory_ids: ["certificate/one", "certificate/two"], reason: "Payments owns these listeners" },
        firstKey,
        { tenant_id: "tenant-a", subject: "operator" },
      ),
    );
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });
  it.each(["tenant", "subject", "permission"])("discards the reviewed selection on a %s change", async (change) => {
    apiMock.certificatePage.mockResolvedValue(page("one"));
    apiMock.owners.mockResolvedValue([{ id: "prior", name: "Prior owner", kind: "team" }]);
    const view = mount();
    fireEvent.click(await screen.findByRole("checkbox", { name: "Select CN=one" }));
    fireEvent.click(screen.getByRole("button", { name: /Assign owner/i }));
    expect(await within(screen.getByRole("dialog")).findByText(/Prior owner/)).toBeInTheDocument();
    if (change === "tenant") account.tenant_id = "tenant-b";
    if (change === "subject") account.subject = "another";
    if (change === "permission") account.permissions = ["certs:read"];
    apiMock.owners.mockResolvedValue([]);
    view.rerender(workspace());
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(await screen.findByRole("checkbox", { name: "Select CN=one" })).not.toBeChecked();
    expect(apiMock.assignOwnership).not.toHaveBeenCalled();
  });
  it("says how many certificates the server holds when only a page is loaded", async () => {
    apiMock.certificatePage.mockResolvedValue({ ...page("first-page-only", "next-page"), total: 24 });
    mount();
    await screen.findByText("first-page-only");
    expect(screen.getByText("1 of 24 certificates loaded")).toBeInTheDocument();
  });
  it("finds a certificate outside the loaded page and keeps search usable for no matches", async () => {
    apiMock.certificatePage.mockImplementation(({ query }: { query?: string }) =>
      Promise.resolve(query === "known-serial" ? page("known-serial") : query ? { items: [] } : page("first-page-only", "unrelated-next")),
    );
    mount();
    await screen.findByText("first-page-only");
    fireEvent.change(search(), { target: { value: "known-serial" } });
    expect(await screen.findByText("known-serial")).toBeInTheDocument();
    expect(apiMock.certificatePage).toHaveBeenCalledWith(expect.objectContaining({ query: "known-serial", cursor: undefined }));
    expect(screen.queryByText("first-page-only")).not.toBeInTheDocument();
    fireEvent.change(search(), { target: { value: "does-not-exist" } });
    expect(await screen.findByText("No certificates match your search.")).toBeInTheDocument();
    expect(search()).toHaveValue("does-not-exist");
    fireEvent.change(search(), { target: { value: "" } });
    expect(await screen.findByText("first-page-only")).toBeInTheDocument();
  });
  it("sorts the whole server result, discards stale continuations and keeps the picker independent", async () => {
    const stale = deferred<CertificatePage>();
    apiMock.certificatePage.mockImplementation(({ cursor, order }: { cursor?: string; order?: string }) => {
      if (cursor === "default-next") return stale.promise;
      if (cursor === "expires-next" && order === "expires_desc") return Promise.resolve(page("last"));
      if (order === "expires_desc") return Promise.resolve(page("soon", "expires-next"));
      if (order === "expires_asc") return Promise.resolve(page("initial", "default-next"));
      return Promise.resolve(page(String(order)));
    });
    mount();
    fireEvent.click(await screen.findByRole("checkbox", { name: "Select CN=initial" }));
    fireEvent.click(screen.getByRole("button", { name: "Load next page" }));
    await waitFor(() => expect(apiMock.certificatePage).toHaveBeenCalledWith(expect.objectContaining({ cursor: "default-next" })));
    // The list starts sorted by expiry, soonest first, and says so in its header.
    expect(screen.getByRole("columnheader", { name: "Expires" })).toHaveAttribute("aria-sort", "ascending");
    fireEvent.click(screen.getByRole("button", { name: "Expires" }));
    await screen.findByText("soon");
    expect(screen.getByRole("columnheader", { name: "Expires" })).toHaveAttribute("aria-sort", "descending");
    await act(async () => stale.resolve(page("obsolete")));
    expect(screen.queryByText("obsolete")).not.toBeInTheDocument();
    expect(apiMock.certificatePage).toHaveBeenLastCalledWith(expect.objectContaining({ cursor: undefined, order: "expires_desc" }));
    fireEvent.click(screen.getByRole("button", { name: "Load next page" }));
    await screen.findByText("last");
    expect(screen.getByText("soon")).toBeVisible();
    for (const [header, direction, order] of [
      ["Subject", "ascending", "subject_asc"],
      ["Subject", "descending", "subject_desc"],
    ]) {
      fireEvent.click(screen.getByRole("button", { name: header }));
      await screen.findByText(order);
      expect(apiMock.certificatePage).toHaveBeenLastCalledWith(expect.objectContaining({ cursor: undefined, order }));
      expect(screen.getByRole("columnheader", { name: header })).toHaveAttribute("aria-sort", direction);
      expect(screen.queryByText("last")).not.toBeInTheDocument();
    }
    fireEvent.click(screen.getByRole("tab", { name: "Revocation & CT" }));
    const picker = await screen.findByRole("combobox", { name: "Managed certificate" });
    // The picker reads active certificates by name, so the server answers in that order.
    expect(await within(picker).findByRole("option", { name: /CN=subject_asc/ })).toHaveValue("certificate:subject_asc");
    fireEvent.click(screen.getByRole("tab", { name: "Inventory" }));
    expect(await screen.findByText("subject_desc")).toBeVisible();
    expect(screen.getByRole("columnheader", { name: "Subject" })).toHaveAttribute("aria-sort", "descending");
  });

  it("does not append an old page into a newer query and resets the cursor", async () => {
    const oldPage = deferred<CertificatePage>();
    apiMock.certificatePage.mockImplementation(({ query, cursor }: { query?: string; cursor?: string }) =>
      cursor ? oldPage.promise : Promise.resolve(query ? page("second-search") : page("first-search", "first-cursor")),
    );
    mount();
    await screen.findByText("first-search");
    fireEvent.click(screen.getByRole("button", { name: "Load next page" }));
    await waitFor(() => expect(apiMock.certificatePage).toHaveBeenCalledWith(expect.objectContaining({ cursor: "first-cursor" })));
    fireEvent.change(search(), { target: { value: "second-search" } });
    expect(await screen.findByText("second-search")).toBeInTheDocument();
    await act(async () => oldPage.resolve(page("late-old-result")));
    expect(screen.queryByText("late-old-result")).not.toBeInTheDocument();
    expect(screen.queryByText("first-search")).not.toBeInTheDocument();
    expect(apiMock.certificatePage).toHaveBeenLastCalledWith(expect.objectContaining({ query: "second-search", cursor: undefined }));
  });
  it("does not replace a newer search with a late first-page response", async () => {
    const oldSearch = deferred<CertificatePage>();
    apiMock.certificatePage.mockImplementation(({ query }: { query?: string }) =>
      query === "slow-search" ? oldSearch.promise : Promise.resolve(query ? page("fast-search") : page("initial")),
    );
    mount();
    await screen.findByText("initial");
    fireEvent.change(search(), { target: { value: "slow-search" } });
    await waitFor(() => expect(apiMock.certificatePage).toHaveBeenCalledWith(expect.objectContaining({ query: "slow-search" })));
    // The same searchbox must stay mounted and editable while the request runs.
    fireEvent.change(search(), { target: { value: "fast-search" } });
    expect(await screen.findByText("fast-search")).toBeInTheDocument();
    await act(async () => oldSearch.resolve(page("slow-search")));
    expect(screen.queryByText("slow-search")).not.toBeInTheDocument();
    expect(within(screen.getByLabelText("Inventoried certificates")).getByRole("searchbox", { name: /Search/ })).toHaveValue("fast-search");
  });
  it("keeps inventory filters out of revocation and restores the operator's search on return", async () => {
    apiMock.certificatePage.mockImplementation(({ query }: { query?: string }) => Promise.resolve(page(query || "issued")));
    mount();
    await screen.findByText("issued");
    fireEvent.change(search(), { target: { value: "imported" } });
    await screen.findByText("imported");
    fireEvent.click(screen.getByRole("tab", { name: "Revocation & CT" }));
    const select = await screen.findByRole("combobox", { name: "Managed certificate" });
    expect(await within(select).findByRole("option", { name: /CN=issued/ })).toHaveValue("certificate:issued");
    expect(select).toHaveValue("");
    fireEvent.click(screen.getByRole("tab", { name: "Inventory" }));
    expect(search()).toHaveValue("imported");
    expect(await screen.findByText("imported")).toBeVisible();
    expect(screen.queryByText("issued")).not.toBeInTheDocument();
  });

  it("offers active certificates by name, serial and end date, and the others only when asked", async () => {
    const record = (name: string, serial: string, status: string) => ({
      id: name,
      subject: `CN=${name}`,
      fingerprint: name,
      serial,
      status,
      not_after: "2031-03-04T12:00:00Z",
    });
    apiMock.certificatePage.mockImplementation(({ status }: { status?: string }) =>
      Promise.resolve({
        items: [record("site01.example.test", "0a1b2c", "active"), ...(status ? [] : [record("site02.example.test", "0d0e0f", "superseded")])],
      }),
    );
    mount();
    fireEvent.click(await screen.findByRole("tab", { name: "Revocation & CT" }));
    const center = within(await screen.findByRole("region", { name: "Revocation center" }));
    const select = center.getByRole("combobox", { name: "Managed certificate" });
    const active = await within(select).findByRole("option", { name: "CN=site01.example.test · serial 0a1b2c · ends Mar 4, 2031" });
    expect(active).toHaveValue("certificate:site01.example.test");
    expect(within(select).queryByRole("option", { name: /site02/ })).not.toBeInTheDocument();
    expect(apiMock.certificatePage).toHaveBeenLastCalledWith(expect.objectContaining({ status: "active", order: "subject_asc" }));
    fireEvent.click(center.getByRole("checkbox", { name: "Also show superseded and revoked certificates" }));
    expect(await within(select).findByRole("option", { name: /CN=site02.example.test · superseded · serial 0d0e0f · ends/ })).toBeVisible();
    expect(apiMock.certificatePage).toHaveBeenLastCalledWith(expect.objectContaining({ status: undefined }));
  });

  it("searches exact certificate records across pages and clears the prior selection before the new read", async () => {
    apiMock.certificatePage.mockImplementation(({ query, cursor }: { query?: string; cursor?: string }) =>
      Promise.resolve(cursor ? page("later") : query ? page("first", "more") : page("issued")),
    );
    mount();
    await screen.findByText("issued");
    fireEvent.click(screen.getByRole("tab", { name: "Revocation & CT" }));
    const center = within(await screen.findByRole("region", { name: "Revocation center" }));
    const select = center.getByRole("combobox", { name: "Managed certificate" });
    await within(select).findByRole("option", { name: /CN=issued/ });
    fireEvent.change(select, { target: { value: "certificate:issued" } });
    expect(select).toHaveValue("certificate:issued");
    fireEvent.change(center.getByRole("searchbox", { name: "Search certificates" }), { target: { value: "payments" } });
    expect(select).toHaveValue("");
    expect(within(select).queryByRole("option", { name: /CN=issued/ })).not.toBeInTheDocument();
    expect(center.getByRole("button", { name: "Review exact plan" })).toBeDisabled();
    fireEvent.click(await center.findByRole("button", { name: "Load next page" }));
    expect(await within(select).findByRole("option", { name: /CN=later/ })).toHaveValue("certificate:later");
    expect(within(select).getByRole("option", { name: /CN=first/ })).toHaveValue("certificate:first");
    expect(apiMock.certificatePage).toHaveBeenCalledWith(expect.objectContaining({ query: "payments", cursor: "more" }));
    expect(select).toHaveValue("");
  });

  it("does not request lifecycle identities for a certificate reader without the identity grant", async () => {
    apiMock.identities.mockResolvedValue([{ id: "existing", kind: "x509_certificate", name: "payments", status: "issued" }]);
    apiMock.certificatePage.mockResolvedValue(page("issued"));
    mount();
    await screen.findByText("issued");
    fireEvent.click(screen.getByRole("tab", { name: "Revocation & CT" }));
    const center = within(await screen.findByRole("region", { name: "Revocation center" }));
    const select = center.getByRole("combobox", { name: "Managed certificate" });
    expect(await within(select).findByRole("option", { name: /CN=issued/ })).toBeInTheDocument();
    expect(within(select).queryByRole("option", { name: /payments/ })).not.toBeInTheDocument();
    expect(apiMock.identities).not.toHaveBeenCalled();
  });

  it("never substitutes a lifecycle identity for an empty or failed exact record search", async () => {
    account.permissions.push("identities:read");
    apiMock.identities.mockResolvedValue([{ id: "existing", kind: "x509_certificate", name: "payments", status: "issued" }]);
    apiMock.certificatePage.mockImplementation(async ({ query }: { query?: string }) => {
      if (query === "broken") throw new Error("Inventory unavailable");
      return query ? { items: [] } : page("issued");
    });
    mount();
    await screen.findByText("issued");
    fireEvent.click(screen.getByRole("tab", { name: "Revocation & CT" }));
    const center = within(await screen.findByRole("region", { name: "Revocation center" }));
    const select = center.getByRole("combobox", { name: "Managed certificate" });
    const input = center.getByRole("searchbox", { name: "Search certificates" });
    expect(await within(select).findByRole("option", { name: /payments/ })).toBeInTheDocument();
    fireEvent.change(select, { target: { value: "existing" } });
    fireEvent.change(input, { target: { value: "payments" } });
    expect(await center.findByText("No certificate records match this search.")).toBeVisible();
    expect(within(select).queryByRole("option", { name: /payments/ })).not.toBeInTheDocument();
    expect(select).toHaveValue("");
    fireEvent.change(input, { target: { value: "broken" } });
    await screen.findByText("Could not load certificates");
    expect(center.queryByText("No certificate records match this search.")).not.toBeInTheDocument();
    expect(center.getByRole("button", { name: "Review exact plan" })).toBeDisabled();
    fireEvent.change(input, { target: { value: "" } });
    expect(await within(select).findByRole("option", { name: /payments/ })).toBeInTheDocument();
    expect(await within(select).findByRole("option", { name: /CN=issued/ })).toBeInTheDocument();
    expect(select).toHaveValue("");
  });

  it("clears hidden bulk selections when the search changes", async () => {
    account.permissions.push("identities:write");
    apiMock.certificatePage.mockImplementation(({ query }: { query?: string }) => Promise.resolve(page(query || "initial")));
    mount();
    const checkbox = await screen.findByRole("checkbox", { name: "Select CN=initial" });
    fireEvent.click(checkbox);
    expect(screen.getByRole("button", { name: /Revoke selected/ })).toBeInTheDocument();
    fireEvent.change(search(), { target: { value: "other" } });
    expect(screen.queryByRole("button", { name: /Revoke selected/ })).not.toBeInTheDocument();
    await screen.findByText("other");
    fireEvent.change(search(), { target: { value: "" } });
    expect(await screen.findByRole("checkbox", { name: "Select CN=initial" })).not.toBeChecked();
  });
  it("keeps a failed search distinct from no matches and allows recovery", async () => {
    apiMock.certificatePage.mockImplementation(({ query }: { query?: string }) =>
      query === "broken" ? Promise.reject(new Error("search unavailable")) : Promise.resolve(page(query || "initial")),
    );
    mount();
    await screen.findByText("initial");
    fireEvent.change(search(), { target: { value: "broken" } });
    expect(screen.queryByText("No more certificate pages")).not.toBeInTheDocument();
    expect(await screen.findByRole("alert")).toHaveTextContent("search unavailable");
    expect(screen.queryByText("No certificates match your search.")).not.toBeInTheDocument();
    fireEvent.change(search(), { target: { value: "recovered" } });
    expect(await screen.findByText("recovered")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });
  it("refreshes cached searches after revocation without changing another tenant's cache", async () => {
    const client = createAppQueryClient();
    const unrelatedKey = ["certificate-inventory", "tenant-b", "operator", { query: "active", limit: 20 }];
    const initial = page("serial");
    client.setQueryData(unrelatedKey, { pages: [initial], pageParams: [undefined] });
    let revoked = false;
    apiMock.certificatePage.mockImplementation(({ query }: { query?: string }) =>
      Promise.resolve(revoked && query === "active" ? { items: [] } : { items: [{ ...initial.items[0], status: revoked ? "revoked" : "active" }] }),
    );
    const { result, rerender } = renderHook(({ query }) => useCertificateInventory(["tenant-a", "operator"], query, 20), {
      initialProps: { query: "active" },
      wrapper: ({ children }) => <QueryClientProvider client={client}>{children}</QueryClientProvider>,
    });
    await waitFor(() => expect(result.current.certificates[0]?.status).toBe("active"));
    rerender({ query: "serial" });
    await waitFor(() => expect(result.current.certificates[0]?.status).toBe("active"));
    revoked = true;
    await act(async () => result.current.refresh({ ...initial.items[0], status: "revoked" }));
    await waitFor(() => expect(result.current.certificates[0]?.status).toBe("revoked"));
    const cached = client.getQueryData<{ pages: CertificatePage[] }>(["certificate-inventory", "tenant-a", "operator", { query: "active", limit: 20 }]);
    expect(cached?.pages[0].items[0].status).toBe("revoked");
    expect(client.getQueryData(unrelatedKey)).toEqual({ pages: [initial], pageParams: [undefined] });
    expect(client.getQueryState(unrelatedKey)?.isInvalidated).toBe(false);
    rerender({ query: "active" });
    await waitFor(() => expect(apiMock.certificatePage).toHaveBeenLastCalledWith(expect.objectContaining({ query: "active" })));
    await waitFor(() => expect(result.current.certificates).toEqual([]));
  });
});
