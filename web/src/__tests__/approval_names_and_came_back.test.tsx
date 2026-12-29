import { beforeEach, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { IntlProvider } from "@/i18n/I18nProvider";
import { CameBackNotice, manageCameBack } from "@/pages/certificates/CameBack";
import { OpenWays } from "@/pages/profiles/OpenWays";

const { createProfile, createIdentity } = vi.hoisted(() => ({ createProfile: vi.fn(), createIdentity: vi.fn() }));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, createProfile, createIdentity } };
});

beforeEach(() => {
  createProfile.mockReset();
  createIdentity.mockReset();
});

it("says who else gets the names of a rule and closes it with one change", async () => {
  createProfile.mockResolvedValue({ approval_id: "waiting" });
  const saved = vi.fn();
  const spec = { requires_approval: true, allowed_dns_suffixes: ["shop.example.com"] };
  const rule = { id: "1", name: "web", version: 3, spec, open_ways: ["The rule lax gives the same names."] };
  render(
    <IntlProvider>
      <OpenWays rule={rule as never} canWrite onSaved={saved} />
    </IntlProvider>,
  );
  expect(screen.getByText("The rule lax gives the same names.")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Require a second person for these names" }));
  await waitFor(() => expect(saved).toHaveBeenCalledWith("waiting"));
  expect(createProfile).toHaveBeenCalledWith({
    name: "web",
    spec: { ...spec, approval_covers: "names" },
    expected_active_version: 3,
  });
});

it("offers no protection of names to a rule that is for every name", () => {
  const rule = { id: "1", name: "careful", version: 1, spec: { requires_approval: true }, open_ways: ["This rule is for every name."] };
  render(
    <IntlProvider>
      <OpenWays rule={rule as never} canWrite onSaved={vi.fn()} />
    </IntlProvider>,
  );
  expect(screen.getByText("This rule is for every name.")).toBeInTheDocument();
  expect(screen.queryByRole("button")).toBeNull();
});

it("lists certificates that came back without an owner and manages them", async () => {
  const certificate = { id: "c1", subject: "CN=pay.example.test", sans: ["pay.example.test"], came_back_unowned: true };
  const manage = vi.fn();
  render(
    <IntlProvider>
      <CameBackNotice certificates={[certificate as never]} onManage={manage} error={null} />
    </IntlProvider>,
  );
  await userEvent.click(screen.getByRole("button", { name: "Assign owner and manage" }));
  expect(manage).toHaveBeenCalledWith(["certificate/c1"]);
  createIdentity.mockRejectedValueOnce(new Error("no"));
  expect(await manageCameBack([certificate as never, certificate as never], "owner-1")).toBe(1);
  expect(createIdentity).toHaveBeenLastCalledWith({ kind: "x509_certificate", name: "pay.example.test", owner_id: "owner-1" }, "came-back-c1-owner-1");
});
