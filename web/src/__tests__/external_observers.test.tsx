import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { axe } from "vitest-axe";
import { RbacProvider } from "@/components/rbac";
import { ApiError } from "@/lib/api";
import type { Observation, Observer } from "@/lib/api-types.gen";
import { AppQueryProvider } from "@/lib/query";
import { ExternalObserversPanel } from "@/pages/integrate/ExternalObserversPanel";

const { listObserversMock, listObservationsMock, registerMock, updateMock, secretPageMock } = vi.hoisted(() => ({
  listObserversMock: vi.fn(),
  listObservationsMock: vi.fn(),
  registerMock: vi.fn(),
  updateMock: vi.fn(),
  secretPageMock: vi.fn(),
}));
vi.mock("@/lib/observersApi", () => ({
  listObservers: listObserversMock,
  listObservations: listObservationsMock,
  registerObserver: registerMock,
  updateObserver: updateMock,
}));
vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, secretPage: secretPageMock } };
});

const eu: Observer = {
  id: "11111111-1111-4111-8111-111111111111",
  name: "probectl-eu",
  events_url: "https://probectl.example.com/events",
  credential_ref: "secret://observers/probectl-eu/hmac",
  enabled: true,
  created_at: "2026-12-01T10:00:00Z",
  updated_at: "2026-12-01T10:00:00Z",
};
const expected = "a".repeat(64);
const served = "b".repeat(64);

function observation(patch: Partial<Observation>): Observation {
  return {
    id: "o-1",
    observer_id: eu.id,
    observer_name: "probectl-eu",
    endpoint: "checkout.example.com:443",
    vantage: "eu-west-1",
    observed_at: "2026-12-02T12:00:00Z",
    recorded_at: "2026-12-02T12:00:01Z",
    reachable: true,
    health: "healthy",
    served_fingerprint: expected,
    expected_fingerprint: expected,
    chain_fingerprints: [],
    detail: "",
    verdict: "match",
    ...patch,
  };
}

const all = ["notifications:read", "notifications:write", "discovery:read"];

function mount(permissions: string[] = all) {
  return render(
    <MemoryRouter>
      <RbacProvider permissions={permissions}>
        <AppQueryProvider>
          <ExternalObserversPanel />
        </AppQueryProvider>
      </RbacProvider>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  for (const mock of [listObserversMock, listObservationsMock, registerMock, updateMock, secretPageMock]) mock.mockReset();
  listObserversMock.mockResolvedValue({ items: [eu] });
  listObservationsMock.mockResolvedValue({
    items: [
      observation({ id: "o-1" }),
      observation({ id: "o-2", endpoint: "pay.example.com:443", verdict: "mismatch", served_fingerprint: served }),
      observation({ id: "o-3", endpoint: "down.example.com:443", verdict: "unreachable", reachable: false, health: "unhealthy", served_fingerprint: "" }),
      observation({ id: "o-4", endpoint: "new.example.com:443", verdict: "unexpected", expected_fingerprint: "" }),
    ],
  });
  secretPageMock.mockResolvedValue({
    items: [
      { name: "observers/probectl-eu/hmac", version: 1 },
      { name: "observers/other/hmac", version: 2 },
    ],
  });
});

describe("External observers", () => {
  it("lists observers and says in plain words what each observation means", async () => {
    mount();
    expect(await screen.findByText("probectl-eu", { selector: "span.font-medium" })).toBeInTheDocument();
    expect(screen.getByText("https://probectl.example.com/events")).toBeInTheDocument();
    expect(screen.getByText("secret://observers/probectl-eu/hmac")).toBeInTheDocument();
    const grid = await screen.findByRole("table", { name: "Latest observations" });
    expect(within(grid).getByText("Matches")).toBeInTheDocument();
    expect(within(grid).getByText("Different certificate")).toBeInTheDocument();
    expect(within(grid).getByText("Not reachable")).toBeInTheDocument();
    expect(within(grid).getByText("Not compared")).toBeInTheDocument();
    expect(within(grid).getByText(/presented the certificate trstctl deployed there/)).toBeInTheDocument();
    expect(within(grid).getByText("Reported unhealthy")).toBeInTheDocument();
  });

  it("links a mismatch to the certificate trstctl deployed there", async () => {
    mount();
    const link = await screen.findByRole("link", { name: "Open the certificate the endpoint should present" });
    expect(link).toHaveAttribute("href", `/certificates?fingerprint=${expected}`);
    expect(screen.getByText("Presented instead")).toBeInTheDocument();
  });

  it("filters the observations by observer and by endpoint", async () => {
    const user = userEvent.setup();
    mount();
    await screen.findByRole("table", { name: "Latest observations" });
    await user.selectOptions(screen.getByLabelText("Observer"), eu.id);
    await waitFor(() => expect(listObservationsMock).toHaveBeenLastCalledWith({ observerID: eu.id, endpoint: undefined }, expect.anything()));
    await user.type(screen.getByLabelText("Endpoint"), "pay.example.com:443");
    await waitFor(() => expect(listObservationsMock).toHaveBeenLastCalledWith({ observerID: eu.id, endpoint: "pay.example.com:443" }, expect.anything()));
  });

  it("says so when nothing is registered or reported, and when a filter matches nothing", async () => {
    const user = userEvent.setup();
    listObserversMock.mockResolvedValue({ items: [] });
    listObservationsMock.mockResolvedValue({ items: [] });
    mount();
    expect(await screen.findByText("No observers registered")).toBeInTheDocument();
    expect(await screen.findByText("No observations yet")).toBeInTheDocument();
    await user.type(screen.getByLabelText("Endpoint"), "x.example.com:443");
    expect(await screen.findByText("No observations match")).toBeInTheDocument();
  });

  it("names a refused read instead of showing an empty list", async () => {
    listObserversMock.mockRejectedValue(new ApiError(403, JSON.stringify({ detail: "forbidden" })));
    listObservationsMock.mockRejectedValue(new ApiError(403, JSON.stringify({ detail: "forbidden" })));
    mount();
    expect(await screen.findByText(/Reading observers needs the notifications:read permission/)).toBeInTheDocument();
    expect(await screen.findByText(/Reading observations needs the discovery:read permission/)).toBeInTheDocument();
    expect(screen.queryByText("No observers registered")).not.toBeInTheDocument();
  });

  it("does not call the server for a read the person may not make", () => {
    mount(["notifications:write"]);
    expect(listObserversMock).not.toHaveBeenCalled();
    expect(listObservationsMock).not.toHaveBeenCalled();
    expect(screen.getByText(/Reading observers needs the notifications:read permission/)).toBeInTheDocument();
  });

  it("treats switched-off observers as unavailable, not as a failure", async () => {
    listObserversMock.mockRejectedValue(new ApiError(503, JSON.stringify({ detail: "observers are not configured" })));
    listObservationsMock.mockRejectedValue(new ApiError(503, JSON.stringify({ detail: "observations are not configured" })));
    mount();
    expect(await screen.findByText("Observers are not switched on")).toBeInTheDocument();
    expect(await screen.findByText("Observations are not switched on")).toBeInTheDocument();
    expect(screen.queryByText("Could not load the observers")).not.toBeInTheDocument();
  });

  it("shows a failed read as a failure", async () => {
    listObserversMock.mockRejectedValue(new ApiError(500, JSON.stringify({ detail: "database unavailable" })));
    mount();
    expect(await screen.findByText("Could not load the observers")).toBeInTheDocument();
  });

  it("hides registering and changing without notifications:write", async () => {
    mount(["notifications:read", "discovery:read"]);
    await screen.findByRole("table", { name: "Registered observers" });
    expect(screen.queryByRole("button", { name: "Register an observer" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^Change/ })).not.toBeInTheDocument();
    expect(screen.getByText(/needs the notifications:write permission/)).toBeInTheDocument();
  });

  it("registers an observer in three steps, choosing the signing secret from the list, and reviews before saving", async () => {
    const user = userEvent.setup();
    registerMock.mockResolvedValue({ ...eu, id: "22222222-2222-4222-8222-222222222222", name: "synthetic-us" });
    mount();
    await user.click(await screen.findByRole("button", { name: "Register an observer" }));

    await user.type(screen.getByLabelText(/^Name/), "synthetic-us");
    await user.click(screen.getByRole("button", { name: "Next" }));

    await user.type(screen.getByLabelText("Events address"), "https://monitor.example.com/events");
    const secret = await screen.findByLabelText("Signing secret");
    await waitFor(() => expect(within(secret).getByRole("option", { name: "observers/probectl-eu/hmac" })).toBeInTheDocument());
    await user.selectOptions(secret, "observers/probectl-eu/hmac");
    await user.click(screen.getByRole("button", { name: "Next" }));

    expect(screen.getByText("secret://observers/probectl-eu/hmac")).toBeInTheDocument();
    expect(screen.getByText(/Each event is signed with the secret/)).toBeInTheDocument();
    expect(registerMock).not.toHaveBeenCalled();
    await user.dblClick(screen.getByRole("button", { name: "Register observer" }));
    await waitFor(() => expect(registerMock).toHaveBeenCalledTimes(1));
    expect(registerMock).toHaveBeenCalledWith(
      { name: "synthetic-us", enabled: true, events_url: "https://monitor.example.com/events", credential_ref: "secret://observers/probectl-eu/hmac" },
      expect.any(String),
    );
    expect(await screen.findByText("Saved the observer synthetic-us.")).toBeInTheDocument();
    await waitFor(() => expect(listObserversMock.mock.calls.length).toBeGreaterThan(1));
  });

  it("will not take an address that is not https and says why", async () => {
    const user = userEvent.setup();
    mount();
    await user.click(await screen.findByRole("button", { name: "Register an observer" }));
    await user.type(screen.getByLabelText(/^Name/), "x");
    await user.click(screen.getByRole("button", { name: "Next" }));
    await user.type(screen.getByLabelText("Events address"), "http://monitor.example.com/events");
    expect(screen.getByText("Use an address that starts with https://.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Next" })).toBeDisabled();
  });

  it("shows the server's refusal on the review and keeps the Idempotency-Key for the retry", async () => {
    const user = userEvent.setup();
    registerMock.mockRejectedValueOnce(new ApiError(409, JSON.stringify({ detail: "an observer of that name exists" })));
    registerMock.mockResolvedValueOnce(eu);
    mount();
    await user.click(await screen.findByRole("button", { name: "Register an observer" }));
    await user.type(screen.getByLabelText(/^Name/), "probectl-eu");
    await user.click(screen.getByRole("button", { name: "Next" }));
    await user.click(screen.getByRole("button", { name: "Next" }));
    await user.click(screen.getByRole("button", { name: "Register observer" }));
    expect(await screen.findByText(/an observer of that name exists/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Register observer" }));
    await waitFor(() => expect(registerMock).toHaveBeenCalledTimes(2));
    expect(registerMock.mock.calls[1][1]).toBe(registerMock.mock.calls[0][1]);
  });

  it("changes an observer from its current values and says that the change replaces the configuration", async () => {
    const user = userEvent.setup();
    updateMock.mockResolvedValue({ ...eu, enabled: false });
    mount();
    await user.click(await screen.findByRole("button", { name: "Change probectl-eu" }));
    expect(screen.getByLabelText(/^Name/)).toHaveValue("probectl-eu");
    await user.click(screen.getByRole("checkbox", { name: "Enabled" }));
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(screen.getByLabelText("Events address")).toHaveValue(eu.events_url);
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(screen.getByText(/replaces the whole configuration/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Save changes" }));
    await waitFor(() =>
      expect(updateMock).toHaveBeenCalledWith(
        eu.id,
        { name: "probectl-eu", enabled: false, events_url: eu.events_url, credential_ref: eu.credential_ref },
        expect.any(String),
      ),
    );
  });

  it("keeps the current signing secret choosable when the list of secrets cannot be read", async () => {
    const user = userEvent.setup();
    secretPageMock.mockRejectedValue(new ApiError(403, JSON.stringify({ detail: "forbidden" })));
    mount();
    await user.click(await screen.findByRole("button", { name: "Change probectl-eu" }));
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(await screen.findByText(/list of secrets could not be read/)).toBeInTheDocument();
    expect(screen.getByLabelText("Signing secret")).toHaveValue("observers/probectl-eu/hmac");
  });

  it("has no accessibility violations in the lists or the wizard", async () => {
    const user = userEvent.setup();
    const view = mount();
    await screen.findByRole("table", { name: "Latest observations" });
    expect(await axe(view.container)).toHaveNoViolations();
    await user.click(screen.getByRole("button", { name: "Register an observer" }));
    expect(await axe(view.container)).toHaveNoViolations();
  });
});
