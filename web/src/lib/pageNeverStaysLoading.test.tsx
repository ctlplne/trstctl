import { act, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuthProvider, useAuth } from "@/auth/AuthProvider";
import { ApiError, RequestTimeoutError, UnauthorizedError, readTimeoutMs, req, sessionEndedEventName } from "@/lib/apiTransport";
import { AppQueryProvider, useApiQuery } from "@/lib/query";

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

// A fetch that never answers, and ends only when its request is aborted.
function silentFetch() {
  vi.stubGlobal(
    "fetch",
    vi.fn(
      (_path: string, init?: RequestInit) =>
        new Promise((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
        }),
    ),
  );
}

describe("a read that gets no answer", () => {
  it("ends after the time limit with a message that says what to do", async () => {
    vi.useFakeTimers();
    silentFetch();
    const outcome = req("/api/v1/certificates").catch((error: unknown) => error);
    await vi.advanceTimersByTimeAsync(readTimeoutMs + 1);
    const error = await outcome;
    expect(error).toBeInstanceOf(RequestTimeoutError);
    expect((error as ApiError).message).toMatch(/did not answer in time/i);
  });

  it("still ends when the page leaves, and is then no time-out", async () => {
    silentFetch();
    const leaving = new AbortController();
    const outcome = req("/api/v1/certificates", { signal: leaving.signal }).catch((error: unknown) => error);
    leaving.abort();
    const error = await outcome;
    expect(error).not.toBeInstanceOf(RequestTimeoutError);
    expect((error as Error).name).toBe("AbortError");
  });

  it("does not limit a change, which may run as long as its work needs", async () => {
    vi.useFakeTimers();
    silentFetch();
    let settled = false;
    void req("/api/v1/certificates", { method: "POST" }).finally(() => (settled = true));
    await vi.advanceTimersByTimeAsync(readTimeoutMs * 3);
    expect(settled).toBe(false);
  });

  it("ends a page that waits for it: no longer loading, with the error to show", async () => {
    vi.useFakeTimers();
    silentFetch();
    function Page() {
      const query = useApiQuery(["slow"], () => req("/api/v1/slow"));
      return <p>{query.loading ? "Loading" : (query.error ?? "Done")}</p>;
    }
    render(
      <AppQueryProvider>
        <Page />
      </AppQueryProvider>,
    );
    expect(screen.getByText("Loading")).toBeInTheDocument();
    await act(() => vi.advanceTimersByTimeAsync(readTimeoutMs + 1));
    expect(screen.getByText(/did not answer in time/i)).toBeInTheDocument();
    expect(fetch).toHaveBeenCalledTimes(1);
  });
});

describe("a query that waits for another", () => {
  it("is not loading when it has not started", () => {
    function Page() {
      const query = useApiQuery(["child"], async () => "never", { enabled: false });
      return <p>{query.loading ? "Loading" : "Waiting"}</p>;
    }
    render(
      <AppQueryProvider>
        <Page />
      </AppQueryProvider>,
    );
    expect(screen.getByText("Waiting")).toBeInTheDocument();
  });
});

describe("a read that the server answers with 401", () => {
  it("ends the session, so the person goes to the sign-in page", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (path: string) =>
        path.startsWith("/auth/me") ? Response.json({ subject: "a", tenant_id: "t", roles: [], permissions: [] }) : new Response("{}", { status: 401 }),
      ),
    );
    function Page() {
      const { user } = useAuth();
      const query = useApiQuery(["certs"], () => req("/api/v1/certificates"));
      return (
        <p>
          {user ? "signed in" : "signed out"} {query.error ?? ""}
        </p>
      );
    }
    render(
      <MemoryRouter>
        <AuthProvider>
          <AppQueryProvider>
            <Page />
          </AppQueryProvider>
        </AuthProvider>
      </MemoryRouter>,
    );
    await waitFor(() => expect(screen.getByText(/signed out/)).toBeInTheDocument());
  });

  it("is told by the transport through one event", async () => {
    const heard = vi.fn();
    window.addEventListener(sessionEndedEventName, heard);
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("{}", { status: 401 })),
    );
    function Page() {
      useApiQuery(["certs"], () => req("/api/v1/certificates"));
      return null;
    }
    render(
      <AppQueryProvider>
        <Page />
      </AppQueryProvider>,
    );
    await waitFor(() => expect(heard).toHaveBeenCalledTimes(1));
    window.removeEventListener(sessionEndedEventName, heard);
    expect(new UnauthorizedError()).toBeInstanceOf(Error);
  });
});
