import { afterEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { axe } from "vitest-axe";
import { BrowserTerminal } from "@/components/access/BrowserTerminal";
import { PodTerminal } from "@/components/access/PodTerminal";
import { OpenTerminals } from "@/components/access/OpenTerminals";
import { AppQueryProvider } from "@/lib/query";

// A259: the browser terminal shows what the gateway session prints, sends
// what is typed in batches with their own idempotency keys, and closes its
// terminal when it goes away; on a Kubernetes session it opens in the pod
// the operator names. It never holds a ticket or a credential.

const fake = vi.hoisted(() => ({
  written: [] as Array<Uint8Array | string>,
  typed: null as ((data: string) => void) | null,
  disposed: 0,
}));

vi.mock("@xterm/xterm", () => ({
  Terminal: class {
    open() {}
    write(data: Uint8Array | string) {
      fake.written.push(data);
    }
    onData(listener: (data: string) => void) {
      fake.typed = listener;
      return { dispose() {} };
    }
    focus() {}
    dispose() {
      fake.disposed += 1;
    }
  },
}));
vi.mock("@xterm/xterm/css/xterm.css", () => ({}));

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    openPAMTerminal: vi.fn(),
    readPAMTerminal: vi.fn(),
    writePAMTerminal: vi.fn(),
    closePAMTerminal: vi.fn(),
    pamTerminals: vi.fn(),
    listPAMSessionPods: vi.fn(),
  },
}));

vi.mock("@/lib/api", async (original) => {
  const actual = await original<typeof import("@/lib/api")>();
  return { ...actual, api: { ...actual.api, ...apiMock } };
});

afterEach(() => {
  vi.clearAllMocks();
  fake.written.length = 0;
  fake.typed = null;
  fake.disposed = 0;
});

const decoded = () => fake.written.map((chunk) => (typeof chunk === "string" ? chunk : new TextDecoder().decode(chunk))).join("");

describe("browser terminal", () => {
  it("shows the session's output, sends what is typed and closes its terminal", async () => {
    apiMock.openPAMTerminal.mockResolvedValue({ id: "t-1", session_id: "s-1", cols: 100, rows: 30 });
    apiMock.writePAMTerminal.mockResolvedValue({ id: "t-1", session_id: "s-1" });
    apiMock.closePAMTerminal.mockResolvedValue({ id: "t-1", session_id: "s-1" });
    let releaseEnd: () => void = () => undefined;
    const end = new Promise<void>((resolve) => {
      releaseEnd = resolve;
    });
    apiMock.readPAMTerminal.mockResolvedValueOnce({ data: btoa("alice@host:~$ "), next: 14 }).mockImplementationOnce(async () => {
      await end;
      return { data: btoa("browser-42\r\n"), next: 26, closed: true, exit_status: 0 };
    });

    const view = render(<BrowserTerminal sessionID="s-1" onClose={() => undefined} />);
    await waitFor(() => expect(decoded()).toContain("alice@host:~$ "));
    expect(apiMock.openPAMTerminal).toHaveBeenCalledWith(
      "s-1",
      { cols: 100, rows: 30 },
      expect.stringMatching(/^pam-terminal-s-1-[a-f0-9-]{36}$/),
      expect.any(AbortSignal),
    );
    expect(screen.getByRole("status")).toHaveTextContent("Connected. The gateway signs in for you and records the session.");

    fake.typed?.("echo browser-$((40+2))\r");
    await waitFor(() => expect(apiMock.writePAMTerminal).toHaveBeenCalledTimes(1));
    expect(apiMock.writePAMTerminal).toHaveBeenCalledWith("s-1", "t-1", btoa("echo browser-$((40+2))\r"), "pam-terminal-input-t-1-1");

    releaseEnd();
    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("The shell exited with status 0."));
    expect(decoded()).toContain("browser-42");
    expect(apiMock.readPAMTerminal).toHaveBeenLastCalledWith("s-1", "t-1", 14, 20);
    expect(await axe(view.container)).toHaveNoViolations();

    view.unmount();
    expect(apiMock.closePAMTerminal).toHaveBeenCalledWith("s-1", "t-1");
    expect(fake.disposed).toBe(1);
  });

  it("goes back to an open terminal after a reload without opening a new one, and closes one on request", async () => {
    apiMock.pamTerminals.mockResolvedValueOnce({ items: [{ id: "t-9", session_id: "s-1", cols: 100, rows: 30 }] }).mockResolvedValue({ items: [] });
    apiMock.closePAMTerminal.mockResolvedValue({ id: "t-9", session_id: "s-1" });
    const reconnect = vi.fn();
    render(
      <AppQueryProvider>
        <OpenTerminals sessionID="s-1" onReconnect={reconnect} />
      </AppQueryProvider>,
    );
    expect(await screen.findByText("Terminals still open on this session: 1")).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Go back to it" }));
    expect(reconnect).toHaveBeenCalledWith("t-9");
    fireEvent.click(screen.getByRole("button", { name: "Close it" }));
    await waitFor(() => expect(apiMock.closePAMTerminal).toHaveBeenCalledWith("s-1", "t-9"));
    await waitFor(() => expect(screen.queryByText(/Terminals still open/)).not.toBeInTheDocument());

    apiMock.readPAMTerminal.mockResolvedValueOnce({ data: btoa("still here"), next: 10 }).mockImplementation(() => new Promise(() => undefined));
    render(<BrowserTerminal sessionID="s-1" resumeID="t-9" onClose={() => undefined} />);
    await waitFor(() => expect(decoded()).toContain("still here"));
    expect(apiMock.openPAMTerminal).not.toHaveBeenCalled();
    expect(apiMock.readPAMTerminal).toHaveBeenCalledWith("s-1", "t-9", 0, 20);
  });

  it("does not present an interrupted connection as an ordinary shell exit", async () => {
    apiMock.openPAMTerminal.mockResolvedValue({ id: "term-stop", session_id: "s-stop", cols: 100, rows: 30 });
    apiMock.readPAMTerminal.mockResolvedValue({ data: "", next: 0, closed: true, exit_status: -1 });
    apiMock.closePAMTerminal.mockResolvedValue({ id: "term-stop", session_id: "s-stop" });
    render(<BrowserTerminal sessionID="s-stop" onClose={() => undefined} />);
    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent(/Check the privileged session status/));
    expect(screen.getByRole("status")).not.toHaveTextContent("-1");
    fake.typed?.("echo ignored");
    expect(apiMock.writePAMTerminal).not.toHaveBeenCalled();
  });

  it("says why a terminal could not be opened", async () => {
    apiMock.openPAMTerminal.mockRejectedValue(new Error("the session was not opened for the browser"));
    render(<BrowserTerminal sessionID="s-2" onClose={() => undefined} />);
    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("The terminal could not be opened: the session was not opened for the browser"));
    expect(apiMock.readPAMTerminal).not.toHaveBeenCalled();
  });

  it("opens a terminal in a typed pod when the session's account may not list pods", async () => {
    const user = userEvent.setup();
    apiMock.listPAMSessionPods.mockRejectedValue(new Error("the session's account may not list pods in default"));
    apiMock.openPAMTerminal.mockResolvedValue({ id: "t-3", session_id: "s-3", cols: 100, rows: 30 });
    apiMock.readPAMTerminal.mockImplementation(() => new Promise(() => undefined));
    apiMock.closePAMTerminal.mockResolvedValue({ id: "t-3", session_id: "s-3" });
    const view = render(<PodTerminal sessionID="s-3" />);
    expect(screen.getByRole("button", { name: "Open terminal" })).toBeDisabled();
    expect(await screen.findByText(/The pods could not be listed: .*Name the pod and container instead\./)).toBeInTheDocument();
    expect(await axe(view.container)).toHaveNoViolations();

    await user.type(screen.getByRole("textbox", { name: "Namespace" }), "team-a");
    await user.type(screen.getByRole("textbox", { name: "Pod" }), "web-0");
    await user.type(screen.getByRole("textbox", { name: "Container (optional)" }), "app");
    await user.click(screen.getByRole("button", { name: "Open terminal" }));
    await waitFor(() =>
      expect(apiMock.openPAMTerminal).toHaveBeenCalledWith(
        "s-3",
        { cols: 100, rows: 30, namespace: "team-a", pod: "web-0", container: "app" },
        expect.stringMatching(/^pam-terminal-s-3-[a-f0-9-]{36}$/),
        expect.any(AbortSignal),
      ),
    );
    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("Connected. The gateway signs in for you and records the session."));

    await user.click(screen.getByRole("button", { name: "Close terminal" }));
    expect(apiMock.closePAMTerminal).toHaveBeenCalledWith("s-3", "t-3");
    expect(screen.getByRole("textbox", { name: "Namespace" })).toHaveValue("team-a");
  });
});

it("lists the pods the session's account can see and opens the chosen container (A259-L4)", async () => {
  const user = userEvent.setup();
  apiMock.listPAMSessionPods.mockImplementation(async (_sessionID: string, namespace?: string) =>
    namespace === "team-b"
      ? { namespace: "team-b", pods: [] }
      : {
          namespace: "team-a",
          truncated: true,
          pods: [
            { name: "batch-1", phase: "Succeeded", containers: ["job"] },
            { name: "web-2", phase: "Running", containers: ["app", "proxy"] },
          ],
        },
  );
  apiMock.openPAMTerminal.mockResolvedValue({ id: "t-4", session_id: "s-4", cols: 100, rows: 30 });
  apiMock.readPAMTerminal.mockImplementation(() => new Promise(() => undefined));
  const view = render(<PodTerminal sessionID="s-4" />);
  const podPicker = await screen.findByRole("combobox", { name: "Pod" });
  expect(apiMock.listPAMSessionPods).toHaveBeenCalledWith("s-4", undefined);
  expect(screen.getByRole("textbox", { name: "Namespace" })).toHaveValue("team-a");
  expect(podPicker).toHaveValue("batch-1");
  expect(screen.getByRole("option", { name: "web-2 (Running)" })).toBeInTheDocument();
  expect(screen.getByRole("combobox", { name: "Container" })).toHaveValue("job");
  expect(screen.getByText("Showing the first 500 pods.")).toBeInTheDocument();
  expect(screen.queryByRole("textbox", { name: "Pod" })).not.toBeInTheDocument();
  expect(await axe(view.container)).toHaveNoViolations();

  await user.selectOptions(podPicker, "web-2");
  const containerPicker = screen.getByRole("combobox", { name: "Container" });
  expect(containerPicker).toHaveValue("app");
  expect(
    within(containerPicker)
      .getAllByRole("option")
      .map((option) => option.textContent),
  ).toEqual(["app", "proxy"]);
  await user.selectOptions(containerPicker, "proxy");
  await user.click(screen.getByRole("button", { name: "Open terminal" }));
  await waitFor(() =>
    expect(apiMock.openPAMTerminal).toHaveBeenCalledWith(
      "s-4",
      { cols: 100, rows: 30, namespace: "team-a", pod: "web-2", container: "proxy" },
      expect.stringMatching(/^pam-terminal-s-4-[a-f0-9-]{36}$/),
      expect.any(AbortSignal),
    ),
  );
  view.unmount();

  // Another namespace is listed on request; an empty one says so.
  render(<PodTerminal sessionID="s-5" />);
  await screen.findByRole("combobox", { name: "Pod" });
  const namespace = screen.getByRole("textbox", { name: "Namespace" });
  await user.clear(namespace);
  await user.type(namespace, "team-b");
  await user.click(screen.getByRole("button", { name: "List pods" }));
  await waitFor(() => expect(apiMock.listPAMSessionPods).toHaveBeenLastCalledWith("s-5", "team-b"));
  expect(await screen.findByText("This session's account can see no pods in team-b.")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Open terminal" })).toBeDisabled();
});

it("sends a complete SSH exec request and cancels it on unmount before startup", async () => {
  apiMock.openPAMTerminal.mockImplementation(() => new Promise(() => undefined));
  const view = render(<BrowserTerminal sessionID="s-ssh" sshCommand="rm /owned/file" onClose={() => undefined} />);
  await waitFor(() =>
    expect(apiMock.openPAMTerminal).toHaveBeenCalledWith(
      "s-ssh",
      { cols: 100, rows: 30, ssh_command: "rm /owned/file" },
      expect.any(String),
      expect.any(AbortSignal),
    ),
  );
  const signal = apiMock.openPAMTerminal.mock.calls[0][3] as AbortSignal;
  expect(signal.aborted).toBe(false);
  view.unmount();
  expect(signal.aborted).toBe(true);
});

it("requires a fresh pod choice after editing the namespace, including while awaiting an answer", async () => {
  const user = userEvent.setup();
  let finish: () => void = () => undefined;
  const delayed = new Promise<void>((resolve) => {
    finish = resolve;
  });
  apiMock.listPAMSessionPods.mockImplementation(async (_session: string, namespace?: string) => {
    if (namespace === "green") await delayed;
    return { namespace: namespace ?? "blue", pods: [{ name: "orders", phase: "Running", containers: ["app", "proxy"] }] };
  });
  apiMock.openPAMTerminal.mockRejectedValue(new Error("unexpected open"));
  render(<PodTerminal sessionID="s-switch" />);
  await screen.findByRole("combobox", { name: "Pod" });
  const namespace = screen.getByRole("textbox", { name: "Namespace" });
  const open = screen.getByRole("button", { name: "Open terminal" });
  expect(open).toBeEnabled();
  await user.clear(namespace);
  await user.type(namespace, "green");
  expect(open).toBeDisabled();
  expect(screen.queryByRole("combobox", { name: "Pod" })).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "List pods" }));
  await user.click(open);
  expect(apiMock.openPAMTerminal).not.toHaveBeenCalled();
  await user.clear(namespace);
  await user.type(namespace, "orange");
  finish();
  await waitFor(() => expect(screen.queryByText(/Listing the pods/)).not.toBeInTheDocument());
  expect(namespace).toHaveValue("orange");
  expect(open).toBeDisabled();
  expect(screen.queryByRole("combobox", { name: "Pod" })).not.toBeInTheDocument();
  await user.click(screen.getByRole("button", { name: "List pods" }));
  expect(await screen.findByRole("combobox", { name: "Pod" })).toHaveValue("orders");
  expect(open).toBeEnabled();
});

it("clears old pod and container names when a new listing fails or the session changes", async () => {
  const user = userEvent.setup();
  apiMock.listPAMSessionPods
    .mockResolvedValueOnce({ namespace: "blue", pods: [{ name: "payments", containers: ["server"] }] })
    .mockRejectedValue(new Error("list permission denied"));
  const view = render(<PodTerminal sessionID="s-before" />);
  await screen.findByRole("combobox", { name: "Pod" });
  const namespace = screen.getByRole("textbox", { name: "Namespace" });
  await user.clear(namespace);
  await user.type(namespace, "red");
  await user.click(screen.getByRole("button", { name: "List pods" }));
  expect(await screen.findByRole("textbox", { name: "Pod" })).toHaveValue("");
  expect(screen.getByRole("textbox", { name: "Container (optional)" })).toHaveValue("");
  expect(screen.getByRole("button", { name: "Open terminal" })).toBeDisabled();
  await user.type(screen.getByRole("textbox", { name: "Pod" }), "batch");
  await user.type(screen.getByRole("textbox", { name: "Container (optional)" }), "run");
  expect(screen.getByRole("button", { name: "Open terminal" })).toBeEnabled();
  await user.type(namespace, "-west");
  expect(screen.getByRole("button", { name: "Open terminal" })).toBeDisabled();
  view.rerender(<PodTerminal sessionID="s-after" />);
  await waitFor(() => expect(apiMock.listPAMSessionPods).toHaveBeenLastCalledWith("s-after", undefined));
  expect(screen.getByRole("textbox", { name: "Namespace" })).toHaveValue("");
  expect(await screen.findByRole("textbox", { name: "Pod" })).toHaveValue("");
});

it("rejects a mismatched response and a submit while the next pod list is outstanding", async () => {
  const user = userEvent.setup();
  let finish: () => void = () => undefined;
  const delayed = new Promise<void>((resolve) => {
    finish = resolve;
  });
  apiMock.listPAMSessionPods.mockImplementation(async (_session: string, ns?: string) => {
    if (ns) await delayed;
    return { namespace: "blue", pods: [{ name: "payments", containers: ["server"] }] };
  });
  apiMock.openPAMTerminal.mockRejectedValue(new Error("unexpected open"));
  render(<PodTerminal sessionID="s-retry" />);
  await screen.findByRole("combobox", { name: "Pod" });
  const namespace = screen.getByRole("textbox", { name: "Namespace" });
  await user.clear(namespace);
  await user.type(namespace, "red");
  await user.click(screen.getByRole("button", { name: "List pods" }));
  expect(screen.getByRole("status")).toHaveTextContent(/Listing the pods/);
  expect(screen.getByRole("button", { name: "Open terminal" })).toBeDisabled();
  fireEvent.submit(screen.getByRole("form", { name: "Terminal in a pod" }));
  expect(apiMock.openPAMTerminal).not.toHaveBeenCalled();
  finish();
  expect(await screen.findByText(/different namespace/)).toBeInTheDocument();
  expect(namespace).toHaveValue("red");
  expect(screen.queryByRole("combobox", { name: "Pod" })).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Open terminal" })).toBeDisabled();
});

it("forgets a manually entered target on retry even if the account is still denied", async () => {
  const user = userEvent.setup();
  apiMock.listPAMSessionPods.mockRejectedValue(new Error("list permission denied"));
  render(<PodTerminal sessionID="s-manual" />);
  await screen.findByRole("textbox", { name: "Pod" });
  await user.type(screen.getByRole("textbox", { name: "Namespace" }), "team-b");
  await user.type(screen.getByRole("textbox", { name: "Pod" }), "payments");
  await user.type(screen.getByRole("textbox", { name: "Container (optional)" }), "app");
  await user.click(screen.getByRole("button", { name: "List pods" }));
  expect(await screen.findByRole("textbox", { name: "Pod" })).toHaveValue("");
  expect(screen.getByRole("textbox", { name: "Container (optional)" })).toHaveValue("");
  expect(screen.getByRole("button", { name: "Open terminal" })).toBeDisabled();
});

describe("terminal input lifetime", () => {
  const session = "s-recorded";
  const key = "t-recorded";
  let finish: (value: { next: number; closed: true }) => void;
  let fail: (err: Error) => void;
  async function connected() {
    apiMock.openPAMTerminal.mockResolvedValue({ id: key, session_id: session, cols: 100, rows: 30 });
    apiMock.readPAMTerminal.mockImplementation(
      () =>
        new Promise((resolve, reject) => {
          finish = resolve;
          fail = reject;
        }),
    );
    apiMock.writePAMTerminal.mockResolvedValue({ id: key, session_id: session });
    apiMock.closePAMTerminal.mockResolvedValue({ id: key, session_id: session });
    const view = render(<BrowserTerminal sessionID={session} onClose={() => undefined} />);
    await screen.findByText(/Connected. The gateway/);
    vi.useFakeTimers();
    return view;
  }
  const advance = () =>
    act(async () => {
      await vi.advanceTimersByTimeAsync(50);
    });
  afterEach(() => {
    vi.useRealTimers();
  });
  it("discards a buffered key and further input once the shell exits", async () => {
    await connected();
    fake.typed?.("pending");
    await act(async () => finish({ next: 0, closed: true }));
    expect(screen.getByRole("status")).toHaveTextContent("The session ended.");
    await advance();
    fake.typed?.("after exit");
    await advance();
    expect(apiMock.writePAMTerminal).not.toHaveBeenCalled();
  });
  it("orders requests by acknowledgment even when a second batch is ready", async () => {
    await connected();
    let ack: () => void = () => undefined;
    apiMock.writePAMTerminal.mockImplementationOnce(
      () =>
        new Promise<void>((resolve) => {
          ack = resolve;
        }),
    );
    fake.typed?.("echo ");
    await advance();
    fake.typed?.("hi");
    await advance();
    expect(apiMock.writePAMTerminal).toHaveBeenCalledTimes(1);
    ack();
    await advance();
    expect(apiMock.writePAMTerminal).toHaveBeenCalledTimes(2);
    expect(apiMock.writePAMTerminal).toHaveBeenNthCalledWith(2, session, key, btoa("hi"), "pam-terminal-input-t-recorded-2");
  });
  it("stops on an unconfirmed write without replaying it or sending later keystrokes", async () => {
    await connected();
    apiMock.writePAMTerminal.mockRejectedValueOnce(new Error("private transport detail"));
    fake.typed?.("echo ");
    await advance();
    fake.typed?.("hi");
    await advance();
    expect(screen.getByRole("status")).toHaveTextContent(/Input stopped/);
    expect(screen.getByRole("status")).not.toHaveTextContent("private transport detail");
    expect(apiMock.writePAMTerminal).toHaveBeenCalledTimes(1);
  });
  it("stops input if output stops arriving and describes a lost connection", async () => {
    await connected();
    await act(async () => fail(new Error("private read detail")));
    fake.typed?.("echo ");
    await advance();
    expect(apiMock.writePAMTerminal).not.toHaveBeenCalled();
    expect(screen.getByRole("status")).toHaveTextContent(/connection was lost/);
    expect(screen.getByRole("status")).not.toHaveTextContent("private read detail");
  });
  it("never sends a truncated paste larger than the server's byte limit", async () => {
    await connected();
    fake.typed?.("€".repeat(22000));
    await advance();
    expect(apiMock.writePAMTerminal).not.toHaveBeenCalled();
    expect(screen.getByRole("status")).toHaveTextContent(/Input stopped/);
  });
});
