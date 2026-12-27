import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Dialog } from "@/components/Dialog";
import { EditConflictDialog } from "@/components/EditConflictDialog";
import { LeaveGuard } from "@/components/LeaveGuard";
import { StepShell } from "@/components/wizard/StepShell";
import { api } from "@/lib/api";
import { sessionEndedEventName, UnauthorizedError } from "@/lib/apiTransport";
import { durationSeconds, goDuration } from "@/lib/duration";
import { forgetUnsavedInput } from "@/lib/leaveGuard";

const answer = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": status < 300 ? "application/json" : "application/problem+json" } });

const sent = (call: unknown[]) => {
  const init = call[1] as RequestInit;
  return { headers: init.headers as Record<string, string>, body: JSON.parse(String(init.body)) as Record<string, unknown> };
};

afterEach(() => {
  forgetUnsavedInput();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("a save from an older copy", () => {
  const before = { id: "o1", name: "Web", email: "web@lab.example", edit_revision: "r1" };
  const now = { id: "o1", name: "Web platform", email: "web@lab.example", edit_revision: "r2" };
  const refusal = { status: 409, code: "record_changed", detail: "first changed this.", current: now };

  async function save(choose: (user: ReturnType<typeof userEvent.setup>) => Promise<void>) {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(answer(200, before))
      .mockResolvedValueOnce(answer(409, refusal))
      .mockResolvedValueOnce(answer(200, { ...now, email: "platform@lab.example", edit_revision: "r3" }));
    vi.stubGlobal("fetch", fetch);
    render(<EditConflictDialog />);
    await api.owners();
    const saving = api.updateOwner("o1", { kind: "team", name: "Web", email: "platform@lab.example", edit_revision: "r1" });
    await screen.findByRole("alertdialog", { name: "Somebody else changed this first" });
    const user = userEvent.setup();
    await choose(user);
    return { fetch, saving };
  }

  it("shows both versions and sends the chosen fields against the current record", async () => {
    const { fetch, saving } = await save(async (user) => {
      // Only the other person changed the name, so it starts on theirs; only the address was typed.
      expect(screen.getByRole("radio", { name: /Take their value\s*Web platform/ })).toBeChecked();
      expect(screen.getByRole("radio", { name: /Keep my value\s*platform@lab.example/ })).toBeChecked();
      await user.click(screen.getByRole("button", { name: "Save with these values" }));
    });
    await expect(saving).resolves.toMatchObject({ edit_revision: "r3" });
    expect(sent(fetch.mock.calls[1]).headers["If-Match"]).toBe('"r1"');
    expect(sent(fetch.mock.calls[1]).body).not.toHaveProperty("edit_revision");
    const again = sent(fetch.mock.calls[2]);
    expect(again.headers["If-Match"]).toBe('"r2"');
    expect(again.body).toEqual({ kind: "team", name: "Web platform", email: "platform@lab.example" });
    expect(again.headers["Idempotency-Key"]).not.toBe(sent(fetch.mock.calls[1]).headers["Idempotency-Key"]);
  });

  it("goes back to the form without saving", async () => {
    const { fetch, saving } = await save(async (user) => {
      void user.click(screen.getByRole("button", { name: "Go back to my form" }));
    });
    await expect(saving).rejects.toThrow("first changed this.");
    expect(fetch).toHaveBeenCalledTimes(2);
  });
});

describe("an ended session", () => {
  it("says so and asks the page to prompt, without sending again", async () => {
    const fetch = vi.fn().mockResolvedValue(new Response("", { status: 401 }));
    vi.stubGlobal("fetch", fetch);
    const ended = vi.fn();
    window.addEventListener(sessionEndedEventName, ended);
    const failure = await api.updateOwner("o1", { kind: "team", name: "Web" }).catch((error: unknown) => error);
    window.removeEventListener(sessionEndedEventName, ended);
    expect(failure).toBeInstanceOf(UnauthorizedError);
    expect((failure as Error).message).toBe("Your session has ended. Sign in again, then send this again.");
    expect(ended).toHaveBeenCalledTimes(1);
    expect(fetch).toHaveBeenCalledTimes(1);
  });
});

function Form() {
  const [open, setOpen] = useState(true);
  return (
    <>
      <LeaveGuard />
      <Dialog open={open} onClose={() => setOpen(false)} titleId="t">
        <h2 id="t">Edit</h2>
        <input aria-label="Name" />
        <button type="button" onClick={() => setOpen(false)}>
          Cancel
        </button>
      </Dialog>
      <span>{open ? "open" : "closed"}</span>
    </>
  );
}

describe("typed input", () => {
  it("is dropped only after a question", async () => {
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
    const user = userEvent.setup();
    render(<Form />);
    await user.type(screen.getByLabelText("Name"), "half");
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    await user.keyboard("{Escape}");
    expect(confirm).toHaveBeenCalledTimes(2);
    expect(screen.getByLabelText("Name")).toHaveValue("half");
    const unload = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(unload);
    expect(unload.defaultPrevented).toBe(true);
    const path = window.location.pathname;
    window.history.pushState({}, "", "/elsewhere");
    expect(window.location.pathname).toBe(path);
    confirm.mockReturnValue(true);
    await user.keyboard("{Escape}");
    expect(screen.getByText("closed")).toBeInTheDocument();
  });

  it("closes without a question when nothing was typed", async () => {
    const confirm = vi.spyOn(window, "confirm");
    const user = userEvent.setup();
    render(<Form />);
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    expect(confirm).not.toHaveBeenCalled();
    expect(screen.getByText("closed")).toBeInTheDocument();
  });
});

function Wizard() {
  const [step, setStep] = useState(0);
  return (
    <StepShell
      steps={["One", "Two"].map((label) => ({ id: label, label, description: label }))}
      currentIndex={step}
      onNext={step === 0 ? () => setStep(1) : undefined}
      onPrevious={() => setStep(0)}
    >
      step {step}
    </StepShell>
  );
}

describe("a wizard", () => {
  it("moves the keyboard to the new step, and Back goes one step back", async () => {
    const user = userEvent.setup();
    render(<Wizard />);
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(screen.getByRole("heading", { name: "Two" })).toHaveFocus();
    window.history.back();
    await waitFor(() => expect(screen.getByRole("heading", { name: "One" })).toHaveFocus());
  });
});

describe("a length of time", () => {
  it("reads days, weeks and years", () => {
    expect(durationSeconds("90d")).toBe(7_776_000);
    expect(durationSeconds("10 years")).toBe(315_360_000);
    expect(durationSeconds("1h30m")).toBe(5400);
    expect(durationSeconds("90")).toBeNull();
    expect(goDuration("90d")).toBe("2160h");
  });
});
