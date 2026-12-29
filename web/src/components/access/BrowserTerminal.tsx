import { useEffect, useRef, useState } from "react";
import { useTranslation } from "@/i18n/I18nProvider";

import { PAMCommandActions } from "@/components/access/PAMCommandActions";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";

// A259: a terminal on a privileged SSH session opened for the browser, or an
// exec in a pod on a Kubernetes one (exec names the pod). The control plane
// holds the session's ticket and opens the shell through the session's
// gateway; this component only shows the terminal's output, read by
// long-polling, and sends what is typed. No credential or ticket reaches the
// browser.

const COLS = 100;
const ROWS = 30;
const INPUT_FLUSH_MS = 30;
// Matches pamTerminalInputMax. Bound the queue while a previous request is outstanding.
const INPUT_LIMIT_BYTES = 64 << 10;

type XtermTerminal = {
  open(element: HTMLElement): void;
  write(data: Uint8Array | string): void;
  onData(listener: (data: string) => void): { dispose(): void };
  focus(): void;
  dispose(): void;
};

function decodeBase64(data: string): Uint8Array {
  const binary = atob(data);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function encodeBase64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

export type PodExec = { namespace: string; pod: string; container?: string };

export function BrowserTerminal({
  sessionID,
  exec,
  sshCommand,
  commandRules = false,
  resumeID,
  onClose,
}: {
  sessionID: string;
  exec?: PodExec;
  sshCommand?: string;
  commandRules?: boolean;
  /** Attach to a terminal that is still open on the session, for example after a reload. */
  resumeID?: string;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const namespace = exec?.namespace;
  const pod = exec?.pod;
  const container = exec?.container;
  const host = useRef<HTMLDivElement | null>(null);
  const [state, setState] = useState<"opening" | "open" | "ended" | "failed" | "disconnected" | "unconfirmed" | "tooLarge">("opening");
  const [exitStatus, setExitStatus] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let stopped = false;
    const opening = new AbortController();
    let terminal: XtermTerminal | null = null;
    let terminalID: string | null = null;
    let pending = "";
    let flushTimer: ReturnType<typeof setTimeout> | null = null;
    let typed = 0;
    let sending = false;
    let inputStopped = false;
    let queuedBytes = 0;
    const encoder = new TextEncoder();
    const stopInput = () => {
      inputStopped = true;
      if (flushTimer) clearTimeout(flushTimer);
      flushTimer = null;
      pending = "";
      queuedBytes = 0;
    };
    // A delayed POST must not let Enter overtake the text of a command.
    // If delivery is uncertain, never send the rest of the line or retry it.
    const flush = async () => {
      flushTimer = null;
      if (inputStopped || sending || !terminalID || !pending) return;
      const data = encodeBase64(pending);
      pending = "";
      queuedBytes = 0;
      typed += 1;
      sending = true;
      try {
        await api.writePAMTerminal(sessionID, terminalID, data, `pam-terminal-input-${terminalID}-${typed}`);
      } catch {
        if (!inputStopped) {
          stopInput();
          setState("unconfirmed");
        }
      } finally {
        sending = false;
        if (!inputStopped && pending && !flushTimer) void flush();
      }
    };
    (async () => {
      try {
        const [{ Terminal }] = await Promise.all([import("@xterm/xterm"), import("@xterm/xterm/css/xterm.css")]);
        if (stopped || !host.current) return;
        terminal = new Terminal({ cols: COLS, rows: ROWS, screenReaderMode: true, convertEol: false }) as unknown as XtermTerminal;
        terminal.open(host.current);
        const opened = resumeID
          ? { id: resumeID }
          : await api.openPAMTerminal(
              sessionID,
              {
                cols: COLS,
                rows: ROWS,
                ...(sshCommand ? { ssh_command: sshCommand } : {}),
                ...(namespace && pod ? { namespace, pod, ...(container ? { container } : {}) } : {}),
              },
              `pam-terminal-${sessionID}-${crypto.randomUUID()}`,
              opening.signal,
            );
        if (stopped) {
          void api.closePAMTerminal(sessionID, opened.id).catch(() => undefined);
          return;
        }
        terminalID = opened.id;
        setState("open");
        terminal.onData((data) => {
          if (inputStopped) return;
          const remaining = INPUT_LIMIT_BYTES - queuedBytes;
          const size = data.length > remaining ? data.length : encoder.encode(data).byteLength;
          if (size > remaining) {
            stopInput();
            setState("tooLarge");
            return;
          }
          queuedBytes += size;
          pending += data;
          if (!flushTimer) flushTimer = setTimeout(() => void flush(), INPUT_FLUSH_MS);
        });
        terminal.focus();
        let next = 0;
        while (!stopped) {
          const out = await api.readPAMTerminal(sessionID, opened.id, next, 20);
          if (stopped) break;
          if (out.data) terminal.write(decodeBase64(out.data));
          next = out.next;
          if (out.closed) {
            if (!inputStopped) {
              stopInput();
              setExitStatus(out.exit_status ?? null);
              setState("ended");
            }
            break;
          }
        }
      } catch (err) {
        if (!inputStopped) {
          stopInput();
          if (terminalID) {
            setState("disconnected");
          } else {
            setError(err instanceof Error ? err.message : String(err));
            setState("failed");
          }
        }
      }
    })();
    return () => {
      stopped = true;
      opening.abort();
      stopInput();
      if (terminalID) void api.closePAMTerminal(sessionID, terminalID).catch(() => undefined);
      terminal?.dispose();
    };
  }, [sessionID, namespace, pod, container, sshCommand, resumeID]);

  function statusMessage() {
    switch (state) {
      case "opening":
        return t("admin.access.terminal.opening");
      case "open":
        return t("admin.access.terminal.open");
      case "ended":
        if (exitStatus !== null && exitStatus < 0) return t("admin.access.terminal.interrupted");
        return exitStatus === null ? t("admin.access.terminal.ended") : t("admin.access.terminal.exited", { status: exitStatus });
      case "disconnected":
        return t("admin.access.terminal.disconnected");
      case "unconfirmed":
        return t("admin.access.terminal.unconfirmed");
      case "tooLarge":
        return t("admin.access.terminal.tooLarge");
      case "failed":
        return t("admin.access.terminal.failed", { error: error ?? "" });
    }
  }
  return (
    <section aria-labelledby={`pam-terminal-${sessionID}`} className="grid gap-2">
      <div className="flex items-center justify-between gap-2">
        <h3 id={`pam-terminal-${sessionID}`} className="text-sm font-semibold">
          {t("admin.access.terminal.title")}
        </h3>
        <Button type="button" variant="outline" onClick={onClose}>
          {t("admin.access.terminal.close")}
        </Button>
      </div>
      <p role="status" aria-live="polite" className="text-sm text-muted-foreground">
        {statusMessage()}
      </p>
      {commandRules ? (
        <>
          <p>{t("admin.access.rules.sshWaiting")}</p>
          <PAMCommandActions sessionID={sessionID} live={state === "opening" || state === "open"} />
        </>
      ) : null}
      <div ref={host} data-testid="pam-terminal" className="overflow-auto rounded-panel border border-border bg-black p-2" />
    </section>
  );
}
