import { useEffect, useRef, useState } from "react";
import { withOrganization } from "@/lib/organizationSignIn";
import { Button } from "@/components/ui/button";
import { translateNow } from "@/i18n/I18nProvider";
import { csrfHeaders } from "@/lib/apiTransport";
import type { Me } from "@/lib/api";
import { confirmLocalSession, localReauthenticationHeaders } from "@/auth/localReauthentication";
import { returnPath } from "@/pages/login/returnPath";

type Purpose = "login" | "register";

function flowHandle() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
}

interface Challenge<T> {
  challenge_id: string;
  publicKey: T;
}

export function LocalPasskeyAction({ purpose, returnTo, prior }: { purpose: Purpose; returnTo?: string; prior?: Me }) {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const pending = useRef<AbortController | null>(null);
  useEffect(() => () => pending.current?.abort(), []);
  const registering = purpose === "register";
  if (
    !window.isSecureContext ||
    typeof PublicKeyCredential === "undefined" ||
    typeof PublicKeyCredential.parseCreationOptionsFromJSON !== "function" ||
    typeof PublicKeyCredential.parseRequestOptionsFromJSON !== "function" ||
    typeof PublicKeyCredential.prototype.toJSON !== "function"
  ) {
    return <p className="text-caption text-muted-foreground">{translateNow("auth.passkey.browserUnavailable")}</p>;
  }

  async function start() {
    if (pending.current) return;
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setMessage("");
    try {
      const flow = registering ? "" : flowHandle();
      async function post(stage: "begin" | "finish", command: string, body: unknown) {
        const response = await fetch(withOrganization(`/auth/local/passkey/${purpose}/${stage}`), {
          method: "POST",
          credentials: "same-origin",
          cache: "no-store",
          referrerPolicy: "no-referrer",
          headers: {
            "Content-Type": "application/json",
            Accept: "application/json",
            "Idempotency-Key": command,
            ...(registering ? csrfHeaders("POST") : { "X-Trstctl-Passkey-Flow": flow, ...localReauthenticationHeaders(prior) }),
          },
          body: JSON.stringify(body),
          signal: controller.signal,
        });
        if (!response.ok) {
          const key =
            response.status === 429 ? "auth.local.rateLimited" : registering && response.status === 401 ? "auth.passkey.freshLogin" : "auth.passkey.failed";
          throw new Error(translateNow(key));
        }
        return response;
      }
      const begun = await post("begin", crypto.randomUUID(), {});
      let id: string;
      let credential: Credential | null;
      if (registering) {
        const options: Challenge<PublicKeyCredentialCreationOptionsJSON> = await begun.json();
        id = options.challenge_id;
        credential = await navigator.credentials.create({
          publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options.publicKey),
          signal: controller.signal,
        });
      } else {
        const options: Challenge<PublicKeyCredentialRequestOptionsJSON> = await begun.json();
        id = options.challenge_id;
        credential = await navigator.credentials.get({
          publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey),
          signal: controller.signal,
        });
      }
      if (!(credential instanceof PublicKeyCredential)) throw new Error(translateNow("auth.passkey.failed"));
      await post("finish", id, { challenge_id: id, credential: credential.toJSON() });
      if (registering) {
        setMessage(translateNow("auth.passkey.added"));
      } else {
        if (await confirmLocalSession(prior)) window.location.assign(returnPath(returnTo));
        else setMessage(translateNow("auth.login.reauthMismatch"));
      }
    } catch (error) {
      if (!controller.signal.aborted) {
        const detail =
          error instanceof Error && [translateNow("auth.local.rateLimited"), translateNow("auth.passkey.freshLogin")].includes(error.message)
            ? error.message
            : translateNow("auth.passkey.failed");
        setMessage(detail);
      }
    } finally {
      pending.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <div className="space-y-2">
      <Button type="button" variant="outline" className="w-full" loading={busy} onClick={() => void start()}>
        {translateNow(registering ? "auth.passkey.add" : "auth.passkey.login")}
      </Button>
      {message && (
        <p role="status" className="text-caption">
          {message}
        </p>
      )}
    </div>
  );
}
