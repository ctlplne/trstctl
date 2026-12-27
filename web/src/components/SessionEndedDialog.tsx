import { useEffect, useRef, useState } from "react";
import { Dialog } from "@/components/Dialog";
import { REAUTH_CHANNEL, REAUTH_MESSAGE, REAUTH_WINDOW } from "@/components/ReauthenticationNotice";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";

const SIGN_IN_PATH = `/login?${new URLSearchParams({ return_to: "/reauthenticated" }).toString()}`;

/** The sign-in prompt over a page whose session ended. The page stays as it was, so nothing that
 * was typed is lost, and nothing is sent again by itself. */
export function SessionEndedDialog({ onSignedIn }: { onSignedIn: () => void }) {
  const { t } = useTranslation();
  const [blocked, setBlocked] = useState(false);
  const signIn = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    const isReport = (data: unknown) => (data as { type?: unknown } | null)?.type === REAUTH_MESSAGE;
    function onMessage(event: MessageEvent) {
      if (event.origin === window.location.origin && isReport(event.data)) onSignedIn();
    }
    window.addEventListener("message", onMessage);
    const channel = typeof BroadcastChannel !== "undefined" ? new BroadcastChannel(REAUTH_CHANNEL) : null;
    if (channel) channel.onmessage = (event: MessageEvent) => isReport(event.data) && onSignedIn();
    return () => {
      window.removeEventListener("message", onMessage);
      channel?.close();
    };
  }, [onSignedIn]);

  return (
    <Dialog
      open
      onClose={() => {}}
      closeOnBackdropClick={false}
      titleId="session-ended-title"
      descriptionId="session-ended-body"
      initialFocusRef={signIn}
      role="alertdialog"
    >
      <h2 id="session-ended-title" className="text-title font-semibold">
        {t("session.ended.title")}
      </h2>
      <p id="session-ended-body">{t("session.ended.body")}</p>
      {blocked ? (
        <p>
          {t("auth.reauth.popupBlocked")}{" "}
          <a href={SIGN_IN_PATH} target="_blank" rel="noreferrer" className="underline">
            {t("auth.reauth.openTab")}
          </a>
        </p>
      ) : null}
      <div className="flex justify-end">
        <Button ref={signIn} type="button" onClick={() => setBlocked(window.open(SIGN_IN_PATH, REAUTH_WINDOW, "popup,width=520,height=720") === null)}>
          {t("auth.reauth.action")}
        </Button>
      </div>
    </Dialog>
  );
}
