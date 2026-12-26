import { useRef, useState } from "react";
import { Link } from "react-router-dom";
import { Dialog } from "@/components/Dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type IdentityProfileResult } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { useApiQuery } from "@/lib/query";

/** Changes the certificate profile that an identity's next issuance and renewals follow. It asks
 * the server what would change, shows that, and runs the same request once the person agrees. */
export function ChangeProfileDialog({ identity, onClose, onChanged }: { identity: { id: string; name: string }; onClose: () => void; onChanged?: () => void }) {
  const { t } = useTranslation();
  // Suggestions only: a person who may not list the profiles can still type a name, and the server checks it.
  const profiles = useApiQuery(["identity-profile-choices"], () => api.profiles(), { retry: false });
  const [profile, setProfile] = useState("");
  const [reason, setReason] = useState("");
  const [preview, setPreview] = useState<IdentityProfileResult | null>(null);
  const [done, setDone] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [waiting, setWaiting] = useState<string | null>(null);
  // One key for the change itself: the same command goes on after its approval.
  const changeKey = useRef<string | null>(null);
  const profileRef = useRef<HTMLInputElement>(null);
  const ready = profile.trim() !== "" && reason.trim() !== "";

  async function send(review: boolean) {
    setBusy(true);
    setError(null);
    setWaiting(null);
    if (!review) changeKey.current ??= newIdempotencyKey();
    try {
      const result = await api.changeIdentityProfile(
        identity.id,
        { profile_name: profile.trim(), reason: reason.trim(), preview: review },
        review ? newIdempotencyKey() : (changeKey.current ?? newIdempotencyKey()),
      );
      setPreview(result);
      setDone(!review);
      if (!review) onChanged?.();
    } catch (err) {
      const reason = apiProblemMessage(err, t("identityProfile.failed"));
      const pending = /approval_required:identity_profile request_id=([0-9a-f-]{36})/.exec(reason);
      if (pending) setWaiting(pending[1]);
      else {
        changeKey.current = null;
        setError(reason);
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog
      open
      onClose={onClose}
      titleId="identity-profile-title"
      initialFocusRef={profileRef}
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      overlayClassName="absolute inset-0 bg-black/55"
      panelClassName="relative max-h-[calc(100dvh-2rem)] w-full max-w-lg overflow-y-auto rounded-panel border border-border bg-card p-4 text-sm shadow-elevation2"
    >
      <h2 id="identity-profile-title" className="text-title font-semibold">
        {t("identityProfile.title", { name: identity.name })}
      </h2>
      <p className="mt-1 text-muted-foreground">{t("identityProfile.intro")}</p>
      <label className="mt-3 grid gap-1 font-medium" htmlFor="identity-profile-name">
        {t("identityProfile.profile")}
        <Input
          id="identity-profile-name"
          ref={profileRef}
          list="identity-profile-choices"
          autoComplete="off"
          className="font-normal"
          value={profile}
          disabled={done}
          onChange={(event) => {
            setProfile(event.target.value);
            setPreview(null);
            setWaiting(null);
            changeKey.current = null;
          }}
        />
      </label>
      <datalist id="identity-profile-choices">
        {(profiles.data ?? []).map((choice) => (
          <option key={choice.id} value={choice.name} />
        ))}
      </datalist>
      <label className="mt-3 grid gap-1 font-medium" htmlFor="identity-profile-reason">
        {t("identityProfile.reason")}
        <Textarea
          id="identity-profile-reason"
          className="min-h-20 font-normal"
          value={reason}
          disabled={done}
          onChange={(event) => {
            setReason(event.target.value);
            setWaiting(null);
            changeKey.current = null;
          }}
        />
      </label>
      {preview && (
        <div className="mt-3 rounded-control border border-border bg-muted/20 p-3">
          <p className="font-semibold">{done ? t("identityProfile.done") : t("identityProfile.willChange")}</p>
          <ul className="mt-1 list-disc space-y-1 ps-5 text-muted-foreground">
            {preview.steps.map((step) => (
              <li key={step}>{step}</li>
            ))}
          </ul>
          {preview.approval_required && <p className="mt-2 text-status-warning">{t("identityProfile.approval")}</p>}
          {!done && preview.change_approval_required && <p className="mt-2 text-status-warning">{t("identityProfile.changeApproval")}</p>}
        </div>
      )}
      {waiting && (
        <p role="status" className="mt-3 text-status-warning">
          {t("identityProfile.waiting", { request: waiting })}{" "}
          <Link className="text-brand-accent underline" to="/approvals">
            {t("identityProfile.openApprovals")}
          </Link>
        </p>
      )}
      {error && (
        <p role="alert" className="mt-3 font-medium text-risk-critical">
          {error}
        </p>
      )}
      <div className="mt-4 flex flex-wrap gap-2">
        {!done && !preview && (
          <Button type="button" size="sm" loading={busy} disabled={!ready} onClick={() => void send(true)}>
            {t("identityProfile.review")}
          </Button>
        )}
        {!done && preview && preview.changed && (
          <Button type="button" size="sm" loading={busy} onClick={() => void send(false)}>
            {t("identityProfile.confirm")}
          </Button>
        )}
        <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={onClose}>
          {done ? t("identityProfile.close") : t("identityProfile.cancel")}
        </Button>
      </div>
    </Dialog>
  );
}
