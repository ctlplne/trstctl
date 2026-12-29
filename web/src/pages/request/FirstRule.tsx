import { useState } from "react";
import { Link } from "react-router-dom";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { useAuth } from "@/auth/AuthProvider";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type Owner } from "@/lib/api";
import type { EndpointIssuer, ProfileRequest } from "@/lib/api-types.gen";
import { apiProblemMessage } from "@/lib/apiProblem";

/** The rule that a first certificate needs: names below the domains the person types, at most 90 days, for servers. */
export function firstRuleSpec(domains: string[], issuer: Pick<EndpointIssuer, "source" | "id"> | null): ProfileRequest {
  const spec: ProfileRequest["spec"] = {
    allowed_dns_suffixes: domains,
    allowed_ekus: ["serverAuth"],
    allowed_key_algorithms: ["ECDSA", "RSA"],
    min_ecdsa_bits: 256,
    min_rsa_bits: 2048,
    max_validity: "2160h",
    default_validity: "2160h",
  };
  if (issuer?.source === "private") spec.managed_ca_id = issuer.id;
  return { name: "first-rule", spec };
}

export function splitDomains(text: string): string[] {
  return [
    ...new Set(
      text
        .split(/[\s,]+/)
        .map((part) =>
          part
            .trim()
            .replace(/^\*?\./, "")
            .toLowerCase(),
        )
        .filter(Boolean),
    ),
  ];
}

/**
 * Offered where the request page finds no rule: makes the rule for the chosen authority and, when nobody owns
 * anything yet, an owner record for the person, then hands back so the request goes on. It stands inside the form
 * of the request, and a browser submits the page for a form within a form, so it is a group with its own button.
 */
export function FirstRule({ issuer, owners, onDone }: { issuer: EndpointIssuer | null; owners: Owner[]; onDone: (note: string) => void }) {
  const { t } = useTranslation();
  const { user } = useAuth();
  const [domains, setDomains] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function make() {
    const list = splitDomains(domains);
    if (list.length === 0) {
      setError(t("request.firstRule.needDomain"));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      if (owners.length === 0) {
        await api.createOwner({
          kind: "user",
          name: user?.email || user?.subject || "me",
          email: user?.email || undefined,
          application_id: list[0],
          environment: "production",
        });
      }
      const created = await api.createProfile(firstRuleSpec(list, issuer));
      onDone("version" in created ? t("request.firstRule.done") : t("request.firstRule.pending"));
    } catch (err) {
      setError(apiProblemMessage(err, t("request.firstRule.failed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div role="group" className="grid max-w-xl gap-3 rounded-panel border border-border p-comfortable" aria-labelledby="first-rule-heading">
      <h3 id="first-rule-heading" className="text-title font-semibold">
        {t("request.firstRule.title")}
      </h3>
      <p className="text-sm text-muted-foreground">{t("request.firstRule.body")}</p>
      <Field label={t("request.firstRule.domains")} required>
        {(control) => (
          <Input
            {...control}
            value={domains}
            onChange={(event) => setDomains(event.target.value)}
            onKeyDown={(event) => {
              if (event.key !== "Enter") return;
              event.preventDefault();
              if (!busy) void make();
            }}
            placeholder={t("request.firstRule.domainsExample")}
          />
        )}
      </Field>
      {error && (
        <p role="alert" className="text-sm text-destructive">
          {error}
        </p>
      )}
      <div className="flex flex-wrap items-center gap-3">
        <Button type="button" disabled={busy} onClick={() => void make()}>
          {t("request.firstRule.make")}
        </Button>
        <Link className="text-sm underline" to="/profiles">
          {t("request.configure.profiles")}
        </Link>
      </div>
    </div>
  );
}
