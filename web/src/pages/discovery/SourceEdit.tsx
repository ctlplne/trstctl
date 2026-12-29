// SPDX-License-Identifier: BUSL-1.1

import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type DiscoverySource, type DiscoverySourceRequest } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";

/** trstctl keeps the sources of its own weak-key audit and of the agents' inventories itself. */
export function editableSource(source: DiscoverySource): source is DiscoverySource & { kind: DiscoverySourceRequest["kind"] } {
  return source.kind !== "weak_key_audit" && source.kind !== "agent" && !source.name.startsWith("agent:");
}

/** SourceEdit changes a saved source, starting from its present values. The list of addresses
 * of a network or SSH source has its own box; every other setting stays as written. */
export function SourceEdit({ source, onSaved, onCancel }: { source: DiscoverySource; onSaved: () => Promise<void> | void; onCancel: () => void }) {
  const { t } = useTranslation();
  const present = (source.config ?? {}) as Record<string, unknown>;
  const hasTargets = Array.isArray(present.targets);
  const [name, setName] = useState(source.name);
  const [targets, setTargets] = useState(hasTargets ? (present.targets as string[]).join("\n") : "");
  const [settings, setSettings] = useState(() => {
    const others = { ...present };
    if (hasTargets) delete others.targets;
    return JSON.stringify(others, null, 2);
  });
  const kind = editableSource(source) ? source.kind : undefined;
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function save(event: FormEvent) {
    event.preventDefault();
    if (!kind) return;
    let config: Record<string, unknown>;
    try {
      config = JSON.parse(settings) as Record<string, unknown>;
    } catch {
      setError(t("discovery.sourceEdit.invalidSettings"));
      return;
    }
    if (hasTargets)
      config.targets = targets
        .split(/[\n,]/)
        .map((target) => target.trim())
        .filter(Boolean);
    setSaving(true);
    setError(null);
    try {
      await api.updateDiscoverySource(source.id, { name: name.trim(), kind, config, edit_revision: source.edit_revision });
      await onSaved();
    } catch (err) {
      setError(apiProblemMessage(err, t("discovery.sourceEdit.failed")));
    } finally {
      setSaving(false);
    }
  }

  return (
    <form
      aria-label={t("discovery.sourceEdit.heading", { name: source.name })}
      className="ui-panel grid gap-3 p-comfortable"
      onSubmit={(event) => void save(event)}
    >
      <h3 className="text-title font-semibold">{t("discovery.sourceEdit.heading", { name: source.name })}</h3>
      <p className="text-sm text-muted-foreground">{t("discovery.sourceEdit.help")}</p>
      <Field label={t("discovery.sourceEdit.name")}>
        {(control) => <Input {...control} value={name} onChange={(event) => setName(event.target.value)} required />}
      </Field>
      {hasTargets ? (
        <Field label={t("discovery.sourceEdit.targets")}>
          {(control) => <Textarea {...control} rows={6} value={targets} onChange={(event) => setTargets(event.target.value)} />}
        </Field>
      ) : null}
      <Field label={t("discovery.sourceEdit.settings")}>
        {(control) => <Textarea {...control} rows={8} className="font-mono text-xs" value={settings} onChange={(event) => setSettings(event.target.value)} />}
      </Field>
      {error ? (
        <p role="alert" className="text-sm text-status-danger">
          {error}
        </p>
      ) : null}
      <div className="flex gap-2">
        <Button type="submit" disabled={saving}>
          {t("discovery.sourceEdit.save")}
        </Button>
        <Button type="button" variant="ghost" onClick={onCancel}>
          {t("discovery.sourceEdit.cancel")}
        </Button>
      </div>
    </form>
  );
}
