import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { useTranslation } from "@/i18n/I18nProvider";
import type { MCPFinding, MCPToolCall } from "@/lib/api-types.gen";

const promotion = "rest_preview_secret_promotion";
const restore = "rest_preview_secret_restore";
export const projectSlug = /^[a-z0-9][a-z0-9-]{0,62}$/;
export const initialProject = { project: "", from: "", to: "", folder: "", at: "" };
type Inputs = typeof initialProject;

function relativeFolder(path: string) {
  return (
    !path ||
    (path.trim() === path &&
      new TextEncoder().encode(path).length <= 256 &&
      path.split("/").every((part) => part !== "" && part !== "." && part !== ".." && !/\p{Cc}/u.test(part)))
  );
}
function utc(input: string) {
  // Some datetime-local controls keep a zero millisecond suffix on whole seconds.
  const value = input.replace(/(:\d{2}:\d{2})\.000$/, "$1");
  if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d(?::\d\d)?$/.test(value)) return null;
  const stamp = value.length === 16 ? value + ":00Z" : value + "Z";
  const time = Date.parse(stamp);
  return Number.isFinite(time) && time <= Date.now() && new Date(time).toISOString().replace(".000Z", "Z") === stamp ? stamp : null;
}
export function projectArgs(tool: string, f: Inputs): MCPToolCall | null {
  if (!projectSlug.test(f.project) || !projectSlug.test(f.from) || !relativeFolder(f.folder)) return null;
  const path_params = { project: f.project };
  const folder = f.folder ? { folder: f.folder } : {};
  if (tool === promotion) return projectSlug.test(f.to) && f.from !== f.to ? { path_params, body: { from: f.from, to: f.to, ...folder } } : null;
  const at = utc(f.at);
  return tool === restore && at ? { path_params, body: { environment: f.from, at, ...folder } } : null;
}

export function ProjectPreviewFields({
  tool,
  fields: f,
  loading,
  onChange,
}: {
  tool: string;
  fields: Inputs;
  loading: boolean;
  onChange: (fields: Inputs) => void;
}) {
  const { t } = useTranslation();
  const input = (key: keyof Inputs, label: string, description?: string, error?: string) => (
    <Field label={label} description={description} error={error} required={key !== "folder"}>
      {(control) => (
        <Input
          {...control}
          disabled={loading}
          type={key === "at" ? "datetime-local" : "text"}
          step={key === "at" ? 1 : undefined}
          autoComplete="off"
          required={key !== "folder"}
          value={f[key]}
          onChange={(event) => onChange({ ...f, [key]: event.target.value })}
        />
      )}
    </Field>
  );
  return (
    <>
      {input("project", t("assistant.project.slug"), t("assistant.project.slugHint"))}
      {input("from", t(tool === restore ? "assistant.project.environment" : "assistant.project.from"))}
      {tool === restore
        ? input("at", t("assistant.project.at"), t("assistant.project.atHint"), f.at && !utc(f.at) ? t("assistant.project.invalidTime") : undefined)
        : input("to", t("assistant.project.to"), undefined, f.to && f.to === f.from ? t("assistant.project.different") : undefined)}
      {input(
        "folder",
        t("assistant.project.folder"),
        t("assistant.project.folderHint"),
        relativeFolder(f.folder) ? undefined : t("assistant.project.invalidPath"),
      )}
    </>
  );
}

const restoreCounts = ["changes", "restore", "restore_deleted", "unchanged", "created_since", "blocked"] as const;
const promotionCounts = ["changes", "create", "update", "unchanged", "target_only_listed", "blocked"] as const;
export function ProjectReadFields({ tool, finding }: { tool: string; finding: MCPFinding }) {
  const { t } = useTranslation();
  const counts =
    tool === restore && finding.kind === "secret_restore_preview"
      ? restoreCounts
      : tool === promotion && finding.kind === "secret_promotion_preview"
        ? promotionCounts
        : null;
  if (!counts) return null;
  return counts.map((key) => {
    const value = finding.attributes?.[key];
    return (
      <div className="min-w-0" key={key}>
        <dt className="text-caption text-muted-foreground">{t(`assistant.project.${key}`)}</dt>
        <dd className="break-all text-body">{typeof value === "string" && /^(0|[1-9][0-9]*)$/.test(value) ? value : t("assistant.project.unknown")}</dd>
      </div>
    );
  });
}
