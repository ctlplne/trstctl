import { api, type PAMTarget } from "@/lib/api";
import { useApiQuery } from "@/lib/query";
import { useTranslation } from "@/i18n/I18nProvider";
import { singleOperatorQueryKey } from "@/components/SingleOperatorApproval";
import { Button } from "@/components/ui/button";

// A break-glass account is released only through emergency access, so nothing
// here applies to it. Checked-out accounts have no session of their own.
const CHECKOUT_TYPES = new Set(["windows_local", "account"]);

type Gap = { key: string; text: string; target?: PAMTarget };

/** What is still missing before the first request against these targets can
 * work. Each line goes away once it is done, and the whole list with the last
 * one. A setting the console could not read is left out rather than guessed. */
export function PAMTargetReadiness({ targets, canManage, onEdit }: { targets: PAMTarget[]; canManage: boolean; onEdit: (target: PAMTarget) => void }) {
  const { t } = useTranslation();
  const usable = targets.filter((target) => target.enabled && target.target_type !== "breakglass");
  const enabled = usable.length > 0;
  const templates = useApiQuery(["pam-templates"], api.pamTemplates, { enabled, retry: false });
  const folders = useApiQuery(["pam-folders"], api.pamFolders, { enabled, retry: false });
  const governance = useApiQuery(singleOperatorQueryKey, () => api.singleOperator(), { enabled, retry: false });

  const gaps: Gap[] = [];
  const approval = governance.data?.kinds?.find((kind) => kind.kind === "privileged_access");
  if (enabled && approval && !approval.others_who_decide.length && !(governance.data?.enabled && approval.may_approve_alone)) {
    gaps.push({ key: "approver", text: t("admin.access.ready.approver") });
  }
  for (const target of usable) {
    const id = `${target.target_type}/${target.id}`;
    const folder = folders.data?.items.find((item) => item.name === target.folder);
    const template = templates.data?.items.find((item) => item.id === folder?.template_id);
    if (target.source === "tenant" && templates.data && folders.data && !template) {
      gaps.push({ key: `template:${id}`, text: t("admin.access.ready.template", { target: id }), target });
    }
    if (CHECKOUT_TYPES.has(target.target_type)) continue;
    if (!target.allow_personal_sessions) gaps.push({ key: `personal:${id}`, text: t("admin.access.ready.personal", { target: id }), target });
    if (template?.require_recording && !target.gateway_agent_id) {
      gaps.push({ key: `gateway:${id}`, text: t("admin.access.ready.gateway", { target: id }), target });
    }
  }
  if (!gaps.length) return null;
  return (
    <div className="grid gap-2 rounded-panel border border-status-warning/30 bg-status-warning/10 p-3 text-sm">
      <h4 id="pam-ready-heading" className="font-semibold">
        {t("admin.access.ready.heading")}
      </h4>
      <ul aria-labelledby="pam-ready-heading" className="grid gap-1">
        {gaps.map((gap) => (
          <li key={gap.key} className="flex flex-wrap items-center justify-between gap-2">
            <span>{gap.text}</span>
            {canManage && gap.target && gap.target.source === "tenant" ? (
              <Button type="button" size="sm" variant="outline" onClick={() => onEdit(gap.target!)}>
                {t("admin.access.ready.fix", { id: gap.target.id })}
              </Button>
            ) : null}
          </li>
        ))}
      </ul>
    </div>
  );
}
