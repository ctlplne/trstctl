import { RefreshCw } from "lucide-react";
import { PageHeader } from "@/components/PageHeader";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import type { Me } from "@/lib/api";

/** Shown in place of every page to someone who is signed in but has no role. An
 * identity provider vouches for who a person is; only an administrator here decides
 * what they may see, and needs their exact user ID to do it. */
export function NoRoleYet({ user }: { user: Me }) {
  const { t } = useTranslation();
  return (
    <section aria-labelledby="no-role-heading">
      <PageHeader
        titleId="no-role-heading"
        title={t("access.noRole.title")}
        description={t("access.noRole.description", { name: user.email || user.subject || "" })}
        technicalDetails={t("access.noRole.technical")}
      />
      <section className="ui-panel p-comfortable" aria-labelledby="no-role-ask-heading">
        <h2 id="no-role-ask-heading" className="text-title font-semibold">
          {t("access.noRole.askTitle")}
        </h2>
        <p className="mt-2 max-w-3xl text-body text-muted-foreground">{t("access.noRole.askBody")}</p>
        <p className="mt-4 text-caption text-muted-foreground">
          {t("access.noRole.userId")}
          <code className="mt-1 block select-all break-all text-body text-foreground">{user.subject}</code>
        </p>
        <Button type="button" variant="outline" className="mt-4" onClick={() => window.location.reload()}>
          <RefreshCw className="h-4 w-4" aria-hidden="true" />
          {t("access.noRole.check")}
        </Button>
      </section>
    </section>
  );
}
