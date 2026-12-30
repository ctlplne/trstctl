// SPDX-License-Identifier: BUSL-1.1

import { useCallback, useEffect, useState } from "react";
import { ReadAccess } from "@/components/ReadAccess";
import { PageHeader } from "@/components/PageHeader";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import type { ADCSForest } from "@/lib/api-types.gen";
import { adcsForestsApi } from "../lib/adcsForestsApi";
import { Outcome, message } from "./adcsforests/common";
import { Forests } from "./adcsforests/Forests";
import { Programs } from "./adcsforests/Programs";

export function AdcsForests() {
  const { t } = useTranslation();
  return (
    <>
      <PageHeader title={t("nav.item.adcsForests")} description={t("adcsForests.description")} />
      <ReadAccess permission="discovery:read">
        <ForestMigration />
      </ReadAccess>
    </>
  );
}

function ForestMigration() {
  const { t } = useTranslation();
  const [forests, setForests] = useState<ADCSForest[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const reload = useCallback(() => {
    adcsForestsApi.forests().then(
      (page) => {
        setForests(page.items);
        setError(null);
      },
      (err: unknown) => setError(message(err)),
    );
  }, []);
  useEffect(reload, [reload]);
  return (
    <div className="grid gap-8">
      <Outcome error={error} />
      {!error ? (
        <>
          <div>
            <Button size="sm" variant="outline" onClick={reload}>
              {t("adcsForests.reload")}
            </Button>
          </div>
          <Forests forests={forests} onChange={reload} />
          <Programs forests={forests ?? []} />
        </>
      ) : null}
    </div>
  );
}
