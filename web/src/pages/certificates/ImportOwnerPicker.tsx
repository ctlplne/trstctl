import { useMemo, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import type { Owner } from "@/lib/api";

const pageSize = 5;

type Props = {
  contacts: Owner[] | null;
  query: string;
  ownerID: string;
  selected?: Owner;
  invalidID: boolean;
  onSearch: (query: string) => void;
  onSelect: (id: string) => void;
};

// Name search never populates the request. Only an explicit choice or an
// exact ID sets owner_id, even if one name happens to match today.
export function ImportOwnerPicker({ contacts, query, ownerID, selected, invalidID, onSearch, onSelect }: Props) {
  const { t, formatNumber } = useTranslation();
  const input = useRef<HTMLInputElement>(null);
  const [offset, setOffset] = useState(0);
  const term = query.trim().toLowerCase();
  const matches = useMemo(() => {
    if (!contacts || !term) return [];
    return contacts.filter((owner) => [owner.name, owner.service, owner.environment, owner.id].some((value) => value?.toLowerCase().includes(term)));
  }, [contacts, term]);
  const prefix = ownerID.trim();
  const suggestions = prefix && !selected ? contacts?.filter((owner) => owner.id.startsWith(prefix)).slice(0, pageSize) : [];
  const page = matches.slice(offset, offset + pageSize);
  const hasNext = offset + page.length < matches.length;
  return (
    <div className="grid min-w-0 gap-3">
      {contacts && (
        <div className="grid min-w-0 gap-1 text-sm">
          <label className="font-medium" htmlFor="cert-owner-search">
            {t("certificates.ingest.findOwner")}
          </label>
          <input
            id="cert-owner-search"
            type="search"
            ref={input}
            value={query}
            autoComplete="off"
            aria-describedby="cert-owner-hint"
            onChange={(e) => {
              setOffset(0);
              onSearch(e.target.value);
            }}
            className="min-w-0 rounded-md border border-border bg-background px-3 py-2"
          />
          <p id="cert-owner-hint" className="text-muted-foreground">
            {t("certificates.ingest.ownerHint")}
          </p>
          {term && (
            <>
              <p className="font-medium">
                {page.length
                  ? t("certificates.ingest.ownerMatches", {
                      first: formatNumber(offset + 1),
                      last: formatNumber(offset + page.length),
                      total: formatNumber(matches.length),
                    })
                  : t("certificates.ingest.noOwnerMatch")}
              </p>
              {page.map((owner) => (
                <button
                  key={owner.id}
                  type="button"
                  className="grid min-w-0 gap-1 rounded-control border p-3 text-start wrap-anywhere hover:bg-muted focus-visible:ring-2"
                  onClick={() => {
                    onSelect(owner.id);
                    input.current?.focus();
                  }}
                >
                  <span className="font-medium">{t("certificates.ingest.chooseOwner", { name: owner.name })}</span>
                  <span>{[owner.service, owner.environment].filter(Boolean).join(" · ")}</span>
                  <code className="text-xs">{owner.id}</code>
                </button>
              ))}
              {(offset > 0 || hasNext) && (
                <div className="flex flex-wrap gap-2">
                  <Button type="button" size="sm" variant="outline" disabled={!offset} onClick={() => setOffset(offset - pageSize)}>
                    {t("certificates.ingest.previousOwners")}
                  </Button>
                  <Button type="button" size="sm" variant="outline" disabled={!hasNext} onClick={() => setOffset(offset + pageSize)}>
                    {t("certificates.ingest.nextOwners")}
                  </Button>
                </div>
              )}
            </>
          )}
        </div>
      )}
      <label className="grid min-w-0 gap-1 text-sm font-medium" htmlFor="cert-owner">
        {t("source.owner.id.1611f5e055")}
        <input
          id="cert-owner"
          value={ownerID}
          onChange={(event) => onSelect(event.target.value)}
          list="cert-owner-options"
          aria-invalid={invalidID}
          aria-describedby={invalidID ? "cert-owner-invalid" : undefined}
          className="min-w-0 rounded-md border border-border bg-background px-3 py-2 font-mono text-sm font-normal"
          placeholder={t("source.optional.ec91fdd925")}
        />
      </label>
      <datalist id="cert-owner-options">
        {suggestions?.map((owner) => (
          <option key={owner.id} value={owner.id} />
        ))}
      </datalist>
      {invalidID && (
        <p id="cert-owner-invalid" className="text-sm text-risk-critical">
          {t("certificates.ingest.exactOwnerID")}
        </p>
      )}
      {selected && (
        <p className="grid min-w-0 gap-1 text-sm wrap-anywhere">
          <strong>{selected.name}</strong>
          <code>{selected.id}</code>
        </p>
      )}
    </div>
  );
}
