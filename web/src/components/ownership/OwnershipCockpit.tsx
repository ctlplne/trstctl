import { OwnershipAssignmentDialog } from "./OwnershipAssignmentDialog";
import { OwnerExpiryCheck } from "./OwnerExpiryCheck";
import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { type Owner, type OwnershipAttribution, type OwnershipAttributionItem, type UnownedQueue } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/select";
import { Input } from "@/components/ui/input";
import { Eyebrow } from "@/components/typography";
import { useTranslation } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";

interface OwnershipCockpitProps {
  canWrite: boolean;
  requestedCertificate?: string;
  owners: Owner[];
  attribution: OwnershipAttribution;
  readiness?: UnownedQueue;
  onCreateOwner: (kind?: Owner["kind"]) => void;
  onEditOwner: (owner: Owner) => void;
  onAttestOwner: (owner: Owner) => void;
  attestingID: string | null;
}

type QueueScope = "gaps" | "all" | "certificate-people";
const queuePageSize = 25;

function routeFor(owner: Owner): string[] {
  return [owner.email?.trim() ?? "", ...(owner.escalation_chain ?? []).map((entry) => entry.trim())].filter(Boolean);
}

function hierarchyKey(owner: Owner): string {
  return owner.business_unit?.trim() || "Business unit not recorded";
}

function readinessLabelKey(reason: string | undefined): MessageKey {
  switch (reason) {
    case "no_owner":
      return "owners.cockpit.reason.noOwner";
    case "owner_missing_application_model":
      return "owners.cockpit.reason.missingScope";
    case "ownership_never_attested":
      return "owners.cockpit.reason.neverReviewed";
    case "ownership_attestation_stale":
      return "owners.cockpit.reason.staleReview";
    default:
      return "owners.cockpit.reason.noEffectiveOwner";
  }
}

export function OwnershipCockpit(props: OwnershipCockpitProps) {
  const { t, formatDate } = useTranslation();
  const [selected, setSelected] = useState<Set<string>>(() => new Set());
  const [assignmentOpen, setAssignmentOpen] = useState(false);
  const requested = props.requestedCertificate === undefined ? "" : `certificate/${props.requestedCertificate}`;
  const [queueScope, setQueueScope] = useState<QueueScope>(requested ? "all" : "gaps");
  const [queueOwner, setQueueOwner] = useState("all");
  const [queueSearch, setQueueSearch] = useState(requested);
  const searchInput = useRef<HTMLInputElement>(null);
  const targeted = !!requested && queueSearch === requested && queueScope === "all";
  useEffect(() => {
    if (requested) searchInput.current?.focus();
  }, [requested]);
  const [queuePage, setQueuePage] = useState(0);

  const items = useMemo(() => props.attribution.items ?? [], [props.attribution.items]);
  const gaps = useMemo(() => items.filter((item) => item.attribution_status === "orphaned"), [items]);
  // A team assignment still has value. It cannot prove which human will
  // respond. Keep source records distinct, even for identical DNS names.
  const missingPeople = useMemo(
    () => items.filter((item) => item.kind === "certificate" && (item.attribution_status === "orphaned" || item.owner?.kind !== "user")),
    [items],
  );
  // A person looks for certificates, and one certificate found in several places is one
  // certificate. Records that share a fingerprint are counted once, with their places.
  const gapAnswer = useMemo(() => {
    // A certificate that only a scan has found is not in the inventory, which counts the
    // certificates that lack an owner. It is one of the other credentials here.
    const certificates = new Set(gaps.filter((item) => item.fingerprint && item.source !== "discovery_finding").map((item) => item.fingerprint));
    const places = gaps.filter((item) => item.fingerprint && certificates.has(item.fingerprint)).length;
    const others = gaps.length - places;
    if (certificates.size === 0) return gaps.length === 1 ? t("owners.cockpit.answer.one") : t("owners.cockpit.answer.gaps", { count: String(gaps.length) });
    // Each certificate in one place needs no word about places.
    if (places === certificates.size && certificates.size > 1)
      return t(others > 0 ? "owners.cockpit.answer.certsOnceAndOthers" : "owners.cockpit.answer.certsOnce", { certs: String(certificates.size) });
    if (places === 1 && others > 0) return t("owners.cockpit.answer.certSingleAndOthers");
    if (others > 0)
      return certificates.size === 1
        ? t("owners.cockpit.answer.certOneAndOthers", { places: String(places) })
        : t("owners.cockpit.answer.certsAndOthers", { certs: String(certificates.size), places: String(places) });
    if (certificates.size === 1) return places === 1 ? t("owners.cockpit.answer.certSingle") : t("owners.cockpit.answer.certOne", { places: String(places) });
    return t("owners.cockpit.answer.certs", { certs: String(certificates.size), places: String(places) });
  }, [gaps, t]);
  const peopleOnly = queueScope === "certificate-people" || targeted;
  const assetsByOwner = useMemo(() => {
    const counts = new Map<string, number>();
    for (const item of items) {
      if (item.owner) counts.set(item.owner.id, (counts.get(item.owner.id) ?? 0) + 1);
    }
    return counts;
  }, [items]);
  const activeOwners = useMemo(() => props.owners.filter((owner) => (assetsByOwner.get(owner.id) ?? 0) > 0), [assetsByOwner, props.owners]);
  const hierarchy = useMemo(() => {
    const groups = new Map<string, Owner[]>();
    // A new owner has no asset yet and still belongs here.
    for (const owner of props.owners) {
      const key = hierarchyKey(owner);
      groups.set(key, [...(groups.get(key) ?? []), owner]);
    }
    return Array.from(groups.entries()).sort(([left], [right]) => left.localeCompare(right));
  }, [props.owners]);
  const reviewGaps = activeOwners.filter((owner) => !owner.ownership_current).length;
  const routeGaps = activeOwners.filter((owner) => routeFor(owner).length === 0).length;
  const readinessByIdentityID = useMemo(() => new Map((props.readiness?.items ?? []).map((item) => [item.identity_id, item])), [props.readiness?.items]);
  const queueItems = useMemo(() => {
    const scoped = queueScope === "gaps" ? gaps : queueScope === "certificate-people" ? missingPeople : items;
    const byOwner =
      queueOwner === "all" ? scoped : queueOwner === "unowned" ? scoped.filter((item) => !item.owner) : scoped.filter((item) => item.owner?.id === queueOwner);
    if (targeted) return byOwner.filter((item) => item.kind === "certificate" && item.id === requested);
    const query = queueSearch.trim().toLocaleLowerCase();
    return query
      ? byOwner.filter((item) => [item.display_name, item.id, item.kind, item.owner?.name ?? ""].some((value) => value.toLocaleLowerCase().includes(query)))
      : byOwner;
  }, [gaps, items, missingPeople, targeted, requested, queueOwner, queueScope, queueSearch]);
  const lastQueuePage = Math.max(0, Math.ceil(queueItems.length / queuePageSize) - 1);
  const visibleQueuePage = Math.min(queuePage, lastQueuePage);
  const queueStart = visibleQueuePage * queuePageSize;
  const visibleQueueItems = queueItems.slice(queueStart, queueStart + queuePageSize);
  const selectedItems = items.filter((item) => selected.has(item.id));
  const selectedIncludesReassignment = selectedItems.some((item) => item.owner);

  function openAssignment(itemsToAssign: OwnershipAttributionItem[]) {
    setSelected(new Set(itemsToAssign.map((item) => item.id)));
    setAssignmentOpen(true);
  }

  return (
    <section aria-label={t("owners.cockpit.ariaLabel")} className="space-y-4">
      <div className="ui-panel grid gap-4 p-comfortable">
        <div className="grid gap-1">
          <Eyebrow as="p">{t("owners.cockpit.eyebrow")}</Eyebrow>
          <h2 id="ownership-operations-heading" className="text-title font-semibold">
            {items.length === 0
              ? t("owners.design.statusEmpty")
              : gaps.length === 0
                ? missingPeople.length
                  ? t("owners.cockpit.answer.needPerson")
                  : t("owners.cockpit.answer.complete")
                : gapAnswer}
          </h2>
          <p className="max-w-3xl text-sm text-muted-foreground">{t("owners.cockpit.answer.body")}</p>
          {props.attribution.complete === false ? (
            <p role="status" className="max-w-3xl text-sm text-risk-critical">
              {t("owners.cockpit.incomplete", { sources: (props.attribution.truncated_sources ?? []).join(", ").replaceAll("_", " ") })}
            </p>
          ) : null}
          <div className="flex flex-wrap items-center gap-3">
            {missingPeople.length > 0 && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => {
                  setQueueScope("certificate-people");
                  setQueueOwner("all");
                  setQueueSearch("");
                  setQueuePage(0);
                  setSelected(new Set());
                  document.getElementById("ownership-queue-scope")?.focus();
                }}
              >
                {t("owners.cockpit.reviewPeople")}
              </Button>
            )}
            <Link to="/notifications" className="text-sm underline">
              {t("owners.cockpit.checkDelivery")}
            </Link>
          </div>
        </div>
        <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
          {[
            ["known-assets", t("owners.cockpit.metric.known"), items.length],
            ["owner-gaps", t("owners.cockpit.metric.unowned"), gaps.length],
            ["review-gaps", t("owners.cockpit.metric.review"), reviewGaps],
            ["route-gaps", t("owners.cockpit.metric.route"), routeGaps],
          ].map(([id, label, value]) => (
            <div key={String(id)} className="rounded-control border border-border bg-background/70 p-3">
              <p className="text-caption text-muted-foreground">{label}</p>
              <p className="mt-1 text-metric font-semibold tabular-nums" data-metric={id}>
                {value}
              </p>
            </div>
          ))}
        </div>
      </div>

      <section aria-labelledby="accountability-hierarchy-heading" className="ui-panel space-y-4 p-comfortable">
        <div className="grid gap-1">
          <h3 id="accountability-hierarchy-heading" className="text-title font-semibold">
            {t("owners.cockpit.hierarchy.title")}
          </h3>
          <p className="max-w-3xl text-sm text-muted-foreground">{t("owners.cockpit.hierarchy.body")}</p>
        </div>
        {hierarchy.length === 0 ? (
          <div className="rounded-control border border-dashed border-border p-4 text-sm text-muted-foreground">{t("owners.cockpit.hierarchy.empty")}</div>
        ) : (
          <div className="grid gap-3 xl:grid-cols-2">
            {hierarchy.map(([businessUnit, owners]) => (
              <section key={businessUnit} className="rounded-control border border-border bg-background/60 p-4">
                <p className="text-caption text-muted-foreground">{t("owners.cockpit.hierarchy.businessUnit")}</p>
                <h4 className="mt-1 text-body font-semibold">{businessUnit}</h4>
                <div className="mt-3 grid gap-3">
                  {owners.map((owner) => {
                    const route = routeFor(owner);
                    const count = assetsByOwner.get(owner.id) ?? 0;
                    return (
                      <article key={owner.id} className="rounded-control border border-border bg-card p-3">
                        <div className="flex flex-wrap items-start justify-between gap-2">
                          <div>
                            <p className="font-semibold">{owner.name}</p>
                            <p className="text-caption text-muted-foreground">
                              {owner.kind} · {owner.service || owner.application_id || t("owners.cockpit.scope.unrecorded")} ·{" "}
                              {owner.environment || t("owners.cockpit.scope.unrecorded")}
                            </p>
                          </div>
                          <p className="text-caption font-medium">{t("owners.cockpit.assets", { count: String(count) })}</p>
                        </div>
                        <dl className="mt-3 grid gap-2 text-sm">
                          <div>
                            <dt className="text-caption text-muted-foreground">{t("owners.cockpit.route")}</dt>
                            <dd className={route.length === 0 ? "font-medium text-risk-critical" : "wrap-break-word"}>
                              {route.length === 0 ? t("owners.cockpit.route.missing") : route.join(" → ")}
                            </dd>
                          </div>
                          <div>
                            <dt className="text-caption text-muted-foreground">{t("owners.cockpit.review")}</dt>
                            <dd className={owner.ownership_current ? "text-status-success" : "font-medium text-risk-critical"}>
                              {owner.ownership_current
                                ? owner.ownership_attestation_due_at
                                  ? t("owners.cockpit.review.current", { date: formatDate(owner.ownership_attestation_due_at) })
                                  : t("owners.readiness.currentNoDate")
                                : owner.ownership_attested
                                  ? t("owners.readiness.due")
                                  : t("owners.readiness.needsAttestation")}
                            </dd>
                          </div>
                        </dl>
                        {props.canWrite && (
                          <div className="mt-3 flex flex-wrap gap-2">
                            <Button type="button" size="sm" variant="outline" onClick={() => props.onEditOwner(owner)}>
                              {t("parity.edit_530164")}
                            </Button>
                            {count > 0 && (
                              <Button
                                type="button"
                                size="sm"
                                variant="outline"
                                onClick={() => openAssignment(items.filter((item) => item.owner?.id === owner.id).slice(0, 100))}
                              >
                                {t("owners.role.reassignAll")}
                              </Button>
                            )}
                            <Button
                              type="button"
                              size="sm"
                              variant="outline"
                              disabled={!owner.ownership_complete || props.attestingID === owner.id}
                              onClick={() => props.onAttestOwner(owner)}
                            >
                              {owner.ownership_attested ? t("owners.readiness.reattest") : t("owners.readiness.attest")}
                            </Button>
                          </div>
                        )}
                      </article>
                    );
                  })}
                </div>
              </section>
            ))}
          </div>
        )}
      </section>

      <section aria-labelledby="ownership-action-heading" className="ui-panel space-y-3 overflow-hidden">
        <div className="flex flex-wrap items-start justify-between gap-3 px-4 pt-4">
          <div>
            <h3 id="ownership-action-heading" className="text-title font-semibold">
              {t("owners.cockpit.queue.title")}
            </h3>
            <p className="mt-1 max-w-3xl text-sm text-muted-foreground">
              {!props.canWrite ? t("owners.viewerQueue") : peopleOnly ? t("owners.cockpit.queue.peopleHelp") : t("owners.cockpit.queue.body")}
            </p>
          </div>
          <div className="grid gap-2 sm:grid-cols-2">
            <label className="grid gap-1 text-caption font-medium sm:col-span-2" htmlFor="ownership-queue-search">
              {t("owners.cockpit.queue.search")}
              <Input
                ref={searchInput}
                id="ownership-queue-search"
                type="search"
                value={queueSearch}
                onChange={(event) => {
                  setQueueSearch(event.target.value);
                  setQueuePage(0);
                  setSelected(new Set());
                }}
              />
            </label>
            <label className="grid gap-1 text-caption font-medium" htmlFor="ownership-queue-scope">
              {t("owners.cockpit.queue.scope")}
              <Select
                id="ownership-queue-scope"
                className="min-w-40 font-normal"
                value={queueScope}
                onChange={(event) => {
                  setQueueScope(event.target.value as QueueScope);
                  setQueuePage(0);
                  setSelected(new Set());
                }}
              >
                <option value="gaps">{t("owners.cockpit.queue.scope.gaps")}</option>
                <option value="certificate-people">{t("owners.cockpit.queue.scope.people")}</option>
                <option value="all">{t("owners.cockpit.queue.scope.all")}</option>
              </Select>
            </label>
            <label className="grid gap-1 text-caption font-medium" htmlFor="ownership-queue-owner">
              {t("owners.cockpit.queue.ownerFilter")}
              <Select
                id="ownership-queue-owner"
                className="min-w-40 font-normal"
                value={queueOwner}
                onChange={(event) => {
                  setQueueOwner(event.target.value);
                  setQueuePage(0);
                  setSelected(new Set());
                }}
              >
                <option value="all">{t("owners.cockpit.queue.ownerFilter.all")}</option>
                <option value="unowned">{t("owners.cockpit.queue.ownerFilter.unowned")}</option>
                {props.owners.map((owner) => (
                  <option key={owner.id} value={owner.id}>
                    {owner.name}
                  </option>
                ))}
              </Select>
            </label>
            {props.canWrite && (
              <Button className="sm:col-span-2" type="button" disabled={selectedItems.length === 0} onClick={() => openAssignment(selectedItems)}>
                {selectedIncludesReassignment
                  ? selectedItems.length === 1
                    ? t("owners.cockpit.assignment.reassignSelected.one")
                    : t("owners.cockpit.assignment.reassignSelected", { count: String(selectedItems.length) })
                  : selectedItems.length === 1
                    ? t("owners.cockpit.assignment.selected.one")
                    : t("owners.cockpit.assignment.selected", { count: String(selectedItems.length) })}
              </Button>
            )}
          </div>
        </div>
        {queueItems.length === 0 ? (
          <p className="px-4 pb-4 text-sm text-muted-foreground">
            {targeted && queueOwner === "all"
              ? t("owners.cockpit.queue.notFound")
              : queueScope === "gaps" && queueOwner === "all" && !queueSearch.trim()
                ? t("owners.cockpit.queue.empty")
                : t("owners.cockpit.queue.noMatches")}
          </p>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full min-w-200 text-left text-sm" aria-label={t("owners.cockpit.queue.ariaLabel")}>
                <thead className="border-y border-border bg-muted/50 text-caption text-muted-foreground">
                  <tr>
                    {props.canWrite && <th className="px-4 py-2 font-medium">{t("owners.cockpit.queue.select")}</th>}
                    <th className="px-3 py-2 font-medium">{t("owners.attribution.nhi")}</th>
                    <th className="px-3 py-2 font-medium">{t("owners.attribution.kind")}</th>
                    <th className="px-3 py-2 font-medium">{t("owners.cockpit.queue.reason")}</th>
                    {props.canWrite && <th className="px-4 py-2 font-medium">{t("owners.cockpit.queue.action")}</th>}
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {visibleQueueItems.map((item) => {
                    const identityID = item.id.startsWith("identity/") ? item.id.slice("identity/".length) : "";
                    const readiness = readinessByIdentityID.get(identityID);
                    // Show the assignment separately from any warning. Check a single
                    // focused certificate rather than reading the directory for every row.
                    const focusedOwner =
                      targeted && item.owner ? props.owners.find((owner) => owner.id === item.owner?.id && owner.tenant_id === item.tenant_id) : undefined;
                    const gap = !item.owner || item.attribution_status === "orphaned" || readiness?.reason;
                    return (
                      <tr key={item.id}>
                        {props.canWrite && (
                          <td className="px-4 py-3">
                            <input
                              type="checkbox"
                              className="size-4 accent-brand-accent"
                              aria-label={t("owners.cockpit.queue.selectAsset", {
                                name: item.id.startsWith("certificate/") ? item.display_name + " " + item.id : item.display_name,
                              })}
                              checked={selected.has(item.id)}
                              onChange={(event) => {
                                setSelected((current) => {
                                  const next = new Set(current);
                                  if (event.target.checked) next.add(item.id);
                                  else next.delete(item.id);
                                  return next;
                                });
                              }}
                            />
                          </td>
                        )}
                        <th scope="row" className="px-3 py-3 font-medium">
                          {item.display_name}
                          {(peopleOnly || item.id.startsWith("certificate/")) && (
                            <span className="block text-caption font-normal text-muted-foreground wrap-break-word">{item.id}</span>
                          )}
                        </th>
                        <td className="px-3 py-3">{item.kind}</td>
                        <td className="px-3 py-3">
                          {item.owner && <span>{t("owners.cockpit.reason.currentOwner", { owner: item.owner.name })}</span>}
                          {targeted && item.owner && (
                            <span className="block text-caption text-muted-foreground wrap-break-word">
                              {t("source.owner.id.1611f5e055")} <code>{item.owner.id}</code>
                            </span>
                          )}
                          {gap && <span className="block text-risk-critical">{t(readinessLabelKey(readiness?.reason))}</span>}
                          {!gap && !focusedOwner && item.kind === "certificate" && item.owner?.kind !== "user" && (
                            <span className="block text-risk-critical">{t("owners.cockpit.reason.noPerson")}</span>
                          )}
                          {focusedOwner && <OwnerExpiryCheck owner={focusedOwner} showLink />}
                        </td>
                        {props.canWrite && (
                          <td className="px-4 py-3">
                            <Button type="button" size="sm" variant="outline" onClick={() => openAssignment([item])}>
                              {item.owner ? t("owners.cockpit.assignment.reassign") : t("owners.design.assign")}
                            </Button>
                          </td>
                        )}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 px-4 pb-4 text-caption text-muted-foreground">
              <span aria-live="polite">
                {t("owners.cockpit.queue.pageSummary", {
                  start: String(queueStart + 1),
                  end: String(queueStart + visibleQueueItems.length),
                  total: String(queueItems.length),
                })}
              </span>
              {queueItems.length > queuePageSize && (
                <div className="flex gap-2">
                  <Button type="button" size="sm" variant="outline" disabled={visibleQueuePage === 0} onClick={() => setQueuePage(visibleQueuePage - 1)}>
                    {t("owners.cockpit.queue.previous")}
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={visibleQueuePage === lastQueuePage}
                    onClick={() => setQueuePage(visibleQueuePage + 1)}
                  >
                    {t("owners.cockpit.queue.next")}
                  </Button>
                </div>
              )}
            </div>
          </>
        )}
      </section>

      {props.canWrite && assignmentOpen && (
        <OwnershipAssignmentDialog
          inventoryIDs={selectedItems.map((item) => item.id)}
          currentOwners={Array.from(new Set(selectedItems.map((item) => item.owner?.name).filter((name): name is string => !!name)))}
          includesCertificate={selectedItems.some((item) => item.kind === "certificate")}
          owners={peopleOnly ? props.owners.filter((owner) => owner.kind === "user") : props.owners}
          peopleOnly={peopleOnly}
          defaultOwnerID={peopleOnly ? undefined : (props.owners.find((owner) => owner.kind === "team" || owner.kind === "service")?.id ?? props.owners[0]?.id)}
          onCreateOwner={() => {
            setAssignmentOpen(false);
            props.onCreateOwner(peopleOnly ? "user" : "team");
          }}
          onClose={() => setAssignmentOpen(false)}
          onAssigned={() => {
            setSelected(new Set());
            setAssignmentOpen(false);
          }}
        />
      )}
    </section>
  );
}
