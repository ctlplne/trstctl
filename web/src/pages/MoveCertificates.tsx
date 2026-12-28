import { useState, type FormEvent } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { ErrorState, LoadingState } from "@/components/StatePrimitives";
import { PageHeader } from "@/components/PageHeader";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useTranslation } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import { api } from "@/lib/api";
import type { IssuerMove, IssuerMovePreview, IssuerMoveRequest, IssuerSiteList } from "@/lib/api-types.gen";
import { decodeIssuer, encodeIssuer, endpointIssuers, sourceLabel } from "@/lib/endpointIssuers";
import { issuerMovesApi, selectorFrom, type IssuerSelector } from "@/lib/issuerMovesApi";
import { useApiQuery } from "@/lib/query";
import { useExternalCAChoices } from "@/lib/useExternalCAChoices";
import { useRetryKey } from "@/lib/useRetryKey";
import { RevokeLeftovers } from "@/pages/movecertificates/RevokeLeftovers";
import { who } from "@/lib/people";

const postQuantumKeys = ["ML-DSA-65", "ML-DSA-87"];
// As many sites as one move holds, and as one page of the list.
const sitesPerPage = 100;

type Site = IssuerSiteList["items"][number];
type Choice = NonNullable<IssuerMoveRequest["sites"]>[number];

const stateMessages: Record<IssuerMove["sites"][number]["state"], MessageKey> = {
  cannot_move: "move.state.cannotMove",
  not_started: "move.state.notStarted",
  waiting_approval: "move.state.waitingApproval",
  issuing: "move.state.issuing",
  installed: "move.state.installed",
  served: "move.state.served",
  failed: "move.state.failed",
  rolling_back: "move.state.rollingBack",
  rolled_back: "move.state.rolledBack",
};

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** Moving every certificate of one authority to another: the sites, one review, one
 * confirmation, then the progress of each site. */
export function MoveCertificates() {
  const { t } = useTranslation();
  const [params, setParams] = useSearchParams();
  const moveID = params.get("move");
  const selector = selectorFrom(params);
  return (
    <div className="grid gap-4">
      <PageHeader title={t("move.title")} description={t("move.description")} />
      {moveID ? (
        <MoveProgress id={moveID} />
      ) : selector ? (
        <MoveReview key={JSON.stringify(selector)} selector={selector} onStarted={(id) => setParams({ move: id })} />
      ) : (
        <p className="text-sm">
          {t("move.chooseStart")}{" "}
          <Link className="text-link underline" to="/certificates">
            {t("move.openCertificates")}
          </Link>
        </p>
      )}
      {!moveID && <EarlierMoves />}
    </div>
  );
}

function EarlierMoves() {
  const { t, formatDate } = useTranslation();
  const moves = useApiQuery(["issuer-moves"], () => issuerMovesApi.list(), { retry: false });
  if (!moves.data?.items.length) return null;
  return (
    <section aria-labelledby="earlier-moves" className="grid gap-2">
      <h2 id="earlier-moves" className="font-medium">
        {t("move.earlier")}
      </h2>
      <ul className="grid gap-1 text-sm">
        {moves.data.items.map((move) => (
          <li key={move.id}>
            <Link className="text-link underline" to={`/move-certificates?move=${move.id}`}>
              {t("move.earlierItem", { issuer: move.issuer_name, date: formatDate(move.created_at), count: move.sites })}
            </Link>
          </li>
        ))}
      </ul>
    </section>
  );
}

function MoveReview({ selector, onStarted }: { selector: IssuerSelector; onStarted: (id: string) => void }) {
  const { t } = useTranslation();
  const canConfigure = useCan("connectors:write");
  const canIssue = useCan("certs:issue");
  const canWrite = canConfigure && canIssue;
  // A move takes the sites of one page. The cursor is the number of sites before it.
  const [offset, setOffset] = useState(0);
  const sites = useApiQuery(["issuer-move-sites", selector, offset], () => issuerMovesApi.sites(selector, offset ? String(offset) : ""), {
    retry: false,
  });
  const owners = useApiQuery(["issuer-move-owners"], ({ signal }) => api.owners({ signal }), { retry: false });
  const profiles = useApiQuery(["issuer-move-profiles"], () => api.profiles(), { retry: false });
  const privateCAs = useApiQuery(["issuer-move-private-cas"], ({ signal }) => api.caAuthorities({ signal }), { retry: false });
  const catalog = useApiQuery(["issuer-move-connectors"], () => api.connectorCatalog(), { retry: false });
  const external = useExternalCAChoices(["issuer-move"]);
  const [issuer, setIssuer] = useState("");
  const [profile, setProfile] = useState("");
  const [owner, setOwner] = useState("");
  const [keyType, setKeyType] = useState("");
  const [connector, setConnector] = useState("");
  const [hostProfile, setHostProfile] = useState("");
  const [choices, setChoices] = useState<Record<string, Choice>>({});
  const [review, setReview] = useState<{ input: IssuerMoveRequest; preview: IssuerMovePreview } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const retry = useRetryKey();

  if (sites.loading) return <LoadingState>{t("move.loading")}</LoadingState>;
  if (sites.error || !sites.data) return <ErrorState title={t("move.loadFailed")}>{sites.error}</ErrorState>;
  const list = sites.data;
  if (!list.items.length) return <p role="status">{t("move.none", { issuer: list.issuer_name })}</p>;

  const issuers = endpointIssuers(external.items, privateCAs.data?.items ?? []).filter(
    (item) => item.available && !(item.source === "private" && item.id === selector.authority_id),
  );
  const found = list.items.some((site) => site.kind === "found");
  const movable = list.items.filter((site) => site.kind !== "cannot_move");
  // A request that names no site moves the first page, so a later page names its sites.
  const nothingHere = offset > 0 && movable.length === 0;
  const turn = (to: number) => {
    setReview(null);
    setChoices({});
    setOffset(to);
  };
  const hostConnectors = (catalog.data?.items ?? []).filter((item) => item.target_vantage === "host_agent");

  // Any change makes the review stale: it is what the confirmation is bound to.
  const changed = <T,>(set: (value: T) => void) => {
    return (value: T) => {
      setReview(null);
      set(value);
    };
  };
  const choose = (key: string, patch: Partial<Choice>) => {
    setReview(null);
    setChoices((current) => ({ ...current, [key]: { ...current[key], ...patch, key } }));
  };

  async function reviewMove(event: FormEvent) {
    event.preventDefault();
    const to = decodeIssuer(issuer);
    if (!to) return;
    const input: IssuerMoveRequest = {
      ...selector,
      to_issuer: to,
      profile_name: profile || undefined,
      owner_id: owner || undefined,
      subject_key_algorithm: keyType || undefined,
      connector: connector || undefined,
      host_profile: hostProfile.trim() || undefined,
      // A request that names sites moves only those, so once a choice is made every
      // movable site is named with it.
      sites: offset > 0 || Object.keys(choices).length ? movable.map((site) => choices[site.key] ?? { key: site.key }) : undefined,
    };
    setBusy(true);
    setError("");
    try {
      setReview({ input, preview: await issuerMovesApi.preview(input) });
    } catch (failure) {
      setError(errorText(failure));
    } finally {
      setBusy(false);
    }
  }

  async function start() {
    if (!review) return;
    const input = { ...review.input, preview_digest: review.preview.digest };
    setBusy(true);
    setError("");
    try {
      const move = await issuerMovesApi.start(input, retry.keyFor(input));
      retry.finish();
      onStarted(move.id);
    } catch (failure) {
      setError(errorText(failure));
    } finally {
      setBusy(false);
    }
  }

  const reviewed = new Map(review?.preview.items.map((item) => [item.key, item]));
  const proofOf = (site: Site) => reviewed.get(site.key)?.proof ?? site.proof;
  const foundSites = list.items.filter((site) => site.kind === "found");
  const proving = foundSites.filter((site) => proofOf(site) === "host").length;
  const waiting = foundSites.length - proving;
  const cannotMove = list.items.filter((site) => site.kind === "cannot_move").length;
  return (
    <form className="grid gap-4" onSubmit={(event) => void reviewMove(event)}>
      <p>{t("move.sitesFound", { count: list.total, issuer: list.issuer_name })}</p>
      <ul aria-label={t("move.proof.heading")} className="grid gap-1 text-sm">
        {proving > 0 && <li>{t("move.proof.host", { count: proving })}</li>}
        {waiting > 0 && <li>{t("move.proof.person", { count: waiting })}</li>}
        {cannotMove > 0 && <li>{t("move.proof.cannot", { count: cannotMove })}</li>}
      </ul>
      {list.total > list.items.length && (
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <p role="status">
            {t("move.page", {
              from: offset + 1,
              to: offset + list.items.length,
              total: list.total,
              more: list.total - offset - list.items.length,
            })}
          </p>
          <Button type="button" variant="secondary" disabled={busy || offset === 0} onClick={() => turn(Math.max(0, offset - sitesPerPage))}>
            {t("move.pageBack")}
          </Button>
          <Button type="button" variant="secondary" disabled={busy || !list.next_cursor} onClick={() => turn(Number(list.next_cursor))}>
            {t("move.pageNext")}
          </Button>
        </div>
      )}
      <div className="grid gap-3 rounded-control border border-border p-3 sm:grid-cols-2">
        <Field label={t("move.newAuthority")} required>
          {(control) => (
            <Select {...control} required value={issuer} onChange={(event) => changed(setIssuer)(event.target.value)}>
              <option value="">{t("move.choose")}</option>
              {issuers.map((item) => (
                <option key={encodeIssuer(item)} value={encodeIssuer(item)}>
                  {item.name} ({sourceLabel(item.source, t)})
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Field label={t("move.rule")} description={t("move.ruleHelp")}>
          {(control) => (
            <Select {...control} value={profile} onChange={(event) => changed(setProfile)(event.target.value)}>
              <option value="">{t("move.ruleKeep")}</option>
              {(profiles.data ?? []).map((item) => (
                <option key={item.name} value={item.name}>
                  {item.name}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Field label={t("move.owner")} description={t("move.ownerHelp")}>
          {(control) => (
            <Select {...control} value={owner} onChange={(event) => changed(setOwner)(event.target.value)}>
              <option value="">{t("move.choose")}</option>
              {(owners.data ?? []).map((item) => (
                <option key={item.id} value={item.id}>
                  {item.name}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Field label={t("move.keyType")} description={t("move.keyTypeHelp")}>
          {(control) => (
            <Select {...control} value={keyType} onChange={(event) => changed(setKeyType)(event.target.value)}>
              <option value="">{t("move.keyEcdsa")}</option>
              {postQuantumKeys.map((algorithm) => (
                <option key={algorithm} value={algorithm}>
                  {algorithm}
                </option>
              ))}
            </Select>
          )}
        </Field>
        {found && (
          <>
            <Field label={t("move.service")} description={t("move.serviceHelp")}>
              {(control) => (
                <Select {...control} value={connector} onChange={(event) => changed(setConnector)(event.target.value)}>
                  <option value="">{t("move.choose")}</option>
                  {hostConnectors.map((item) => (
                    <option key={item.name} value={item.name}>
                      {item.name}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
            <Field label={t("move.hostProfile")} description={t("move.hostProfileHelp")}>
              {(control) => <Input {...control} value={hostProfile} onChange={(event) => changed(setHostProfile)(event.target.value)} />}
            </Field>
          </>
        )}
      </div>
      <ul className="grid gap-2">
        {list.items.map((site) => (
          <SiteRow key={site.key} site={site} choice={choices[site.key]} reviewed={reviewed.get(site.key)} onChoose={(patch) => choose(site.key, patch)} />
        ))}
      </ul>
      {error && <ErrorState title={t("move.failed")}>{error}</ErrorState>}
      {review && (
        <div className="grid gap-2 rounded-control border border-border p-3">
          <p role="status">{t("move.summary", { movable: review.preview.movable, blocked: review.preview.blocked })}</p>
          <p className="text-sm text-muted-foreground">{t("move.effects")}</p>
          <div>
            <Button type="button" disabled={busy || !canWrite || review.preview.movable === 0} onClick={() => void start()}>
              {t("move.start", { count: review.preview.movable })}
            </Button>
          </div>
        </div>
      )}
      <div>
        <Button type="submit" variant={review ? "secondary" : "default"} disabled={busy || !canWrite || !issuer || nothingHere}>
          {t("move.review")}
        </Button>
        {!canWrite && <p className="text-sm text-muted-foreground">{t("move.needsAccess")}</p>}
      </div>
    </form>
  );
}

function SiteRow({
  site,
  choice,
  reviewed,
  onChoose,
}: {
  site: Site;
  choice?: Choice;
  reviewed?: IssuerMovePreview["items"][number];
  onChoose: (patch: Partial<Choice>) => void;
}) {
  const { t } = useTranslation();
  const movable = site.kind !== "cannot_move";
  // trstctl knows a managed site itself. A found one is chosen when its host proves the key;
  // else there is only the word of the host's agent, and a person confirms the site. The review
  // knows the chosen service, so it has the last word on which of the two it is.
  const needsPerson = site.kind === "found" && (reviewed?.proof ?? site.proof) !== "host";
  const chosen = needsPerson ? Boolean(choice?.confirmed) && !choice?.skip : !choice?.skip;
  const place = site.target_name || (site.agent_name ? `${site.agent_name}: ${site.cert_path}` : site.address) || "";
  return (
    <li className="grid gap-2 rounded-control border border-border p-3 text-sm wrap-anywhere">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <strong>{site.name || site.fingerprint.slice(0, 16)}</strong>
        <span>{t(site.kind === "managed" ? "move.kind.managed" : site.kind === "found" ? "move.kind.found" : "move.kind.cannotMove")}</span>
      </div>
      <p>{place}</p>
      {!movable && <p className="text-status-warning">{site.reason}</p>}
      {movable && (
        <>
          {site.kind === "found" && <p className="text-muted-foreground">{reviewed?.proof_note ?? site.proof_note}</p>}
          <label className="flex items-center gap-2">
            <Checkbox
              checked={chosen}
              onChange={(event) => onChoose(needsPerson ? { confirmed: event.target.checked, skip: false } : { skip: !event.target.checked })}
            />
            {t("move.include", { name: site.name })}
          </label>
          {site.kind === "found" && chosen && site.name.startsWith("*.") && (
            <>
              <label className="flex items-start gap-2">
                <Checkbox
                  checked={Boolean(choice?.wildcard_blast_radius_acknowledged)}
                  onChange={(event) => onChoose({ wildcard_blast_radius_acknowledged: event.target.checked })}
                />
                {t("connectors.binding.wildcardAccept", { name: site.name, domain: site.name.slice(2) })}
              </label>
              <Field label={t("move.checkName", { name: site.name })} description={t("move.checkNameHelp")}>
                {(control) => (
                  <Input {...control} value={choice?.verify_server_name ?? ""} onChange={(event) => onChoose({ verify_server_name: event.target.value })} />
                )}
              </Field>
            </>
          )}
          {site.kind === "found" && chosen && (
            <div className="grid gap-2 sm:grid-cols-2">
              <Field label={t("move.keyFile", { name: site.name })} description={site.key_path ? t("move.keyFileFound") : t("move.keyFileMissing")}>
                {(control) => (
                  <Input {...control} value={choice?.key_path ?? site.key_path ?? ""} onChange={(event) => onChoose({ key_path: event.target.value })} />
                )}
              </Field>
              <Field label={t("move.address", { name: site.name })} description={t("move.addressHelp")}>
                {(control) => (
                  <Input {...control} value={choice?.verify_address ?? ""} onChange={(event) => onChoose({ verify_address: event.target.value })} />
                )}
              </Field>
            </div>
          )}
        </>
      )}
      {reviewed?.movable && <p>{t("move.keyChange", { current: reviewed.current_key || t("move.keyUnknown"), next: reviewed.new_key ?? "" })}</p>}
      {reviewed && !reviewed.movable && movable && <p className="text-status-warning">{reviewed.reason}</p>}
      {reviewed?.preview?.approval_required && <p>{t("move.needsApproval")}</p>}
    </li>
  );
}

function MoveProgress({ id }: { id: string }) {
  const { t } = useTranslation();
  const canWrite = useCan("connectors:write");
  const move = useApiQuery(["issuer-move", id], () => issuerMovesApi.get(id), {
    retry: false,
    live: { intervalMs: 5000 },
  });
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [refused, setRefused] = useState<Record<number, string>>({});
  const retry = useRetryKey();

  if (move.loading) return <LoadingState>{t("move.loading")}</LoadingState>;
  if (!move.data) return <ErrorState title={t("move.loadFailed")}>{move.error}</ErrorState>;
  const data = move.data;
  // A start that was cut off leaves sites that nobody has asked for yet.
  const unfinished = data.sites.filter((site) => site.can_retry || site.state === "not_started");
  const installed = data.sites.filter((site) => site.can_rollback);

  async function run(action: "proceed" | "rollback", sites?: number[]) {
    const input = action === "rollback" ? { sites, reason: reason.trim() } : { sites };
    setBusy(true);
    setError("");
    try {
      // A later press is a new command; only a lost answer repeats a key.
      const result = await issuerMovesApi[action](id, input, retry.keyFor({ action, input }));
      retry.finish();
      setRefused(Object.fromEntries(result.sites.filter((site) => site.rollback_refused).map((site) => [site.ordinal, site.rollback_refused!])));
      move.refetch();
    } catch (failure) {
      setError(errorText(failure));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="grid gap-3" aria-labelledby="move-progress">
      <h2 id="move-progress" className="font-medium">
        {t("move.progress", { issuer: data.issuer_name })}
      </h2>
      <p role="status">
        {t("move.counts", {
          done: data.sites.filter((site) => site.state === "served" || site.state === "installed").length,
          waiting: data.sites.filter((site) => site.state === "waiting_approval").length,
          failed: data.sites.filter((site) => site.state === "failed").length,
          total: data.sites.length,
        })}
      </p>
      {!data.can_continue && <p>{t("move.onlyReviewer", { person: who(data.created_by, data.created_by_person) })}</p>}
      <ul className="grid gap-2">
        {data.sites.map((site) => (
          <li key={site.ordinal} className="grid gap-1 rounded-control border border-border p-3 text-sm wrap-anywhere">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <strong>{site.name}</strong>
              <span className={site.state === "failed" ? "text-destructive" : undefined}>{t(stateMessages[site.state])}</span>
            </div>
            <p>{site.place}</p>
            {site.new_key && <p>{t("move.keyChange", { current: site.current_key || t("move.keyUnknown"), next: site.new_key })}</p>}
            {site.detail && <p>{site.detail}</p>}
            {refused[site.ordinal] && <p className="text-destructive">{refused[site.ordinal]}</p>}
            {site.unused_certificate && (
              <p>
                {t("move.unused", { serial: site.unused_certificate.serial, issuer: site.unused_certificate.issuer })}{" "}
                <Link className="text-link underline" to={`/identities/${site.unused_certificate.identity_id}`}>
                  {t("move.revokeUnused", { name: site.name })}
                </Link>
              </p>
            )}
            {site.state === "waiting_approval" && (
              <Link className="text-link underline" to="/approvals">
                {t("move.openApprovals")}
              </Link>
            )}
            <div className="flex flex-wrap gap-2">
              {site.can_retry && data.can_continue && (
                <Button type="button" variant="secondary" disabled={busy} onClick={() => void run("proceed", [site.ordinal])}>
                  {t("move.retry", { name: site.name })}
                </Button>
              )}
              {site.can_rollback && canWrite && (
                <Button type="button" variant="secondary" disabled={busy || !reason.trim()} onClick={() => void run("rollback", [site.ordinal])}>
                  {t("move.rollbackOne", { name: site.name })}
                </Button>
              )}
              {site.identity_id && (
                <Link className="text-link underline" to={`/identities/${site.identity_id}`}>
                  {t("move.openIdentity", { name: site.name })}
                </Link>
              )}
            </div>
          </li>
        ))}
      </ul>
      {error && <ErrorState title={t("move.failed")}>{error}</ErrorState>}
      {data.sites.some((site) => site.unused_certificate) && <RevokeLeftovers id={id} onRevoked={move.refetch} />}
      {unfinished.length > 0 && data.can_continue && (
        <div>
          <Button type="button" disabled={busy} onClick={() => void run("proceed")}>
            {t("move.continue")}
          </Button>
        </div>
      )}
      {installed.length > 0 && canWrite && (
        <div className="grid gap-2 rounded-control border border-border p-3">
          <Field label={t("move.rollbackReason")} description={t("move.rollbackHelp")}>
            {(control) => <Input {...control} maxLength={200} value={reason} onChange={(event) => setReason(event.target.value)} />}
          </Field>
          <div>
            <Button type="button" variant="secondary" disabled={busy || !reason.trim()} onClick={() => void run("rollback")}>
              {t("move.rollbackAll", { count: installed.length })}
            </Button>
          </div>
        </div>
      )}
    </section>
  );
}
