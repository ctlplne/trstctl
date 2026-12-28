// SPDX-License-Identifier: LicenseRef-trstctl-EE
import {
  useCallback,
  useEffect,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";
import { SecretValue } from "@/components/SecretValue";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useTranslation } from "@/i18n/I18nProvider";
import {
  ProviderAuthError,
  providerApi,
  type ProviderAdministratorLink,
  type ProviderCustomerSignIn,
  type ProviderFirstAdministrator,
  type ProviderOperatorAccess,
  type ProviderTenant,
} from "../../lib/providerApi";

type Names = Awaited<ReturnType<typeof providerApi.customerNames>>;

interface Customer {
  names: Names;
  signIn: ProviderCustomerSignIn;
  administrator: ProviderFirstAdministrator;
}

/** One page that leads through taking on a customer and says what is done and what is missing. */
export function ProviderTakeOnPanel({
  customers,
  canGrant,
  onChanged,
  onAuthError,
}: {
  customers: ProviderTenant[];
  canGrant: boolean;
  onChanged: () => void;
  onAuthError: () => void;
}) {
  const { t } = useTranslation();
  const [shown, setShown] = useState(false);
  const [id, setId] = useState("");
  const [state, setState] = useState<Customer | null>(null);
  const [staff, setStaff] = useState<ProviderOperatorAccess[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const fail = useCallback(
    (err: unknown) => {
      if (err instanceof ProviderAuthError) onAuthError();
      else setError(err instanceof Error ? err.message : t("takeOn.failed"));
    },
    [onAuthError, t],
  );
  const load = useCallback(
    async (customer: string) => {
      if (!customer) return;
      try {
        const [names, signIn, administrator] = await Promise.all([
          providerApi.customerNames(customer),
          providerApi.customerSignIn(customer),
          providerApi.firstAdministrator(customer),
        ]);
        setState({ names, signIn, administrator });
        if (canGrant) setStaff(await providerApi.listOperatorAccess());
      } catch (err) {
        fail(err);
      }
    },
    [canGrant, fail],
  );
  useEffect(() => {
    setState(null);
    setError("");
    void load(id);
  }, [id, load]);

  async function run(change: () => Promise<unknown>) {
    setBusy(true);
    setError("");
    try {
      await change();
    } catch (err) {
      fail(err);
    } finally {
      await load(id);
      setBusy(false);
    }
  }

  const watchers = staff.filter((person) =>
    person.delegations.some((grant) => grant.customer_id === id),
  );
  const nameCount = state
    ? state.names.fixed_names.length + state.names.names.length
    : 0;
  return (
    <section
      aria-labelledby="take-on-heading"
      className="ui-panel grid gap-3 p-comfortable"
    >
      <h2 id="take-on-heading" className="text-title font-semibold">
        {t("takeOn.title")}
      </h2>
      <p className="text-caption text-muted-foreground">{t("takeOn.what")}</p>
      {!shown ? (
        <Button type="button" onClick={() => setShown(true)}>
          {t("takeOn.start")}
        </Button>
      ) : (
        <ol className="grid gap-4">
          <Step title={t("takeOn.step.name")} done={id !== ""}>
            <label className="grid gap-1">
              <span className="text-caption font-medium">
                {t("takeOn.customer")}
              </span>
              <Select
                value={id}
                onChange={(event) => setId(event.target.value)}
              >
                <option value="">{t("takeOn.newCustomer")}</option>
                {customers.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.name}
                  </option>
                ))}
              </Select>
            </label>
            {id === "" ? (
              <NewCustomer
                busy={busy}
                onCreate={(input) =>
                  run(async () => {
                    const created = await providerApi.provisionTenant(input);
                    onChanged();
                    setId(created.id);
                  })
                }
              />
            ) : null}
          </Step>
          {state ? (
            <>
              <Step title={t("takeOn.step.names")} done={nameCount > 0}>
                <NameStep
                  names={state.names}
                  busy={busy}
                  onPermit={(name, reason) =>
                    run(() => providerApi.permitName(id, name, reason))
                  }
                  onCheck={(name) => run(() => providerApi.checkName(id, name))}
                />
              </Step>
              <Step
                title={t("takeOn.step.signIn")}
                done={
                  Boolean(state.signIn.live) ||
                  state.signIn.fixed_mappings.length > 0
                }
              >
                <SignInStep
                  signIn={state.signIn}
                  busy={busy}
                  onSave={(settings) =>
                    run(() => providerApi.saveSignIn(id, settings))
                  }
                  onSwitchOn={() => run(() => providerApi.switchOnSignIn(id))}
                  onSwitchOff={() => run(() => providerApi.switchOffSignIn(id))}
                  onRefresh={() => run(async () => undefined)}
                />
              </Step>
              <Step title={t("takeOn.step.staff")} done={watchers.length > 0}>
                <StaffStep
                  canGrant={canGrant}
                  staff={staff}
                  watchers={watchers}
                  busy={busy}
                  onGrant={(operator) =>
                    run(() =>
                      providerApi.grantOperatorAccess(operator, {
                        customer_id: id,
                        operations: ["read", "provision"],
                      }),
                    )
                  }
                />
              </Step>
              <Step
                title={t("takeOn.step.link")}
                done={state.administrator.has_administrator}
              >
                <LinkStep
                  key={id}
                  customer={id}
                  administrator={state.administrator}
                  busy={busy}
                  run={run}
                />
              </Step>
            </>
          ) : null}
        </ol>
      )}
      {error ? <p role="alert">{error}</p> : null}
    </section>
  );
}

function Step({
  title,
  done,
  children,
}: {
  title: string;
  done: boolean;
  children: ReactNode;
}) {
  const { t } = useTranslation();
  return (
    <li className="grid gap-2 rounded-control border border-border p-3">
      <h3 className="font-semibold">
        {title}{" "}
        <span className="text-caption text-muted-foreground">
          {t(done ? "takeOn.done" : "takeOn.missing")}
        </span>
      </h3>
      {children}
    </li>
  );
}

function Field({
  label,
  value,
  onChange,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
}) {
  return (
    <label className="grid gap-1">
      <span className="text-caption font-medium">{label}</span>
      <Input value={value} onChange={(event) => onChange(event.target.value)} />
    </label>
  );
}

function submit(action: () => unknown) {
  return (event: FormEvent) => {
    event.preventDefault();
    void action();
  };
}

function NewCustomer({
  busy,
  onCreate,
}: {
  busy: boolean;
  onCreate: (input: { slug: string; name: string }) => void;
}) {
  const { t } = useTranslation();
  const [slug, setSlug] = useState("");
  const [name, setName] = useState("");
  return (
    <form
      className="grid gap-2 sm:grid-cols-2"
      onSubmit={submit(() =>
        onCreate({ slug: slug.trim(), name: name.trim() }),
      )}
    >
      <Field label={t("takeOn.name")} value={name} onChange={setName} />
      <Field label={t("takeOn.shortName")} value={slug} onChange={setSlug} />
      <Button type="submit" disabled={busy || !slug.trim() || !name.trim()}>
        {t("takeOn.create")}
      </Button>
    </form>
  );
}

function NameStep({
  names,
  busy,
  onPermit,
  onCheck,
}: {
  names: Names;
  busy: boolean;
  onPermit: (name: string, reason: string) => void;
  onCheck: (name: string) => void;
}) {
  const { t, formatDate } = useTranslation();
  const [name, setName] = useState("");
  const [reason, setReason] = useState("");
  return (
    <>
      <ul className="grid gap-2 text-caption">
        {names.fixed_names.map((fixed) => (
          <li key={fixed}>{t("takeOn.fixedName", { name: fixed })}</li>
        ))}
        {names.names.map((item) => (
          <li key={item.name} className="grid gap-1">
            <span className="flex flex-wrap gap-1">
              <strong>{item.name}</strong>
              <span>
                {t(item.proven ? "takeOn.proven" : "takeOn.notProven")}
              </span>
              {item.proof_since ? (
                <span>
                  {t("takeOn.since", { date: formatDate(item.proof_since) })}
                </span>
              ) : null}
              {item.unproven_reason ? (
                <span>
                  {t("takeOn.because", { reason: item.unproven_reason })}
                </span>
              ) : null}
            </span>
            {!item.proven ? (
              <span className="break-all">
                {t("takeOn.publish", {
                  record: item.proof_record,
                  value: item.proof_value,
                })}
              </span>
            ) : null}
            <Button
              type="button"
              variant="outline"
              disabled={busy}
              onClick={() => onCheck(item.name)}
            >
              {t("takeOn.check")}
            </Button>
          </li>
        ))}
      </ul>
      <form
        className="grid gap-2 sm:grid-cols-2"
        onSubmit={submit(() => onPermit(name.trim(), reason.trim()))}
      >
        <Field label={t("takeOn.domain")} value={name} onChange={setName} />
        <Field label={t("takeOn.reason")} value={reason} onChange={setReason} />
        <Button type="submit" disabled={busy || !name.trim()}>
          {t("takeOn.permit")}
        </Button>
      </form>
    </>
  );
}

function SignInStep({
  signIn,
  busy,
  onSave,
  onSwitchOn,
  onSwitchOff,
  onRefresh,
}: {
  signIn: ProviderCustomerSignIn;
  busy: boolean;
  onSave: (settings: Parameters<typeof providerApi.saveSignIn>[1]) => void;
  onSwitchOn: () => void;
  onSwitchOff: () => void;
  onRefresh: () => void;
}) {
  const { t } = useTranslation();
  const [kind, setKind] = useState<"own" | "group">("own");
  const [issuer, setIssuer] = useState("");
  const [clientID, setClientID] = useState("");
  const [secretRef, setSecretRef] = useState("");
  const [group, setGroup] = useState("");
  const save = () => {
    const groups = [{ group: group.trim(), roles: ["admin"] }];
    onSave(
      kind === "group"
        ? { kind, groups }
        : {
            kind,
            groups,
            issuer: issuer.trim(),
            client_id: clientID.trim(),
            client_secret_ref: secretRef.trim() || undefined,
          },
    );
  };
  const address = (path: string) => `${window.location.origin}${path}`;
  return (
    <>
      {signIn.fixed_mappings.length > 0 ? (
        <p className="text-caption">{t("takeOn.fixedSignIn")}</p>
      ) : null}
      {signIn.live ? (
        <p className="text-caption break-all">
          {t(signIn.used ? "takeOn.signInUsed" : "takeOn.signInOn", {
            address: address(signIn.sign_in_path),
          })}
        </p>
      ) : null}
      {signIn.draft ? (
        <p className="text-caption break-all">
          {t(signIn.tested ? "takeOn.draftTested" : "takeOn.draftUntested", {
            address: address(signIn.test_path),
          })}
        </p>
      ) : null}
      <form className="grid gap-2 sm:grid-cols-2" onSubmit={submit(save)}>
        <label className="grid gap-1">
          <span className="text-caption font-medium">{t("takeOn.kind")}</span>
          <Select
            value={kind}
            onChange={(event) =>
              setKind(event.target.value === "group" ? "group" : "own")
            }
          >
            <option value="own">{t("takeOn.kindOwn")}</option>
            <option value="group">{t("takeOn.kindGroup")}</option>
          </Select>
        </label>
        <Field
          label={t("takeOn.adminGroup")}
          value={group}
          onChange={setGroup}
        />
        {kind === "own" ? (
          <>
            <Field
              label={t("takeOn.issuer")}
              value={issuer}
              onChange={setIssuer}
            />
            <Field
              label={t("takeOn.clientID")}
              value={clientID}
              onChange={setClientID}
            />
            <Field
              label={t("takeOn.secretRef")}
              value={secretRef}
              onChange={setSecretRef}
            />
          </>
        ) : null}
        <Button
          type="submit"
          disabled={
            busy ||
            !group.trim() ||
            (kind === "own" && (!issuer.trim() || !clientID.trim()))
          }
        >
          {t("takeOn.saveDraft")}
        </Button>
      </form>
      <div className="flex flex-wrap gap-2">
        <Button
          type="button"
          variant="outline"
          disabled={busy}
          onClick={onRefresh}
        >
          {t("takeOn.refresh")}
        </Button>
        {signIn.draft ? (
          <Button
            type="button"
            disabled={busy || !signIn.tested}
            onClick={onSwitchOn}
          >
            {t("takeOn.switchOn")}
          </Button>
        ) : null}
        {signIn.live ? (
          <Button
            type="button"
            variant="outline"
            disabled={busy}
            onClick={onSwitchOff}
          >
            {t("takeOn.switchOff")}
          </Button>
        ) : null}
      </div>
    </>
  );
}

function StaffStep({
  canGrant,
  staff,
  watchers,
  busy,
  onGrant,
}: {
  canGrant: boolean;
  staff: ProviderOperatorAccess[];
  watchers: ProviderOperatorAccess[];
  busy: boolean;
  onGrant: (operator: string) => void;
}) {
  const { t } = useTranslation();
  const [operator, setOperator] = useState("");
  if (!canGrant)
    return <p className="text-caption">{t("takeOn.staffByAdministrator")}</p>;
  const nameOf = (person: ProviderOperatorAccess) =>
    person.identity.email || person.identity.user_name || person.identity.id;
  return (
    <>
      <p className="text-caption">
        {watchers.length ? watchers.map(nameOf).join(", ") : t("takeOn.nobody")}
      </p>
      <form
        className="grid gap-2 sm:grid-cols-2"
        onSubmit={submit(() => onGrant(operator))}
      >
        <label className="grid gap-1">
          <span className="text-caption font-medium">{t("takeOn.person")}</span>
          <Select
            value={operator}
            onChange={(event) => setOperator(event.target.value)}
          >
            <option value="">{t("takeOn.choose")}</option>
            {staff.map((person) => (
              <option key={person.identity.id} value={person.identity.id}>
                {nameOf(person)}
              </option>
            ))}
          </Select>
        </label>
        <Button type="submit" disabled={busy || !operator}>
          {t("takeOn.allow")}
        </Button>
      </form>
    </>
  );
}

function LinkStep({
  customer,
  administrator,
  busy,
  run,
}: {
  customer: string;
  administrator: ProviderFirstAdministrator;
  busy: boolean;
  run: (change: () => Promise<unknown>) => Promise<void>;
}) {
  const { t, formatDate } = useTranslation();
  const [username, setUsername] = useState("");
  const [issued, setIssued] = useState<ProviderAdministratorLink | null>(null);
  if (administrator.has_administrator)
    return <p className="text-caption">{t("takeOn.hasAdministrator")}</p>;
  const open =
    administrator.invitation &&
    !administrator.invitation.accepted_at &&
    new Date(administrator.invitation.expires_at) > new Date();
  return (
    <>
      {issued ? (
        <div className="grid gap-1">
          <p className="text-caption">
            {t("takeOn.linkOnce", {
              name: issued.username,
              date: formatDate(issued.expires_at),
            })}
          </p>
          <SecretValue value={issued.link} label={t("takeOn.link")} />
        </div>
      ) : null}
      {open && administrator.invitation ? (
        <Button
          type="button"
          variant="outline"
          disabled={busy}
          onClick={() => {
            const invitation = administrator.invitation!.id;
            setIssued(null);
            void run(() =>
              providerApi.withdrawInvitation(customer, invitation),
            );
          }}
        >
          {t("takeOn.withdraw")}
        </Button>
      ) : null}
      <form
        className="grid gap-2 sm:grid-cols-2"
        onSubmit={submit(() =>
          run(async () =>
            setIssued(
              await providerApi.inviteAdministrator(customer, username.trim()),
            ),
          ),
        )}
      >
        <Field
          label={t("takeOn.username")}
          value={username}
          onChange={setUsername}
        />
        <Button type="submit" disabled={busy || !username.trim()}>
          {t("takeOn.makeLink")}
        </Button>
      </form>
    </>
  );
}
