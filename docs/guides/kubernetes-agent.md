# Kubernetes agent integrations and e2e testing

This guide covers the trstctl Kubernetes agent's integration paths — cert-manager,
native `CertificateSigningRequest`s, `TrustBundle` distribution, and the
trstctl-native `Certificate` API — plus how to exercise all of them end-to-end,
including the kind-based CI path. Deploy the agent first with
`deploy/kubernetes/README.md` (in a source checkout, or `release/deploy` of the release archive); come here once
it is running and you need to wire in one of these integrations or reproduce the
e2e/kind test locally.

## How the controller runs

With `--cert-manager-controller` the agent runs one controller for every path
below. It watches its resources through the Kubernetes API — trstctl `Issuer`,
`ClusterIssuer`, `Certificate` and `TrustBundle` objects, cert-manager
`CertificateRequest`s, native `CertificateSigningRequest`s, and the ConfigMaps
it distributed — and a work queue converges each object as its watch event
arrives, so an approved request is signed and a changed bundle is copied within
about a second. It also re-checks every object every `--k8s-resync` (default
ten minutes) for what no watch reports, such as a deleted certificate Secret,
and sends its posture report after each burst of changes and every
`--reconcile-every` (default thirty seconds). cert-manager is optional: without
its CRDs the other paths run and the cert-manager posture is complete and
empty. The issuer Deployment elects one controller through a
`coordination.k8s.io` Lease; a pod that loses the lease stops its watches.

The controller is an agent of its own, `trstctl-issuer-controller`. It reports in, so
**Agents** shows whether it is connected, and it renews its 24-hour certificate, which
the volume `trstctl-issuer-controller-identity` keeps. If it was off for more than a
day, [enroll it again](../troubleshooting.md#an-agent-stays-offline-after-its-machine-was-off)
under the same name, so that its cluster stays bound to it; the new token goes into
`Secret/trstctl-issuer-controller-bootstrap` as `token`. In 0.7.5 and earlier the
controller did not renew its certificate: from the second day on, a restart of the
control plane ended its posture reports and trust rollouts. Give it a new token when you
upgrade it from one of these releases.

The controller uses two credentials, and a fault in one does not show in the other. Its
own identity, bootstrapped from `Secret/trstctl-issuer-controller-bootstrap`, carries the
agent channel: the heartbeat that makes **Agents** read `online`, the posture reports and
the trust rollouts. The API token in `Secret/trstctl-cert-manager-issuer` is used only
when the controller asks the control plane's issuance endpoint to sign: cert-manager
requests, trstctl `Certificate` objects and native `CertificateSigningRequest`s. So the
controller can read `online` while a refused or expired issuer token stops all signing.

When the control plane refuses the issuer token (status 401 or 403), the issuer is
`Ready=False` with reason `TokenRefused` and a message that names the Secret and the
command that makes a new token. Each waiting `CertificateRequest` and `Certificate`
carries the same message, the controller logs it once, and Workloads shows
`token_refused` for the objects. Nothing is marked failed: put a new token in the Secret
and the controller finds it within half a minute after the kubelet has delivered it,
signs what waits, and the issuer is Ready again. The steps are under
"Replace the issuer token" in `deploy/kubernetes/README.md`.

The API token that the controller issues with, `token` in
`Secret/trstctl-cert-manager-issuer`, ends as every API token does, by default 90 days
after it was made. The controller says so in its log once a day during the last 14 days.
Make a new token with the same scope and replace the Secret; the controller uses it from
its next request, without a restart. Then revoke the old one.

The shipped RBAC lets the controller write Secrets only in its own namespace
(`trstctl-agents`). A `Certificate` in another namespace (for example `apps`)
needs a namespaced Role and RoleBinding there that lets
`trstctl-issuer-controller` get, create and update Secrets; copy the namespaced
grant in `deploy/kubernetes/rbac.yaml` and change its namespace. Without it the
Certificate gets no Secret. The controller's memory limit is 512 Mi; a busy
cluster with many watched objects may need more.

The controller reduces list page size when a Kubernetes API response exceeds
its 4 MiB read bound, then starts a new consistent collection snapshot at that
size. If one full object still cannot fit, a metadata-only list identifies it
and advances the snapshot. Other objects continue to reconcile, while the
affected object's posture is `failed` with reason `api_response_too_large` and
the collection reports `reconcile_failed`. The agent log identifies the
collection path and resource. Reduce that resource before relying on its
signing or bundle state. If the API does not support a bounded metadata-only
response, the collection remains failed rather than silently skipping an
unidentified object.

### What the controller reports

After each burst of changes, and every reconcile interval, the controller sends the control
plane a report with four lists: native signing requests, cert-manager `CertificateRequest`s,
trstctl `Certificate`s and `TrustBundle`s. Each entry holds names, UIDs, a state and a hash of
public material, never a key or a certificate.

- **Requests.** Of the requests that belong to one cert-manager `Certificate`, the report
  lists the newest ready one and every later one that is not ready. Older ready requests are
  history: their certificates were reported when they were new. cert-manager's revision
  annotation says which is newer; without it the creation time does. A request without a
  `Certificate` is always listed.
- **Limits.** A list holds at most 2,000 entries, and the four lists together stay under
  640 KiB, so a cluster with very long names lists fewer. A list that is cut says
  `too_many`, with the number of objects the cluster holds, and the section counts as not
  complete: Workloads shows the controller as not complete, and the API gives `failure_code:
  too_many` and `total`. Nothing is refused. The controller lists first the objects that are not
  ready, then ready ones that the control plane has not acknowledged since the controller
  started, then the rest in name order. After a few reports every object is known (5,000
  certificates need three), and a cluster that does not change sends the same report again.
  `too_many` does not mean an error. It means one report cannot hold the cluster: no object
  is skipped, but the lists never show them all at once. While a section says `too_many`, trstctl
  does not judge from it that an object is gone.
- **Older control plane.** A controller that meets a control plane from before `too_many`
  reports `reconcile_failed` for such a list instead, and the log says so once.
- **What a report costs.** The event log records a report only when it says something new.
  For the requests and the `Certificate`s it records what changed since the list the
  control plane holds: the entries that are new or different, and the UIDs that are gone.
  A first report, a new controller, a new failure code and the first report after a day
  record the whole list. If a difference does not apply to the held list, the section is
  marked `not_reconciled` and the next report is recorded in full. The certificate record is written
  only for the entries an event carries. In a measured cluster of 5,000 certificates that
  renews 200 at a time, a report added about 76 KB to the event log and wrote 200
  certificate rows, where the whole list added about 702 KB and wrote 2,000.

### Where to see what failed

**Workloads & Machines → Kubernetes controller evidence** in the console shows what the controller reports, one
list for each kind of object: the request or `Certificate`, its state, and in plain words why it
waits or failed (a refused token, a missing issuer, a Secret it may not write, a request that
nobody approved). `trstctl-cli kubernetes certificates` and `trstctl-cli kubernetes
cert-manager-requests` give the same answers on the command line. The same
reason is on the object in the cluster: `kubectl describe` shows its `Ready` condition and an event.

### When the control plane's HTTPS certificate changes

The controller and the node agents trust the control plane's HTTPS certificate through the CA bundle in
the ConfigMap `trstctl-ca-bundle`. When you replace the bundle, they read it again by themselves: the
kubelet gives the pods the new file within about a minute, and each agent looks at the file
every 15 seconds, so the new bundle is in force within two minutes, without a restart. The agent's log says
`the CA bundle ... changed and is now in force`. A replacement that holds no CA certificate is ignored, and the
log says so once.

## Limit the controller's token

Whoever can create a `Certificate` in the cluster, or change an issuer, can ask the controller
for any name that the certificate authority permits. Two things in the control plane close
that, and the cluster cannot change either.

1. **A certificate rule** (a profile) lists the names, key types, usages and lifetime that may
   be issued. The example in `deploy/kubernetes/README.md` allows the names below `apps.svc`,
   server and client use, and 90 days at most.
2. **A token limited to one authority and one rule.** Give the controller's token the authority
   and the rule that it issues under:

   ```sh
   trstctl token create --claimed --subject cluster-issuer --scopes certs:issue \
     --ca <ca-authority-id> --profile cluster-leaf
   ```

   Through the API, `POST /api/v1/access/api-tokens` takes `authority_id` and `profile_name`
   beside `scopes`, and the same fields come back in the token list (`trstctl-cli access tokens list`
   and **Access keys** in the console). Only a token whose scopes are exactly `certs:issue` can be
   limited, and the authority and the rule must be active in the tenant when it is made.

A limited token can issue from its authority and ask whether it would, and nothing else: every
other route refuses it with a 403. A request that names no rule is issued under the rule of the
token. A request that names another rule is refused, and the answer says which rule the token is
for, so the cluster needs no change and cannot get around the rule. The certificates that the
token obtains carry the rule's name in their event, as for any issuance under a rule.

If the authority is replaced by its successor, requests that still name the old authority are
routed to the new one, and the token goes on working for both ends of that line and for no other
authority. If the rule is retired later, the token issues nothing and the answer says that the
rule is retired: make a new token for an active rule. A token that you made before this
existed keeps what it had; replace it with a limited one.

## cert-manager external issuer

This section and the [approval runbook](../runbooks/kubernetes-cert-manager-approval.md)
need cert-manager itself. trstctl's own `Certificate` objects, native
`CertificateSigningRequest`s and `TrustBundle`s do not, so skip the install for those.
Install cert-manager before you create the cert-manager `Certificate` below, following
[its installation guide](https://cert-manager.io/docs/installation/). The CI job that
tests this path runs release v1.16.2:

```sh
kubectl apply -f https://github.com/cert-manager/cert-manager/releases/download/v1.16.2/cert-manager.yaml
kubectl -n cert-manager rollout status deploy/cert-manager deploy/cert-manager-webhook deploy/cert-manager-cainjector --timeout=3m
```

Create a trstctl `ClusterIssuer`. It names the certificate authority
that signs, by its ID (`trstctl-cli ca authorities list`), and its `signerURL` is exactly
the `signer-url` in `Secret/trstctl-cert-manager-issuer`:

```yaml
apiVersion: trstctl.com/v1alpha1
kind: ClusterIssuer
metadata:
  name: trstctl
spec:
  signerURL: https://trstctl.trstctl.svc:8443/api/v1/ca/authorities/<ca-authority-id>/issue
  caAuthorityID: <ca-authority-id>
  profileName: cluster-leaf
  ttlSeconds: 7200
```

`profileName` names a certificate rule. It is optional; with it, the controller sends the name as
`profile_name` for all three paths (a cert-manager `CertificateRequest`, trstctl's own
`Certificate` and a Kubernetes `CertificateSigningRequest`), and the control plane checks the
names, key, usages and lifetime of each request against it. The name is part of the request's
idempotency key. A refusal by the rule shows as a condition on the object, in the rule's own
words. The controller asks again when you change the `Certificate` or the issuer, and at its regular
check of every object (`--k8s-resync`, 10 minutes by default), so a rule that you correct in the control plane takes effect by itself. A cert-manager
`CertificateRequest` that is refused has failed for good: cert-manager makes a new one, after an
hour at first. The rule of the issuer is a convenience; what holds is the token's own limit (see
[Limit the controller's token](#limit-the-controllers-token)).

If you followed the steps in `deploy/kubernetes/README.md`, this replaces the
`ClusterIssuer` of the same name that they created with one that caps lifetimes at two
hours, which the approval policy in the runbook requires.

Then point a cert-manager `Certificate` at it. Its name and Secret differ from those of
trstctl's own `web` / `web-tls` example in the same README, so both can exist in `apps`.
The two-hour lifetime and the ECDSA P-256 key are what the approval policy in the
[runbook](../runbooks/kubernetes-cert-manager-approval.md) accepts; without them
cert-manager asks for 90 days and an RSA key, and the policy denies the request:

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: web-cm
  namespace: apps
spec:
  secretName: web-cm-tls
  duration: 2h
  privateKey:
    algorithm: ECDSA
    size: 256
  dnsNames:
    - web.apps.svc.cluster.local
  issuerRef:
    name: trstctl
    kind: ClusterIssuer
    group: trstctl.com
```

cert-manager creates the `CertificateRequest`. **Nothing is issued until something approves
it.** cert-manager's own approver approves requests for its built-in issuers only. For an
external issuer such as trstctl, a separate approver must set `Approved=True` first, for example
[approver-policy](../runbooks/kubernetes-cert-manager-approval.md) with a policy for these
requests; the trstctl agent does not approve cert-manager requests and ignores unapproved or
denied ones. Without an approver the request waits, and after about 30 seconds the issuer
writes an `ApprovalMissing` event on it that points to that runbook.

**What lands in the Secret.** `tls.crt` holds the certificate and the chain that the control
plane returned. `ca.crt` holds the last certificate of that chain, which the controller writes
into the request's `status.ca`. That is the issuing authority's certificate: when the authority
is an intermediate, `ca.crt` is the intermediate, not the root. A client that must trust the
chain needs the root, from a [`TrustBundle`](#trustbundle-ca-bundle-distribution).

**A program that reads the Secret once.** Kubernetes updates the files of a mounted Secret by
itself, within a minute or two of a renewal, but nginx and most servers read them only at
start. After a renewal, nginx keeps serving the old certificate until it reloads. Make it
reload: restart the pods (`kubectl rollout restart deploy/<name>`), run a controller that restarts a
Deployment when a Secret that it mounts changes, or run a sidecar that sends `nginx -s reload`
when the file changes.

**Native CSRs approved by the CA's profile (opt-in).** For native
`CertificateSigningRequest`s addressed to a trstctl signer name
(`trstctl.com/trstctl`, `trstctl.com/<issuer-name>`), the agent can decide
approval itself: start it with `--k8s-csr-approver` beside
`--cert-manager-controller`, name who may be approved with
`--k8s-csr-approver-requesters` (a comma-separated list of Kubernetes user names and
`group:NAME` groups, required with the approver: the CA's profile alone does not say
who may ask), and apply `deploy/kubernetes/rbac-csr-approver.yaml`
(update on `certificatesigningrequests/approval`, approve on the trstctl signer
names; add your named issuers' signer names to it). For each pending request the
agent asks the issuing CA whether it would issue it — the CA authority's
`/issue/evaluate`, the checks issuance makes, without signing — and writes
`Approved`, or `Denied` with the CA's reason, both with condition reason
`TrstctlProfilePolicy`. A request from anyone else, or whose `spec.usages` name more than
server auth, client auth, digital signature and key encipherment, is denied without
asking the CA. The request's `spec.usages` also go to the CA: one naming only `client auth` (or only `server auth`) is issued only that extended key usage, and a usage the CA profile does not grant is refused. A request whose annotations pick a namespaced `Issuer` is left for a Kubernetes approver, because the requester chooses that namespace. An approved request is signed in the same pass. Without
the flag a Kubernetes approver decides, as before. Put the same exact HTTPS
issuance endpoint in the operator-owned `Secret/trstctl-cert-manager-issuer`'s
`signer-url` value and in the Issuer's `spec.signerURL`. A mismatch, an invalid
`ttlSeconds`, or a `caAuthorityID` that differs from the URL leaves the Issuer
`Ready=False`; it never silently selects the configured CA. `ttlSeconds` caps
the requested lifetime for cert-manager, native Kubernetes CSRs, and trstctl
Certificates. A request that names no lifetime (no `spec.duration`, no
`spec.expirationSeconds`) gets the `default_validity` of the profile that the CA uses, cut to
`ttlSeconds` and to the profile's `max_validity`; when the profile sets no default, it gets 24 hours.
A request that names a lifetime, even 24 hours, gets that lifetime. A control plane of an older
release signs for 24 hours in both cases. For a native CSR the requester's annotations can name a namespaced
Issuer, so the smallest `ttlSeconds` across the ClusterIssuer and every Issuer of
that name applies. The CA's own profile can restrict it further. The earlier
`profileName` field is unsupported by this endpoint and is no longer offered by
the CRD; an old stored object that still sets it is NotReady. This deployment
configures one CA endpoint for its issuer controller.

The older `--cert-manager-issuer` fixed-name bridge signs only requests in the
agent namespace and does not read Issuer resources. It cannot run alongside
`--cert-manager-controller`; the shipped issuer Deployment uses the resource-aware
controller so Issuer configuration governs every signing decision.

The agent confirms the named
trstctl issuer resource exists in the correct scope: a `ClusterIssuer` can serve
requests in any namespace, while an `Issuer` serves only requests in its own
namespace. It forwards the CSR and requested
`CertificateRequest.spec.duration` to the configured issuance endpoint, and sets
the request `Ready=True` with the issued certificate. When duration is absent,
the agent requests 24 hours; the CA profile may cap the issued lifetime. cert-manager
then writes `Secret/web-cm-tls`. Only a CSR crosses the wire to the control plane —
never a private key. A `Ready=True` Issuer proves that its configuration matches
the operator endpoint; the issued CertificateRequest and Secret prove that the
network, token, and CA can actually complete issuance.

After each burst of changes, and on its heartbeat, the enrolled agent sends a metadata-only report over its
authenticated agent connection. A report that says what the last recorded one did only
refreshes the time shown; it is recorded again when an object changes, when a trust
rollout reaches the cluster, or after a day. `GET /api/v1/kubernetes/cert-manager-certificate-requests`
shows the current `CertificateRequest` UID, parent `Certificate` UID, state, and
SHA-256 fingerprint of the issued leaf. The agent verifies the request signature
and that the leaf contains the request's exact public key before reporting a
ready binding. `GET /api/v1/certificates/{id}` and the
certificate inventory return `kubernetes_provenance` only when that fingerprint
matches a certificate issued by trstctl. The event projection retains this
exact binding after cert-manager removes the request. The Certificates console
labels the leaf **cert-manager renewal observed**, links to the exact request
under Workloads & Machines, and shows both UIDs. A leaf that one of trstctl's own
`Certificate` objects asked for carries `source: native` in `kubernetes_provenance`
(and `cert-manager` otherwise), and the console labels it **Kubernetes Certificate
renewal observed** with the `Certificate` alone, as it has no request. A name, SAN, or idempotency-key
prefix never creates the link. Earlier leaves for which no authenticated report
exists remain unlinked.

This observation proves that the agent saw the issued leaf in the approved
request's status. Check `Secret/web-cm-tls` with `kubectl`, then read the actual
listener with a stock TLS client to prove delivery and serving. The provenance
field and console never claim those later effects on their own. A stale report
also does not prove the controller is currently healthy; the Workloads view
shows report freshness and reconcile completion separately.

Grant a distinct approver only the signer name it reviews. This example creates
its own identity, gives it request read and status update access only in `apps`,
and limits its signer approval grant to the `trstctl` ClusterIssuer. cert-manager
stores the approval condition on `certificaterequests/status`; it does not expose
an `approval` subresource. The status grant can also change other request
conditions, so keep this identity separate from the issuer agent. The agent
service account needs neither grant:

```yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: trstctl-web-approver
  namespace: apps
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: trstctl-web-approver
rules:
  - apiGroups: [cert-manager.io]
    resources: [signers]
    resourceNames: [clusterissuers.trstctl.com/trstctl]
    verbs: [approve]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: trstctl-web-approver
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: trstctl-web-approver
subjects:
  - kind: ServiceAccount
    name: trstctl-web-approver
    namespace: apps
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: trstctl-web-request-approver
  namespace: apps
rules:
  - apiGroups: [cert-manager.io]
    resources: [certificaterequests]
    verbs: [get, list]
  - apiGroups: [cert-manager.io]
    resources: [certificaterequests/status]
    verbs: [update]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: trstctl-web-request-approver
  namespace: apps
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: trstctl-web-request-approver
subjects:
  - kind: ServiceAccount
    name: trstctl-web-approver
    namespace: apps
```

After inspecting the generated request, the approver can approve it with a
short-lived token minted for this identity and a kubeconfig containing that
token:

```sh
kubectl -n apps get certificaterequest
KUBECONFIG=<approver-kubeconfig> cmctl approve -n apps <request-name> --reason pki-review
```

cert-manager documents the [exact signer
RBAC syntax](https://cert-manager.io/docs/usage/certificaterequest/) and
[`cmctl approve`](https://cert-manager.io/docs/reference/cmctl/).

**After a refused request.** When a request is denied, or fails, cert-manager does not
create the next one for an hour. Once the cause is repaired, ask for a new request at
once with [`cmctl renew`](https://cert-manager.io/docs/reference/cmctl/#renew):

```sh
cmctl renew web-cm -n apps
```

Without `cmctl`, delete the `Certificate` and create it again from its manifest:
`kubectl -n apps delete certificates.cert-manager.io web-cm`. The Secret stays, and the new `Certificate`
asks for a request without waiting.

## Native Kubernetes CertificateSigningRequest

Kubernetes clients can use the built-in `certificates.k8s.io/v1`
`CertificateSigningRequest` API without cert-manager. The request must be
approved by Kubernetes policy first; the trstctl agent does not approve requests.
When `spec.signerName` maps to a trstctl `ClusterIssuer`, the agent forwards only
the CSR bytes and `spec.expirationSeconds` to the configured issue endpoint with
a stable idempotency key, then writes `status.certificate` on the CSR status
subresource. Kubernetes CSRs have no namespace. To choose a namespaced trstctl
`Issuer`, set `trstctl.com/issuer-kind: Issuer` and
`trstctl.com/issuer-namespace: <namespace>` annotations; otherwise the agent
will not infer a namespaced issuer from a same-named resource. If present,
`trstctl.com/issuer-name` must exactly match the issuer name in
`spec.signerName`; annotations cannot redirect a CSR to another CA. The agent
requests 24 hours if `spec.expirationSeconds` is absent, subject to the CA profile.
An approved CSR with a conflicting annotation is reported as
`failed/issuer_binding_mismatch`; an extra path segment in `spec.signerName` is
`failed/invalid_signer_name`. Correct the request and submit a new CSR instead
of looking for a missing Issuer.

```yaml
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata:
  name: web
  annotations:
    trstctl.com/issuer-kind: ClusterIssuer
spec:
  signerName: trstctl.com/trstctl
  request: <base64-pem-csr>
  expirationSeconds: 3600
  usages:
    - digital signature
    - key encipherment
    - server auth
```

Kubernetes checks `signers` authorization again when the agent writes the
certificate. The shipped agent ClusterRole grants `sign` only on
`trstctl.com/trstctl`. For another issuer name, grant the agent ServiceAccount
`sign` on that **exact** `trstctl.com/<issuer-name>` resource name, then bind
the role to `trstctl-issuer-controller` in namespace `trstctl-agents`. A Ready ClusterIssuer does
not replace this permission; the API server returns 403 without it. Keep the
approver separate: it needs `get` on CSRs, `update` on
`certificatesigningrequests/approval`, and `approve` on the same exact signer
name. The agent must not receive that approval grant. Kubernetes documents the
[approval and signing RBAC](https://kubernetes.io/docs/reference/access-authn-authz/certificate-signing-requests/#certificate-signing-authorization).

Use `trstctl-cli kubernetes csr` or
`GET /api/v1/kubernetes/certificate-signing-requests` to inspect the served
CAP-K8S-04 posture, supported signer names, required RBAC, and residuals.

## TrustBundle CA-bundle distribution

To distribute a public CA bundle into multiple namespaces, first set the
controller's Deployment arg to `--k8s-trust-namespaces=apps,payments`, using the
exact namespace names that should receive trust. The shipped value is empty and
permits no namespaces. Change it in `deploy/kubernetes/issuer-controller.yaml`, on the
line `- "--k8s-trust-namespaces="`, then render and apply the file again as in step 4 of
`deploy/kubernetes/README.md`; the Deployment restarts its pod with the new list. On a
running installation, `kubectl -n trstctl-agents edit deploy/trstctl-issuer-controller`
changes the same argument. A later render from the unchanged file puts the empty value
back. The list applies to locally created TrustBundles and
control-plane rollouts. Names beginning `kube-` are always refused. Keep the
Kubernetes RBAC grants for the intended targets.

Create a cluster-scoped trstctl `TrustBundle`. The agent parses each X.509
certificate, re-encodes the public PEM in the supplied order, and compares the
SHA-256 of those canonical bytes. The same bytes go to each admitted target.

```yaml
apiVersion: trstctl.com/v1alpha1
kind: TrustBundle
metadata:
  name: platform-roots
spec:
  caBundlePEM: |
    -----BEGIN CERTIFICATE-----
    ...
    -----END CERTIFICATE-----
  target:
    configMapName: platform-ca-bundle
    key: ca-bundle.pem
    namespaces:
      - apps
      - payments
```

The agent writes `data["ca-bundle.pem"]` in `ConfigMap/platform-ca-bundle` in
`apps` and `payments`. A new object gets the labels
`app.kubernetes.io/managed-by: trstctl-agent` and
`trstctl.com/trust-bundle: platform-roots`. Both labels must match on an
existing object before it can be updated. Other data keys are preserved. The
controller rewrites an edited or missing owned copy on a watch event or resync.
An already matching copy is left alone.

The shipped issuer Deployment has no ConfigMap write grant by default.
For each `apps` or `payments` target in this example, copy
`deploy/kubernetes/rbac-trust-configmaps.yaml`, set both Role and RoleBinding
`metadata.namespace` values to that exact namespace, and apply that copy.
The opt-in grant has `get`, `list`, `watch`, `create`, `update` and `patch` on
ConfigMaps only within its namespace. The controller watches admitted namespaces
so it can restore a deleted bundle without waiting for its periodic resync.
Without the grant, distribution reports an authorization failure for that
target. Keep trust-anchor ConfigMaps in `trstctl` and `trstctl-agents` outside
the controller's writable target namespaces.

Use exact Kubernetes names for namespaces and targets. A TrustBundle name
must fit in its 63-character ownership label. The target names
`trstctl-ca-bundle` and `trstctl-secrets-csi` are reserved, including when they
carry matching labels. Omit optional fields to use their defaults. The CRD
preserves an explicit `null` for the controller to refuse. A bad target or
namespace anywhere in the list blocks the bundle before it touches any target.
An API failure after preflight can leave a partial distribution, since
Kubernetes writes each object independently.

`kubectl get trustbundles.trstctl.com` shows `Ready=False` and the `DistributionFailed`
reason when distribution fails for an eligible local CR or a CR with a valid
agent-owned rollout identity. The agent leaves status untouched for reserved
names and unowned remote identities. Correct the spec, local
allowlist or Kubernetes grant and verify the next reconcile. Use
`trstctl-cli kubernetes trust-bundles` or `GET /api/v1/kubernetes/trust-bundles`
for CAP-K8S-07 posture, required RBAC, and status fields.

### Secret and ClusterTrustBundle targets

Some consumers read CA bundles from Secrets, and Kubernetes can mount a
`ClusterTrustBundle` into pods through a projected volume. A locally authored TrustBundle can
name either or both, next to its ConfigMaps:

```yaml
  target:
    namespaces: [apps, payments]
    secret:
      name: platform-ca      # an Opaque Secret in each target namespace
      key: ca.crt            # optional; default ca.crt
    clusterTrustBundle:
      name: platform-roots   # cluster-scoped, no signer name
```

Both hold the same public CA certificates and carry the agent's labels
(`app.kubernetes.io/managed-by: trstctl-agent`, `trstctl.com/trust-bundle`);
the agent never changes a Secret or ClusterTrustBundle of that name that
someone else created, and reports it instead. The TrustBundle's status adds
`secretTargets` and `clusterTrustBundle`.

- **Secrets** outside the agent's own namespace need the opt-in grant in
  `deploy/kubernetes/rbac-trust-secrets.yaml`. It lets the agent read any
  Secret by name, so apply it only where that is acceptable, or bind a
  namespaced Role with `get`, `create`, `update` and `patch` on Secrets in each
  target namespace instead. Without a grant, the TrustBundle names the
  namespace it could not write and the file to apply.
- **ClusterTrustBundles** need a cluster that serves
  `certificates.k8s.io/v1beta1` `clustertrustbundles` (beta, and off by default
  through Kubernetes 1.35: enable the `ClusterTrustBundle` feature gate and that
  API in the API server's `--runtime-config`), and, for pods to mount one, the
  `ClusterTrustBundleProjection` feature gate on the kubelets. Apply the
  separate `deploy/kubernetes/rbac-clustertrustbundles.yaml` grant for publishing;
  the default ClusterRole is read-only for these objects. On a cluster without the
  API the TrustBundle says how to enable it. A pod mounts it like this:

  ```yaml
  volumes:
    - name: trust
      projected:
        sources:
          - clusterTrustBundle:
              name: platform-roots
              path: ca.crt
  ```

### Inline CSI volumes

Where neither suits, `deploy/kubernetes/csi-trust.yaml` installs a node plugin
(CSI driver `trust.csi.trstctl.com`) that serves a TrustBundle to a pod as an
inline volume, with no copy per namespace:

```yaml
  volumes:
    - name: trust
      csi:
        driver: trust.csi.trstctl.com
        readOnly: true
        volumeAttributes:
          trustBundle: platform-roots
          key: ca.crt          # optional; default ca.crt
```

The plugin runs the agent binary in its CSI mode
(`trstctl-agent --csi-trust-socket`) on every node, beside the upstream node
driver registrar. It reads TrustBundles with its own service account, which may
only `get` them, needs no enrollment or control-plane connection, and writes
the canonical certificates into the volume as one read-only file. Local
TrustBundles are eligible by default. For remote-origin TrustBundles, set
`--k8s-trust-rollouts=true` on the CSI driver DaemonSet itself. The driver
checks the object's rollout identity and admitted bundle hash before serving it.
When the agent stops, the driver gives an open kubelet call about two seconds to finish and then
cuts it off, as the other servers of the agent do, so a stuck call cannot hold up a restart.
The namespace allowlist controls the controller's object fan-out. CSI volume
access uses Kubernetes Pod admission and kubelet volume authorization. The plugin never
mounts anything and drops every capability, but runs as root because the
kubelet's pod directories are root-owned. The CSIDriver asks the kubelet to
republish volumes periodically, so a changed TrustBundle reaches running pods
on the next republish rather than at once. Render the image digest before
applying it:

```sh
TRSTCTL_AGENT_DAEMONSET_TEMPLATE=deploy/kubernetes/csi-trust.yaml \
  scripts/release/render-kubernetes-agent-daemonset.sh ghcr.io/<owner>/trstctl@sha256:<digest> \
  | kubectl apply -f -
```

### Secrets as inline CSI volumes

`deploy/kubernetes/csi-secrets.yaml` installs a second, separate node plugin
(CSI driver `secrets.csi.trstctl.com`) that hands a pod its secrets as an inline
volume in a memory filesystem, read with the pod's own service-account token,
with no Kubernetes Secret object. The control plane needs a `kubernetes`
machine-login method for this cluster's service-account issuer and the
`trstctl` audience. Put the server, its CA and the tenant in the
`trstctl-secrets-csi` ConfigMap, then render the image digest and apply:

```sh
TRSTCTL_AGENT_DAEMONSET_TEMPLATE=deploy/kubernetes/csi-secrets.yaml \
  scripts/release/render-kubernetes-agent-daemonset.sh ghcr.io/<owner>/trstctl@sha256:<digest> \
  | kubectl apply -f -
```

Unlike the trust plugin it is privileged, because it mounts a tmpfs for each
volume. Its volume attributes and its trust boundary are in
[secrets](../features/secrets.md#secret-volumes-for-pods-with-no-kubernetes-secret-a238).

## Rolling a TrustBundle out to several clusters

Enable remote rollout execution on each participating issuer Deployment by
setting `--k8s-trust-rollouts=true` and applying
`deploy/kubernetes/rbac-trust-rollouts.yaml`. Configure the same local
`--k8s-trust-namespaces` list for all namespaces the rollout needs. The shipped
controller and CSI driver both default to `false`. With the opt-in off, the
controller refuses stored remote-origin CRs and incoming remote rollouts. The
ClusterRole grants top-level TrustBundle creation cluster-wide because
Kubernetes RBAC cannot restrict that create verb by object name; grant it only
to the dedicated controller when remote rollouts are required.

To schedule a rollout, pick the cluster IDs their controllers reported to the
control plane. `trstctl-cli kubernetes trust-bundles` lists the reporting
controllers. The first cluster is the canary.

```sh
jq -n --rawfile pem roots.pem '{name:"platform-roots", ca_bundle_pem:$pem,
  namespaces:["apps","payments"], clusters:["sha256:<canary>","sha256:<next>"]}' \
  | trstctl-cli kubernetes trust-rollouts start -f -
```

New rollouts record the canonical public PEM and its SHA-256. The canary
receives the desired revision on its next posture report. The cluster agent
creates or revises the remote-owned `TrustBundle/platform-roots` and records
`trstctl.com/rollout-id` and `trstctl.com/rollout-sha256`. A rollout can update
only a prior TrustBundle it can identify as rollout-owned. Remote TrustBundles
can distribute to ConfigMaps. Secret and ClusterTrustBundle fan-out require a
locally authored CR.

A matching Ready posture report allows the canary gate to advance. Check the
live TrustBundle annotations and read back each intended target when verifying
a revision. Posture compares name and public PEM hash, so the same hash alone
cannot establish which revision or target set was applied. Use `trstctl-cli
kubernetes trust-rollouts get`, `GET /api/v1/kubernetes/trust-rollouts/{id}`, or
the Workloads console to see the report and each cluster's state. Starting a
new rollout of the same name replaces the earlier one cluster by cluster.

### Which agent may report a cluster

A cluster is reported by one controller agent: the agent that first reported
it. The control plane records that binding, and one agent controls one cluster.
A report for the cluster from any other agent in the tenant is refused with
`PermissionDenied`. A refused report records nothing, advances no rollout,
changes no posture or cert-manager provenance, and returns no desired trust
bundles. An agent that already controls a cluster cannot report a second one.
When the controller agent is offboarded, the cluster moves to the next agent
that reports it, provided that agent does not control another cluster. Run one
controller identity per cluster, and offboard the old agent before you replace
it with a new identity.

### Upgrade and recover trust rollouts

1. Stop older controller and CSI processes or remove their effective update
   and mount authority. Pause holds future canary progression. An older agent
   can still receive dispatched work or reconcile stored rollout CRs.
2. Apply the updated TrustBundle CRD. Inventory existing CRs, ConfigMaps, and
   CSI mounts before opting in. An older agent may have put its labels on an
   existing object. Use known-good configuration to restore any such object
   and retain intentionally managed targets. The old CRD may already have
   converted an explicit null to an omitted or defaulted field.
3. Upgrade all control-plane writers and projectors before resuming writes.
   New starts use event schema v2. The upgraded projector preserves the
   original bytes and hash of a v1 event. If the agent refuses an older bundle
   because its hash differs after canonicalization, create a new rollout from
   the intended public certificates. A validated delivery is required to
   re-admit a stored remote CR that predates the hash annotation.
4. Enable the participating agents. Verify a known canary's actual targets
   before widening distribution. Turning opt-in off fences new agent work and
   keeps previously published objects and mount files in place. Keep older
   agents fenced on rollback. Once v2 events exist, keep v2-capable projectors
   or stop incompatible projectors until they can read the journal.

If a rollout start was interrupted between append and projection, keep the
same `Idempotency-Key`. A 503 can indicate that an exact retained event is
awaiting its read-model row. For a known or suspected interruption, stop
writers, live and warm projectors, and consumers of desired state before
recovery. On external PostgreSQL and external NATS, run `trstctl --rebuild`
against the retained journal, then check the rebuilt rollout and cluster
states and independently verify the desired revision for each cluster before
reopening. A successful retry or warm restart alone cannot establish
that earlier dispatches were rebuilt in source order. On bundled PostgreSQL
or embedded NATS, keep the affected rollout writes, desired delivery, and
remote execution fenced pending qualified ordered recovery. The shipped
`--rebuild` command requires both datastores to be external.

## trstctl native Certificate API

If you do not want cert-manager to own the workload object, create a trstctl
`Certificate` directly. It needs an issuer first: the [`ClusterIssuer`](#cert-manager-external-issuer)
above, with `caAuthorityID`, whether or not cert-manager is installed. The agent verifies
the referenced trstctl `Issuer` or `ClusterIssuer` exists, generates the workload key
locally, forwards only the CSR to the served trstctl issuance endpoint, writes
`Secret/<secretName>` as a `kubernetes.io/tls` Secret, and marks the `Certificate` Ready.
Until the issuer exists the `Certificate` waits. Its `Ready` condition is `False` with
reason `IssuerNotFound` and a message that names the issuer it asks for (`IssuerNotReady`
when the issuer exists but cannot sign, with its reason), the console says
`issuer_not_found`, and one event on the `Certificate` says the same, so that
`kubectl describe` shows it. The controller needs the `create` grant on `events` that
`deploy/kubernetes/rbac.yaml` carries; without it the condition still holds the message.

```yaml
apiVersion: trstctl.com/v1alpha1
kind: Certificate
metadata:
  name: web
  namespace: apps
spec:
  secretName: web-tls
  commonName: web.apps.svc.cluster.local
  dnsNames:
    - web.apps.svc.cluster.local
    - web.apps
  keyAlgorithm: ECDSA-P256
  issuerRef:
    name: trstctl
    kind: ClusterIssuer
    group: trstctl.com
```

The private key is generated inside the agent process, carried as `[]byte`, wiped
after the Kubernetes Secret write, and never sent to the control plane. The
served controller test proves the path: `Certificate` -> local CSR -> trstctl
signer -> `Secret` -> `Certificate.status.conditions[Ready=True]`.

A pod that mounts `Secret/web-tls` sees a replaced Secret only after the kubelet syncs
it, which takes one to two minutes. A pod that reads the certificate once at start,
or that was started with the Secret as `subPath` or an environment variable, never sees
it: restart that pod, or have it reload the file.

How an application picks up a renewed Secret is the application's part, not trstctl's. Mount the
Secret as a directory (not `subPath`), and have the program read the files again when they
change: most servers do on a signal (`nginx -s reload`, `kill -HUP`), and a program that cannot be
told can run a small loop beside it that compares the file's checksum and sends the signal. A controller that
restarts a pod when a Secret changes does the same job. Renew early enough to leave the kubelet and
the reload time: the certificate is renewed two thirds into its life, and an issuer with `ttlSeconds`
of two hours renews after 80 minutes.

The agent renews the certificate with a new key two thirds of the way through
the validity it had when issued. `status.notBefore` and `status.notAfter` record
the issued validity, `status.renewalTime` when the replacement is due, and
`status.specHash` the spec it was issued for: a changed spec (another name, key
algorithm or Secret) is reissued at once, and a deleted Secret is reissued at
the next re-check. The issuer's `ttlSeconds` and the CA profile bound the
lifetime; without either, a certificate lasts 24 hours and is renewed after
about 16. trstctl does not renew these certificates; the controller does, and the controller's
report of the new certificate marks the one it replaced as superseded. When it stops
(it is down, its token is refused, or the cluster lost its connection), trstctl warns once
that the client has not asked for a new certificate, in the last quarter of the
certificate's life, and lists the certificate as needing action. The warning names the
certificate's names and points to the controller. When you delete a `Certificate`, the
cluster's next complete report no longer names it, and nobody is warned.

`ttlSeconds` must be 600 or more. A certificate is renewed when a third of its life is
left, so 600 seconds leaves 200 for Kubernetes to bring the changed Secret into a running
pod's volume, which takes up to two minutes, and for the pod's server to load it. With a
shorter lifetime a pod serves expired certificates between renewals, so the issuer is
`Ready=False` with reason `TTLTooShort`, its message names the value to use, and nothing
is issued through it. The CRD schema keeps `minimum: 1`: a stricter minimum would make
Kubernetes before 1.30 refuse every update of an issuer that already has a shorter value,
the status update that reports the problem as well. A certificate is also valid from a few
minutes before it was issued (`TRSTCTL_LIFECYCLE_NOT_BEFORE_SKEW`), for clients whose
clock is behind.

**Workloads & Machines → Kubernetes controller evidence** in the console, `trstctl-cli kubernetes
certificates` and `GET /api/v1/kubernetes/certificates` list the `Certificate` objects of
every connected cluster, whether each is ready and why one is not, and the fingerprint of
the certificate that its Secret holds. The certificate's own page links back to the
object.

**Secrets in other namespaces.** The shipped RBAC (`deploy/kubernetes/rbac.yaml`)
lets the controller use Secrets only in its own namespace. A `Certificate` in a
workload namespace needs a namespaced grant there, or nothing is issued and the
`Certificate` reports `Ready=False` with reason `SecretAccessDenied` (and the
controller logs the same line). Bind a Role in each workload namespace:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: trstctl-certificate-secrets, namespace: apps}
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "create", "update", "patch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: trstctl-certificate-secrets, namespace: apps}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: trstctl-certificate-secrets}
subjects:
  - {kind: ServiceAccount, name: trstctl-issuer-controller, namespace: trstctl-agents}
```

The two commands that make it for one namespace are in the `Certificate`'s event:
`kubectl -n apps create role trstctl-certificates --verb=get,create,update,patch --resource=secrets`, then
`kubectl -n apps create rolebinding trstctl-certificates --role=trstctl-certificates --serviceaccount=trstctl-agents:trstctl-issuer-controller`.
Do not apply `deploy/kubernetes/rbac-trust-secrets.yaml` for this: it lets the controller read
the Secrets of every namespace, which a TrustBundle that targets a Secret in many namespaces
may need and one workload namespace does not.
The controller tries a refused Secret again every 15 seconds, so the `Certificate` is
Ready within that time after the Role exists, and its message says so. Any other failure
reports `Ready=False` with reason `IssueFailed`, the error, and when the controller tries
again (a refused token reports `TokenRefused`); `kubectl describe certificates.trstctl.com <name>`
shows the condition and its event.

## End-to-end test

`test/e2e/kubernetes` exercises the secret destination, the legacy raw
`CertificateRequest` bridge, the full cert-manager
`Certificate` -> trstctl `ClusterIssuer` -> `Secret` flow, and the event-driven
controller (with its re-check ten minutes away: a TrustBundle copied and a
deleted copy restored, an approved native CSR signed, a trstctl `Certificate`
issued and renewed) against a real API server. The unit acceptance suite also exercises the trstctl-native
`Certificate` -> local CSR -> `Secret` flow and the native Kubernetes
`CertificateSigningRequest` -> status.certificate flow plus `TrustBundle` ->
namespace ConfigMap distribution through the same controller. CI runs the kind path with cert-manager installed (the
`kubernetes / kind e2e` job). The agent uses its restricted service-account token
(`K8S_TOKEN`); fixtures and verification use an admin token (`K8S_ADMIN_TOKEN`),
because the agent service account is least-privilege and cannot create
cert-manager resources. Locally:

```sh
export K8S_SERVER=... K8S_TOKEN=... K8S_ADMIN_TOKEN=... K8S_CA_FILE=... K8S_NAMESPACE=trstctl
go test -tags e2e ./test/e2e/kubernetes/...
```

Manual kind check for the RUNOPS-002 multi-node bootstrap path:

```sh
kind create cluster --name trstctl-runops-002 --config - <<'YAML'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
  - role: worker
  - role: worker
YAML

kubectl get nodes -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}'
# Then run the deploy block above and confirm Secret/trstctl-agent-bootstrap has
# one key per listed node before applying the rendered DaemonSet.
```

The controller merges into a request's status (it preserves conditions such as
cert-manager's `Approved`, upserting `Ready`), so it composes with cert-manager's
approval flow. The kind test's separate admin fixture explicitly approves each
request before the restricted agent signs it. The platform-neutral logic is
covered on every platform by unit tests against an in-process Kubernetes API double.
