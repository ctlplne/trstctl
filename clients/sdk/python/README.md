# trstctl Python SDK

`trstctl-sdk` is the official Python client for the served trstctl REST API. It
is generated and tested against `clients/sdk/openapi.json`, the pinned copy of
the OpenAPI document served by the control plane.

The runtime uses only the Python standard library and provides the same client
contract as the Go and TypeScript SDKs:

- `Authorization: Bearer <token>` on every call, plus optional `X-Tenant-ID`;
- `Idempotency-Key` on every mutation, auto-generated when not supplied and held
  stable across automatic retries;
- RFC 7807 `application/problem+json` responses as `ProblemError`;
- bounded retries for `429`, `502`, `503`, and `504`, honoring `Retry-After`;
- OpenAPI-derived `TypedDict` aliases in `trstctl_sdk.types`.

```python
import subprocess

from trstctl_sdk import ProblemError, TrstctlClient

# TRSTCTL_SERVER, TRSTCTL_TOKEN, optional TRSTCTL_TENANT, and TRSTCTL_CA_FILE — the CA
# bundle that signed the control plane's certificate (a self-hosted control plane
# usually has a private CA; never disable verification to make it connect).
client = TrstctlClient.from_env()

try:
    # The key is made here and stays here; only the signing request is sent.
    subprocess.run(["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-keyout", "payments.key", "-out", "payments.csr", "-subj", "/CN=payments.service",
                    "-addext", "subjectAltName=DNS:payments.service"], check=True)
    with open("payments.csr") as csr:
        issued = client.issue_pki_secret(csr_pem=csr.read(), ttl_seconds=900)
    client.create_secret(
        "apps/payments/api-token",
        "initial-fixture-value",
        idempotency_key="payments-secret-create",
    )
    current = client.get_secret("apps/payments/api-token")
except ProblemError as exc:
    print(exc.http_status, exc.title, exc.detail)
    raise

print(issued["serial"], current["version"])
```

An owner and a certificate rule:

```python
owner = client.create_owner({"kind": "team", "name": "release-engineering"}, idempotency_key="owner-release")
rule = client.create_profile(
    "web",
    {"max_validity": "2160h", "allowed_dns_suffixes": ["shop.example.com"], "default_owner_id": owner["id"]},
    idempotency_key="rule-web-1",
)
if "approval_id" in rule:
    print("a second person approves", rule["approval_id"], "before the rule takes effect")
```

A change that waits for a second person fails with a `ProblemError` that names the request.
`wait_for_approval` returns when the request is no longer waiting, however it ended; send the
change again with the same idempotency key, and the answer says whether it was approved.

Environment variables used by `TrstctlClient.from_env()`:

```bash
export TRSTCTL_SERVER=https://localhost:8443
export TRSTCTL_TOKEN=trst_...
export TRSTCTL_TENANT=11111111-1111-1111-1111-111111111111
```

Regenerate the OpenAPI type aliases from the repo root:

```bash
make sdk
make sdk-check
make sdk-test
```
