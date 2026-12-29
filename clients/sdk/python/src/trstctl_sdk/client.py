"""Dependency-free Python runtime for the trstctl served OpenAPI contract.

The resource shapes are generated into :mod:`trstctl_sdk.types` from
``clients/sdk/openapi.json``. This runtime adds the behavior every caller needs:
bearer auth, optional tenant hint, stable Idempotency-Key on mutations, RFC 7807
problem parsing, and bounded retries that honor Retry-After.
"""

from __future__ import annotations

import ipaddress
import json
import os
import ssl
import time
import uuid
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from typing import Any, Mapping, MutableMapping, Optional, Sequence, Union
from urllib import error, parse, request

DEFAULT_USER_AGENT = "trstctl-python-sdk/1"


@dataclass(frozen=True)
class RetryPolicy:
    """Retry behavior for request and mutation calls."""

    max_attempts: int = 4
    base_delay_seconds: float = 0.2
    max_delay_seconds: float = 5.0

    @classmethod
    def from_value(cls, value: Optional[Union["RetryPolicy", Mapping[str, Any]]]) -> "RetryPolicy":
        if value is None:
            return DEFAULT_RETRY
        if isinstance(value, RetryPolicy):
            return value
        return cls(
            max_attempts=int(value.get("max_attempts", DEFAULT_RETRY.max_attempts)),
            base_delay_seconds=float(value.get("base_delay_seconds", DEFAULT_RETRY.base_delay_seconds)),
            max_delay_seconds=float(value.get("max_delay_seconds", DEFAULT_RETRY.max_delay_seconds)),
        ).with_defaults()

    def with_defaults(self) -> "RetryPolicy":
        return RetryPolicy(
            max_attempts=self.max_attempts if self.max_attempts >= 1 else DEFAULT_RETRY.max_attempts,
            base_delay_seconds=self.base_delay_seconds if self.base_delay_seconds > 0 else DEFAULT_RETRY.base_delay_seconds,
            max_delay_seconds=self.max_delay_seconds if self.max_delay_seconds > 0 else DEFAULT_RETRY.max_delay_seconds,
        )


DEFAULT_RETRY = RetryPolicy()


class ProblemError(Exception):
    """RFC 7807 problem+json error returned by the trstctl API."""

    def __init__(self, http_status: int, body: Optional[Mapping[str, Any]] = None, retry_after_seconds: Optional[int] = None):
        body = dict(body or {})
        self.http_status = http_status
        self.type = body.get("type") if isinstance(body.get("type"), str) else None
        self.title = body.get("title") if isinstance(body.get("title"), str) else None
        self.status = body.get("status") if isinstance(body.get("status"), int) else None
        self.detail = body.get("detail") if isinstance(body.get("detail"), str) else None
        self.instance = body.get("instance") if isinstance(body.get("instance"), str) else None
        self.retry_after_seconds = retry_after_seconds
        self.extensions = {k: v for k, v in body.items() if k not in {"type", "title", "status", "detail", "instance"}}
        label = self.title or ""
        if self.detail:
            label = f"{label}: {self.detail}" if label else self.detail
        super().__init__(f"trstctl: {http_status} {label}".strip())

    @property
    def is_rate_limited(self) -> bool:
        return self.http_status == 429


def is_problem(err: BaseException) -> bool:
    return isinstance(err, ProblemError)


def new_idempotency_key() -> str:
    return str(uuid.uuid4())


_MUTATING = {"POST", "PUT", "PATCH", "DELETE"}
_RETRYABLE = {429, 502, 503, 504}


def _require_secure_base_url(base_url: str, allow_insecure_http: bool) -> None:
    """Refuse cleartext http:// to a non-loopback host (C0393).

    The bearer token would cross the network unprotected. The opt-in is the
    ``allow_insecure_http`` argument or ``TRSTCTL_ALLOW_INSECURE_HTTP=1``.
    """

    if allow_insecure_http or os.environ.get("TRSTCTL_ALLOW_INSECURE_HTTP") == "1":
        return
    parsed = parse.urlsplit(base_url.strip())
    if parsed.scheme.lower() != "http":
        return
    host = (parsed.hostname or "").lower()
    if host == "localhost" or host.endswith(".localhost"):
        return
    try:
        if ipaddress.ip_address(host).is_loopback:
            return
    except ValueError:
        pass
    raise ValueError(
        f"trstctl: refusing http://{parsed.netloc}: the API token would be sent in clear text; "
        "use https, or pass allow_insecure_http=True (env TRSTCTL_ALLOW_INSECURE_HTTP=1)"
    )


class _NoRedirectHandler(request.HTTPRedirectHandler):
    """Refuses every redirect.

    A control plane answers at the address it was configured with. Following a
    3xx would send the bearer token, tenant and idempotency key to whatever
    host the response names, so the redirect surfaces as a ProblemError.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


class TrstctlClient:
    """SDK entry point for a trstctl control plane."""

    def __init__(
        self,
        *,
        base_url: str,
        token: Optional[str] = None,
        tenant: Optional[str] = None,
        timeout: float = 30.0,
        retry: Optional[Union[RetryPolicy, Mapping[str, Any]]] = None,
        user_agent: str = DEFAULT_USER_AGENT,
        opener: Optional[request.OpenerDirector] = None,
        ca_file: Optional[str] = None,
        allow_insecure_http: bool = False,
    ) -> None:
        if not base_url:
            raise ValueError("trstctl: base_url is required")
        _require_secure_base_url(base_url, allow_insecure_http)
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.tenant = tenant
        self.timeout = timeout
        self.retry = RetryPolicy.from_value(retry)
        self.user_agent = user_agent
        if opener is None and ca_file:
            # A self-hosted control plane usually presents a certificate from a
            # private CA. Validate against exactly that bundle; never disable
            # verification to make a private CA work.
            context = ssl.create_default_context(cafile=ca_file)
            opener = request.build_opener(request.HTTPSHandler(context=context), _NoRedirectHandler())
        self.opener = opener or request.build_opener(_NoRedirectHandler())

    @classmethod
    def from_env(cls, **kwargs: Any) -> "TrstctlClient":
        """Build a client from TRSTCTL_SERVER, TRSTCTL_TOKEN, TRSTCTL_TENANT, and TRSTCTL_CA_FILE (the CA bundle that signed the control plane's certificate; the same variable the CLI reads)."""

        base_url = os.environ.get("TRSTCTL_SERVER") or os.environ.get("TRSTCTL_ENDPOINT")
        if not base_url:
            raise ValueError("TRSTCTL_SERVER is required")
        kwargs.setdefault("ca_file", os.environ.get("TRSTCTL_CA_FILE") or None)
        return cls(
            base_url=base_url,
            token=os.environ.get("TRSTCTL_TOKEN"),
            tenant=os.environ.get("TRSTCTL_TENANT"),
            **kwargs,
        )

    def request(
        self,
        method: str,
        path: str,
        *,
        body: Optional[Any] = None,
        query: Optional[Mapping[str, Any]] = None,
        idempotency_key: Optional[str] = None,
    ) -> Any:
        method = method.upper()
        url = self._url(path, query)
        headers: MutableMapping[str, str] = {
            "Accept": "application/json, application/problem+json",
            "User-Agent": self.user_agent,
        }
        # Credentials and request identity never follow a redirect, even with a
        # caller-supplied opener that does follow them.
        private: MutableMapping[str, str] = {}
        if self.token:
            private["Authorization"] = f"Bearer {self.token}"
        if self.tenant:
            private["X-Tenant-ID"] = self.tenant
        if method in _MUTATING:
            private["Idempotency-Key"] = idempotency_key or new_idempotency_key()

        data = None
        if body is not None:
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"

        last_error: Optional[BaseException] = None
        for attempt in range(1, self.retry.max_attempts + 1):
            req = request.Request(url, data=data, headers=dict(headers), method=method)
            for name, value in private.items():
                req.add_unredirected_header(name, value)
            try:
                with self.opener.open(req, timeout=self.timeout) as resp:
                    return self._decode_success(resp.status, resp.read())
            except error.HTTPError as exc:
                # HTTPError is also the response stream. Release it before
                # backing off, including when the error body is interrupted.
                with exc:
                    retry_after = _parse_retry_after(exc.headers.get("Retry-After"))
                    problem = self._problem(exc.code, exc.read(), retry_after)
                last_error = problem
                if exc.code in _RETRYABLE and attempt < self.retry.max_attempts:
                    time.sleep(self._backoff(attempt, retry_after))
                    continue
                raise problem from None
            except error.URLError as exc:
                last_error = exc
                if attempt < self.retry.max_attempts:
                    time.sleep(self._backoff(attempt, None))
                    continue
                raise
        assert last_error is not None
        raise last_error

    def create_owner(self, owner: Mapping[str, Any], *, idempotency_key: Optional[str] = None) -> Any:
        """Create an owner. ``owner`` needs ``kind`` and ``name``; see the OwnerRequest type."""
        return self.request("POST", "/api/v1/owners", body=dict(owner), idempotency_key=idempotency_key)

    def get_owner(self, owner_id: str) -> Any:
        return self.request("GET", f"/api/v1/owners/{_id_segment(owner_id)}")

    def update_owner(self, owner_id: str, owner: Mapping[str, Any], *, idempotency_key: Optional[str] = None) -> Any:
        """Replace an owner: fields left out of ``owner`` are cleared."""
        return self.request("PUT", f"/api/v1/owners/{_id_segment(owner_id)}", body=dict(owner), idempotency_key=idempotency_key)

    def delete_owner(self, owner_id: str, *, idempotency_key: Optional[str] = None) -> None:
        self.request("DELETE", f"/api/v1/owners/{_id_segment(owner_id)}", idempotency_key=idempotency_key)

    def list_owners(self, *, limit: Optional[int] = None, cursor: Optional[str] = None) -> Any:
        return self.request("GET", "/api/v1/owners", query={"limit": limit, "cursor": cursor})

    def create_profile(
        self,
        name: str,
        spec: Mapping[str, Any],
        *,
        expected_active_version: Optional[int] = None,
        idempotency_key: Optional[str] = None,
    ) -> Any:
        """Save a new profile version. Pass ``expected_active_version`` when editing, so a
        version saved meanwhile is refused. A change that needs a second approver answers
        with an ``approval_id`` and no profile."""
        body: dict[str, Any] = {"name": name, "spec": dict(spec)}
        if expected_active_version is not None:
            body["expected_active_version"] = expected_active_version
        return self.request("POST", "/api/v1/profiles", body=body, idempotency_key=idempotency_key)

    def list_profiles(self) -> Any:
        """The active version of every profile."""
        return self.request("GET", "/api/v1/profiles")

    def get_profile_version(self, name: str, version: int) -> Any:
        return self.request("GET", f"/api/v1/profiles/{_id_segment(name)}/versions/{int(version)}")

    def list_certificates(
        self,
        *,
        status: Optional[str] = None,
        q: Optional[str] = None,
        expiring_before: Optional[str] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
    ) -> Any:
        return self.request(
            "GET",
            "/api/v1/certificates",
            query={"status": status, "q": q, "expiring_before": expiring_before, "limit": limit, "cursor": cursor},
        )

    def get_certificate(self, certificate_id: str) -> Any:
        return self.request("GET", f"/api/v1/certificates/{_id_segment(certificate_id)}")

    def list_approval_requests(self, *, status: Optional[str] = None, limit: Optional[int] = None, cursor: Optional[str] = None) -> Any:
        return self.request("GET", "/api/v1/approval-requests", query={"status": status, "limit": limit, "cursor": cursor})

    def wait_for_approval(self, request_id: str, *, timeout: float = 300.0, interval: float = 2.0) -> None:
        """Return once the request is no longer pending, then repeat the held change with its
        original idempotency key. Raises ``TimeoutError`` if it is still pending after ``timeout`` seconds."""
        deadline = time.monotonic() + timeout
        while True:
            if not self._approval_pending(request_id):
                return
            if time.monotonic() >= deadline:
                raise TimeoutError(f"trstctl: approval request {request_id} is still pending after {timeout:g} seconds")
            time.sleep(interval)

    def _approval_pending(self, request_id: str) -> bool:
        cursor: Optional[str] = None
        while True:
            page = self.list_approval_requests(status="pending", limit=100, cursor=cursor)
            if any(item.get("id") == request_id for item in page.get("items", [])):
                return True
            cursor = page.get("next_cursor")
            if not cursor:
                return False

    def preview_key_compromise(self, identity_id: str, target_id: str) -> Any:
        """Effect-free review of the exact CA records and host leaf."""
        return self.request(
            "POST", f"/api/v1/identities/{_id_segment(identity_id)}/compromise/preview",
            body={"target_id": target_id},
        )

    def execute_key_compromise(self, identity_id: str, reviewed: Mapping[str, Any], *, idempotency_key: str) -> Any:
        """Queue two independently observed effects from one reviewed command."""
        if not idempotency_key:
            raise ValueError("key compromise requires the reviewed Idempotency-Key")
        return self.request(
            "POST", f"/api/v1/identities/{_id_segment(identity_id)}/compromise",
            body=dict(reviewed), idempotency_key=idempotency_key,
        )

    def key_compromise_status(self, identity_id: str, request_key: str) -> Any:
        """Read CA and host outcomes separately by the original request key."""
        return self.request(
            "GET", f"/api/v1/identities/{_id_segment(identity_id)}/compromise",
            query={"request_key": request_key},
        )

    def issue_pki_secret(
        self,
        common_name: str = "",
        *,
        csr_pem: str = "",
        role: str = "",
        ttl_seconds: int = 3600,
        idempotency_key: Optional[str] = None,
    ) -> Any:
        """Get a short-lived certificate. Send csr_pem so that the key stays with you.

        common_name alone asks the control plane to make the key, which is deprecated and
        refused unless key generation there is on. role names the certificate rule.
        """
        body: dict = {"ttl_seconds": ttl_seconds}
        if csr_pem:
            body["csr_pem"] = csr_pem
        else:
            body["common_name"] = common_name
        if role:
            body["role"] = role
        return self.request("POST", "/api/v1/secrets/pki", body=body, idempotency_key=idempotency_key)

    def revoke_certificates(self, certificate_ids: Sequence[str], reason: str, *, idempotency_key: Optional[str] = None) -> Any:
        """Revoke certificates by inventory ID with an RFC 5280 reason such as "superseded"."""
        ids = list(certificate_ids)
        if not ids:
            raise ValueError("no certificate IDs to revoke")
        return self.request(
            "POST",
            "/api/v1/certificates/bulk-revoke",
            body={"certificate_ids": ids, "reason": reason},
            idempotency_key=idempotency_key,
        )

    def create_secret(self, name: str, value: str, *, idempotency_key: Optional[str] = None) -> Any:
        return self.request("POST", "/api/v1/secrets/store", body={"name": name, "value": value}, idempotency_key=idempotency_key)

    def list_secrets(self, *, limit: Optional[int] = None, cursor: Optional[str] = None) -> Any:
        return self.request("GET", "/api/v1/secrets/store", query={"limit": limit, "cursor": cursor})

    def get_secret(self, name: str, *, resolve: bool = False) -> Any:
        return self.request("GET", f"/api/v1/secrets/store/{_secret_path(name)}", query={"resolve": "true" if resolve else None})

    def rotate_secret(self, name: str, value: str, *, idempotency_key: Optional[str] = None) -> Any:
        return self.request("PUT", f"/api/v1/secrets/store/{_secret_path(name)}", body={"value": value}, idempotency_key=idempotency_key)

    def delete_secret(self, name: str, *, idempotency_key: Optional[str] = None) -> None:
        self.request("DELETE", f"/api/v1/secrets/store/{_secret_path(name)}", idempotency_key=idempotency_key)

    def _url(self, path: str, query: Optional[Mapping[str, Any]]) -> str:
        url = self.base_url + path
        if not query:
            return url
        pairs = [(k, str(v).lower() if isinstance(v, bool) else str(v)) for k, v in query.items() if v not in (None, "")]
        if not pairs:
            return url
        return url + "?" + parse.urlencode(pairs)

    def _backoff(self, attempt: int, retry_after_seconds: Optional[int]) -> float:
        if retry_after_seconds is not None:
            return min(float(retry_after_seconds), self.retry.max_delay_seconds)
        delay = self.retry.base_delay_seconds * (2 ** max(0, attempt - 1))
        return min(delay, self.retry.max_delay_seconds)

    @staticmethod
    def _decode_success(status: int, data: bytes) -> Any:
        if status == 204:
            return None
        if not data:
            return None
        return json.loads(data.decode("utf-8"))

    @staticmethod
    def _problem(status: int, data: bytes, retry_after: Optional[int]) -> ProblemError:
        try:
            parsed = json.loads(data.decode("utf-8")) if data else {}
        except json.JSONDecodeError:
            parsed = {"detail": data.decode("utf-8", errors="replace")}
        if not isinstance(parsed, Mapping):
            parsed = {"detail": str(parsed)}
        return ProblemError(status, parsed, retry_after)


def _parse_retry_after(value: Optional[str]) -> Optional[int]:
    if not value:
        return None
    try:
        return max(0, int(float(value)))
    except ValueError:
        pass
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    return max(0, int(when.timestamp() - time.time()))


def _id_segment(value: str) -> str:
    """Escape one id for a URL path; refuse one that could name another path (N0013)."""
    if value in ("", ".", "..") or "/" in value or "\\" in value or any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise ValueError("trstctl: id is empty or has a dot, slash, backslash or control segment")
    return parse.quote(value, safe="")


def _secret_path(name: str) -> str:
    parts = name.strip().split("/")
    for part in parts:
        if part in ("", ".", "..") or "\\" in part or any(ord(c) < 0x20 or ord(c) == 0x7F for c in part):
            raise ValueError("trstctl: secret name has an empty, dot, backslash or control segment")
    return "/".join(parse.quote(part, safe="") for part in parts)
