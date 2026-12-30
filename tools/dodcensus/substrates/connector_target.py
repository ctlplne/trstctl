#!/usr/bin/env python3
"""Out-of-process native-connector target used only by the sealed DoD census."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, parse_qsl, quote, unquote, urlparse
from urllib.request import Request, urlopen


CERT_RE = re.compile(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----\s*", re.S)


class LoopbackHTTPServer(ThreadingHTTPServer):
    """Bind without HTTPServer's reverse-DNS lookup on loopback."""

    def server_bind(self) -> None:
        socketserver.TCPServer.server_bind(self)
        self.server_name = str(self.server_address[0])
        self.server_port = int(self.server_address[1])


def _exact(logical: str, *arguments: str):
    return lambda payload: payload.get("logical") == logical and payload.get("args") == list(arguments)


def _haproxy_validate(payload: dict) -> bool:
    args = payload.get("args")
    return (
        payload.get("logical") == "haproxy" and isinstance(args, list) and len(args) == 3
        and args[:2] == ["-c", "-f"] and isinstance(args[2], str)
        and args[2].endswith("haproxy.cfg")
    )


def _iis_import(payload: dict) -> bool:
    args = payload.get("args")
    if payload.get("logical") != "powershell" or not isinstance(args, list) or len(args) != 4:
        return False
    command = args[3] if isinstance(args[3], str) else ""
    return (
        args[:3] == ["-NoProfile", "-NonInteractive", "-Command"]
        and "Import-PfxCertificate" in command
        and "Remove-Item" in command
        and ".pfx" in command and ".pw" in command
        and "Cert:\\LocalMachine\\MY" in command
    )


def _iis_netsh_update(payload: dict) -> bool:
    args = payload.get("args")
    if payload.get("logical") != "netsh" or not isinstance(args, list) or len(args) != 7:
        return False
    return (
        args[:3] == ["http", "update", "sslcert"]
        and args[3] == "ipport=0.0.0.0:443"
        and isinstance(args[4], str) and re.fullmatch(r"certhash=[0-9A-F]{40}", args[4]) is not None
        and args[5] == "appid={4dc3e181-e14b-4a21-b022-59fc669b0914}"
        and args[6] == "certstorename=MY"
    )


# Exact activation contract for every local connector which claims a daemon
# validation/reload effect. A generic "some command ran" signal is not enough:
# the emulator accepts only the same argv sequence a real target requires.
SIGNAL_CONTRACTS = {
    "connector.nginx": [_exact("nginx", "-t"), _exact("nginx", "-s", "reload")],
    "connector.apache": [_exact("apachectl", "configtest"), _exact("apachectl", "graceful")],
    "connector.caddy": [_exact("caddy", "reload", "--force")],
    "connector.iis": [_iis_import, _iis_netsh_update],
    "connector.haproxy": [_haproxy_validate, _exact("systemctl", "reload", "haproxy")],
    "connector.postfix": [
        _exact("postfix", "check"), _exact("doveconf", "-n"),
        _exact("postfix", "reload"), _exact("doveadm", "reload"),
    ],
    "connector.postgresql": [_exact("pg_ctl", "reload")],
    "connector.mysql": [_exact("mysql-tls-reload")],
    "connector.rabbitmq": [_exact("rabbitmqctl", "eval", "ssl:clear_pem_cache().")],
    "connector.tomcat": [_exact("tomcat-tls-reload")],
}


READBACK_FILES = {
    "connector.nginx": "server.crt",
    "connector.apache": "server.crt",
    "connector.caddy": "server.crt",
    "connector.haproxy": "bundle.pem",
    "connector.postfix": "postfix.crt",
    "connector.traefik": "server.crt",
    "connector.javakeystore": "keystore.p12",
    "connector.postgresql": "server.crt",
    "connector.mysql": "server.crt",
    "connector.rabbitmq": "server.crt",
    "connector.elasticsearch": "server.crt",
    "connector.tomcat": "server.crt",
}


def signal_contract_matches(entry_id: str, index: int, payload: object) -> bool:
    contract = SIGNAL_CONTRACTS.get(entry_id)
    if contract is None or type(payload) is not dict or payload.get("entry_id") != entry_id:
        return False
    if index < 0 or index >= len(contract):
        return False
    return bool(contract[index](payload))


def signal_contract_length(entry_id: str) -> int:
    return len(SIGNAL_CONTRACTS.get(entry_id, ()))


def env(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise SystemExit(f"missing {name}")
    return value


def json_line(value: dict) -> None:
    print(json.dumps(value, sort_keys=True, separators=(",", ":")), flush=True)


def verify_sigv4(method: str, raw_path: str, headers, body: bytes, *, access_key: str, secret_key: bytes, region: str, service: str) -> bool:
    """Verify the complete canonical AWS SigV4 request, not just its prefix."""
    try:
        algorithm = "AWS4-HMAC-SHA256"
        authorization = headers.get("Authorization", "")
        if not authorization.startswith(algorithm + " "):
            return False
        fields = {}
        for item in authorization[len(algorithm) + 1:].split(","):
            name, value = item.strip().split("=", 1)
            fields[name] = value
        credential = fields["Credential"].split("/")
        if len(credential) != 5 or credential[0] != access_key or credential[2] != region or credential[3] != service or credential[4] != "aws4_request":
            return False
        signed_names = fields["SignedHeaders"].split(";")
        if signed_names != sorted(signed_names) or "host" not in signed_names:
            return False
        amz_date = headers.get("X-Amz-Date", "")
        if len(amz_date) != 16 or credential[1] != amz_date[:8]:
            return False
        parsed = urlparse(raw_path)
        canonical_uri = quote(unquote(parsed.path or "/"), safe="/-_.~")
        query_items = sorted((quote(k, safe="-_.~"), quote(v, safe="-_.~")) for k, v in parse_qsl(parsed.query, keep_blank_values=True))
        canonical_query = "&".join(f"{key}={value}" for key, value in query_items)
        canonical_headers = ""
        for name in signed_names:
            value = headers.get(name, "")
            if value == "":
                return False
            canonical_headers += f"{name}:{' '.join(value.strip().split())}\n"
        canonical_request = "\n".join((
            method, canonical_uri, canonical_query, canonical_headers,
            fields["SignedHeaders"], hashlib.sha256(body).hexdigest(),
        ))
        scope = "/".join(credential[1:])
        string_to_sign = "\n".join((algorithm, amz_date, scope, hashlib.sha256(canonical_request.encode()).hexdigest()))
        date_key = hmac.new(b"AWS4" + secret_key, credential[1].encode(), hashlib.sha256).digest()
        region_key = hmac.new(date_key, region.encode(), hashlib.sha256).digest()
        service_key = hmac.new(region_key, service.encode(), hashlib.sha256).digest()
        signing_key = hmac.new(service_key, b"aws4_request", hashlib.sha256).digest()
        expected = hmac.new(signing_key, string_to_sign.encode(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, fields["Signature"])
    except (KeyError, ValueError, TypeError):
        return False


F5_KEY = "/mgmt/tm/sys/file/ssl-key/~Common~prior.key"
F5_PROFILE = "/mgmt/tm/ltm/profile/client-ssl/dod-profile"
NS_CERT = "/nitro/v1/config/sslcertkey/dod-target"
NS_BIND = "/nitro/v1/config/sslcertkey_sslvserver_binding/dod-target"
A10_PROFILE = "/axapi/v3/slb/template/client-ssl/dod-target"
KEMP_API = "/accessv2"
ISE_NODE = "/api/v1/certs/system-certificate/ise.dod.test?page=1&size=100"
ISE_IMPORT = "/api/v1/certs/system-certificate/import"
FORTI_ADMIN = "/api/v2/cmdb/system/global"
FORTI_IMPORT = "/api/v2/monitor/vpn-certificate/local/import"
PAN_CERTIFICATES = "/config/shared/certificate"
PAN_KEY_ON_HSM = "private-key-on-hsm"
PAN_PROFILE = "/config/shared/ssl-tls-service-profile/entry[@name='dod-profile']"
PAN_PARTIAL = "<commit><partial><admin><member>dod-admin</member></admin></partial></commit>"
DUAL_TARGETS = {"connector.cisco", "connector.fortigate", "connector.paloalto"}
BINDING_READS = {
    "connector.registry": {A10_PROFILE},
    "connector.a10": {A10_PROFILE},
    "connector.f5": {F5_PROFILE, F5_KEY},
    "connector.netscaler": {NS_CERT, NS_BIND},
    "connector.kemp": {KEMP_API},
    "connector.cisco": {ISE_NODE},
    "connector.fortigate": {FORTI_ADMIN},
}
FORTI_LOCAL = "/api/v2/cmdb/vpn.certificate/local/"


def bound_name(value: str) -> bool:
    return isinstance(value, str) and re.fullmatch("dod-bound-[0-9a-f]{12}", value) is not None


class State:
    def __init__(self, entry_id: str, root: Path):
        self.entry_id = entry_id
        self.root = root
        self.requests: list[tuple[str, str, dict[str, str], bytes]] = []
        self.signals: list[dict] = []
        self.signal_error = False
        self.cert = b""
        self.readback = b""
        self.lock = threading.Lock()
        self.profile = {"certKeyChain": [{"name": "default", "cert": "prior.crt", "key": "prior.key"}]}
        self.certificate_list = [{"cert": "prior.crt", "key": "prior.key"}]
        self.commands: list[tuple[str, str]] = []
        self.active = "prior"
        self.upload = ""
        self.files: dict[str, bytes] = {}
        self.pairs: set[str] = set()
        self.pending = ""
        self.commit_started = False
        self.active_checked = False
        self.first_readback = b""
        self.preview_reads = set()
        self.envoy_secret = None
        if entry_id == "connector.envoy":
            # Public synthetic fixture. No predecessor key is loaded or returned.
            fixture = Path(__file__).resolve().parents[3] / "internal/crypto/tlsprobe/testdata/native-probe-leaf.pem"
            chain = fixture.read_bytes()
            self.envoy_secret = {"resources": [{
                "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret",
                "name": "dod-secret", "fingerprint": hashlib.sha256(ssl.PEM_cert_to_DER_cert(chain.decode())).hexdigest(),
                "tls_certificate": {"certificate_chain": {"inline_bytes": base64.b64encode(chain).decode()}},
            }]}

    def envoy_reply(self, path: str) -> bytes | None:
        if self.entry_id != "connector.envoy" or path != "/v1/sds/secrets/dod-secret":
            return None
        with self.lock:
            return json.dumps(self.envoy_secret, sort_keys=True).encode()

    def envoy_write(self, method: str, path: str, body: bytes) -> bool:
        """This project's HTTP envelope; this is not a native Envoy API."""
        if self.entry_id != "connector.envoy" or method != "PUT" or path != "/v1/sds/secrets/dod-secret":
            return False
        try:
            resource, = json.loads(body)["resources"]
            if resource["@type"] != "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret" or resource["name"] != "dod-secret":
                return False
            tls = resource["tls_certificate"]
            chain = base64.b64decode(tls["certificate_chain"]["inline_bytes"], validate=True)
            key = base64.b64decode(tls["private_key"]["inline_bytes"], validate=True)
            leaf = extract_certificate(chain)
            if not leaf or CERT_RE.sub(b"", chain).strip():
                return False
            fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(leaf.decode())).hexdigest()
            if resource["fingerprint"] != fingerprint:
                return False
            for block in CERT_RE.findall(chain)[1:]:
                checked = subprocess.run(["openssl", "x509", "-noout"], input=block, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
                if checked.returncode:
                    return False
            cert_public = subprocess.run(["openssl", "x509", "-pubkey", "-noout"], input=chain, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5)
            key_public = subprocess.run(["openssl", "pkey", "-pubout", "-passin", "pass:"], input=key, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5)
            if cert_public.returncode or key_public.returncode or not cert_public.stdout or cert_public.stdout != key_public.stdout:
                return False
        except (ValueError, TypeError, KeyError, UnicodeError, OSError, subprocess.TimeoutExpired):
            return False
        public = {"resources": [{"@type": resource["@type"], "name": resource["name"], "fingerprint": fingerprint,
                  "tls_certificate": {"certificate_chain": {"inline_bytes": base64.b64encode(chain).decode()}}}]}
        with self.lock:
            if self.envoy_secret != public:
                self.readback = b""
            self.envoy_secret = public
            self.cert = leaf
        return True

    def binding_reply(self, path: str) -> bytes | None:
        """Only expose the named appliance object after authentication."""
        # The certificate that the setting names is in the table of local certificates.
        named = self.entry_id == "connector.fortigate" and path == FORTI_LOCAL + self.active
        if not named and path not in BINDING_READS.get(self.entry_id, set()):
            return None
        with self.lock:
            if named:
                return json.dumps({"status": "success", "results": [{"name": self.active}]}).encode()
            if not self.cert:
                self.preview_reads.add(path)
            result = {
                F5_PROFILE: self.profile,
                # A key file, not a key in the FIPS card or a network HSM.
                F5_KEY: {"name": "prior.key", "securityType": "normal"},
                A10_PROFILE: {"client-ssl": {"name": "dod-target", "certificate-list": self.certificate_list}},
                KEMP_API: {},
                # A key file, and neither fipskey nor hsmkey.
                NS_CERT: {"sslcertkey": [{"certkey": "dod-target", "cert": self.active + ".crt", "key": self.active + ".key"}]},
                NS_BIND: {"sslcertkey_sslvserver_binding": [{"servername": "dod-vserver"}]},
                ISE_NODE: {"response": [{"id": "1", "friendlyName": self.active, "usedBy": "Admin"}]},
                FORTI_ADMIN: {"results": {"admin-server-cert": self.active}},
            }[path]
            if path == F5_PROFILE and self.active != "prior":
                self.active_checked = True
            return json.dumps(result).encode()

    def kemp_reply(self, body: bytes) -> bytes | None:
        """Answer one LoadMaster command for the one virtual service."""
        try:
            item = json.loads(body)
            command = item["cmd"]
        except (ValueError, TypeError, KeyError):
            return None
        with self.lock:
            result: dict = {"code": 200, "status": "ok"}
            uploaded = [name for verb, name in self.commands if verb == "addcert"]
            if command == "listvs":
                if not self.cert:
                    self.preview_reads.add(KEMP_API)
                result["VS"] = [{"Index": 1, "NickName": "dod-target",
                                 "CertFile": self.active}]
            elif command == "listcert":
                result["cert"] = [{"name": name} for name in uploaded]
            elif command == "listintermediate":
                result["cert"] = []
            elif command == "addcert":
                self.commands.append((command, item.get("cert", "")))
            elif command == "modvs" and item.get("CertFile") in uploaded:
                self.active = item["CertFile"]
                self.commands.append((command, self.active))
            elif command != "addintermediate":
                return None
            return json.dumps(result).encode()

    def pan_response(self, raw_path: str, content_type: str, body: bytes) -> bytes | None:
        """The candidate becomes active only when the submitted job succeeds."""
        parsed = urlparse(raw_path)
        if parsed.path != "/api/":
            return None
        q = parse_qs(parsed.query, keep_blank_values=True)
        form = form_fields(content_type, body)
        if "type" in q and form:
            return None
        with self.lock:
            if q == {"type": ["config"], "action": ["show"], "xpath": [PAN_PROFILE]}:
                if not self.cert:
                    self.preview_reads.add(PAN_PROFILE)
                if self.active != "prior":
                    self.active_checked = True
                result = f'<entry name="dod-profile"><certificate>{self.active}</certificate></entry>'
            elif q == {"type": ["config"], "action": ["get"], "xpath": [PAN_CERTIFICATES + "/entry/@name"]}:
                result = "".join(f'<entry name="{name}"/>' for name in ["prior", *sorted(self.pairs)])
            elif q == {"type": ["config"], "action": ["get"], "xpath": [
                    PAN_CERTIFICATES + f"/entry[@name='{self.active}']/private-key-on-hsm"]}:
                self.preview_reads.add(PAN_KEY_ON_HSM)
                result = ""  # no such mark: the key is on the firewall
            elif form.get("type") == b"import":
                # The vendor's documented import: the pair in one file, the key protected.
                name = form.get("certificate-name", b"").decode()
                if name != "dod-target" and not bound_name(name):
                    return None
                if (form.get("category") != b"keypair" or form.get("format") != b"pem" or len(form.get("passphrase", b"")) < 16
                        or not re.match(rb"\s*-----BEGIN CERTIFICATE-----", form.get("file", b""))
                        or b"-----BEGIN ENCRYPTED PRIVATE KEY-----" not in form["file"]
                        or b"-----BEGIN PRIVATE KEY-----" in form["file"]):
                    return None
                self.upload = name
                self.pairs.add(name)
                result = "ok"
            elif bound_name(self.upload) and q == {"type": ["config"], "action": ["set"],
                    "xpath": [PAN_PROFILE], "element": [f"<certificate>{self.upload}</certificate>"]}:
                self.pending = self.upload
                result = "ok"
            elif self.pending and q == {"type": ["commit"], "action": ["partial"], "cmd": [PAN_PARTIAL]}:
                self.commit_started = True
                result = "<job>37</job>"
            elif self.commit_started and q == {"type": ["op"], "cmd": ["<show><jobs><id>37</id></jobs></show>"]}:
                self.active = self.pending
                result = "<job><id>37</id><status>FIN</status><result>OK</result></job>"
            else:
                return None
            return f'<response status="success"><result>{result}</result></response>'.encode()

    def binding_write(self, method: str, path: str, body: bytes) -> bool:
        with self.lock:
            try:
                if self.entry_id == "connector.f5" and method == "PATCH" and path == F5_PROFILE:
                    profile = json.loads(body)
                    slot, = profile["certKeyChain"]
                    if slot["name"] != "default" or not slot["cert"] or not slot["key"]:
                        return False
                    self.profile = profile
                    self.active = slot["cert"]
                elif self.entry_id == "connector.cisco" and method == "POST" and path == ISE_IMPORT:
                    item = json.loads(body)
                    if not bound_name(item["name"]) or item["admin"] is not True or not item["data"] or not item["privateKeyData"]:
                        return False
                    self.active = item["name"]
                elif self.entry_id == "connector.fortigate" and method == "POST" and path == FORTI_IMPORT:
                    item = json.loads(body)
                    if item["type"] != "regular" or not item["file_content"] or not item["key_file_content"]:
                        return False
                    self.upload = item["certname"]
                elif self.entry_id == "connector.fortigate" and method == "PUT":
                    if path != FORTI_ADMIN or not bound_name(self.upload) or json.loads(body)["admin-server-cert"] != self.upload:
                        return False
                    self.active = self.upload
                elif self.entry_id in {"connector.registry", "connector.a10"} and method == "PUT" and path == A10_PROFILE + "/certificate":
                    self.certificate_list = json.loads(body)["certificate-list"]
                    named = self.certificate_list[0]["cert"]
                    if named not in self.files:
                        return False
                    self.cert = self.files[named]
                    self.active = named.removesuffix(".crt")
                elif self.entry_id == "connector.netscaler" and method == "POST" and path == "/nitro/v1/config/sslcertkey?action=update":
                    item = json.loads(body)["sslcertkey"]
                    if item["certkey"] != "dod-target":
                        return False
                    named = item["cert"].rsplit("/", 1)[-1]
                    if named not in self.files:
                        return False
                    self.cert = self.files[named]
                    self.active = named.removesuffix(".crt")
            except (ValueError, TypeError, KeyError):
                return False
            return True

    def binding_proof(self) -> bool:
        """Require an authenticated read before uploads and both distinct imports where supported."""
        if self.entry_id == "connector.paloalto":
            return ({PAN_PROFILE, PAN_KEY_ON_HSM} <= self.preview_reads
                    and self.active_checked and self.commit_started)
        if self.entry_id not in BINDING_READS:
            return True
        if self.entry_id == "connector.f5" and not self.active_checked:
            return False
        return (self.preview_reads == BINDING_READS[self.entry_id]
                and bool(self.active) and self.active != "prior")

    def record(self, method: str, path: str, headers, body: bytes) -> None:
        with self.lock:
            if self.entry_id == "connector.envoy":
                self.requests.append((method, path, {}, b""))
                return
            self.requests.append((method, path, {k.lower(): v for k, v in headers.items()}, body))
            cert = extract_certificate(body)
            if cert and self.entry_id in {"connector.registry", "connector.a10"}:
                # The A10 gets the issuers as a file of their own; the certificate that a
                # client receives is the one that the template names.
                names = re.findall(rb'filename="([^"]+)"', body)  # the settings, then the file
                if names:
                    self.files[names[-1].decode()] = cert.rstrip() + b"\n"  # without the line end of the form
            elif cert and self.entry_id == "connector.netscaler":
                # The issuers are a file of their own here too; the certkey names the file
                # with the certificate that a client receives.
                try:
                    self.files[json.loads(body)["systemfile"]["filename"]] = cert
                except (ValueError, TypeError, KeyError):
                    pass
            elif cert and (not self.cert or self.entry_id in DUAL_TARGETS):
                self.cert = cert

    def paths(self) -> list[tuple[str, str]]:
        with self.lock:
            return [(method, urlparse(path).path) for method, path, _, _ in self.requests]

    def readback_path_ok(self, candidate: Path) -> bool:
        relative = READBACK_FILES.get(self.entry_id)
        if relative is None:
            return False
        return candidate == (self.root / relative).resolve()

    def signal_paths_ok(self, payload: dict) -> bool:
        if self.entry_id != "connector.iis" or payload.get("logical") != "powershell":
            return True
        command = payload.get("args", [None, None, None, ""])[3]
        if not isinstance(command, str):
            return False
        pfx_paths = re.findall(r"[/A-Za-z0-9_.:-]+\.pfx", command)
        password_paths = re.findall(r"[/A-Za-z0-9_.:-]+\.pw", command)
        if len(pfx_paths) != 1 or len(password_paths) != 1:
            return False
        pfx = Path(pfx_paths[0]).resolve()
        password = Path(password_paths[0]).resolve()
        expected_dir = (self.root / "import").resolve()
        return (
            pfx.parent == expected_dir and password.parent == expected_dir
            and pfx.stem == password.stem
        )

    def passed(self) -> bool:
        paths = self.paths()
        entry = self.entry_id
        if entry in DUAL_TARGETS and not (
                self.first_readback and self.readback and self.first_readback != self.readback
                and bound_name(self.active)):
            return False
        if entry in {"connector.registry", "connector.a10"}:
            return all(item in paths for item in [
                ("POST", "/axapi/v3/auth"),
                ("POST", "/axapi/v3/file/ssl-cert"),
                ("POST", "/axapi/v3/file/ssl-key"),
            ]) and ("PUT", A10_PROFILE + "/certificate") in paths and bool(self.readback)
        expected = {
            "connector.envoy": [("GET", "/v1/sds/secrets/dod-secret"), ("PUT", "/v1/sds/secrets/dod-secret")],
            "connector.f5": [
                ("POST", "/mgmt/tm/sys/crypto/cert"),
                ("POST", "/mgmt/tm/sys/crypto/key"),
                ("PATCH", "/mgmt/tm/ltm/profile/client-ssl/dod-profile"),
            ],
            "connector.netscaler": [
                ("POST", "/nitro/v1/config/login"),
                ("POST", "/nitro/v1/config/sslcertkey"),
                ("POST", "/nitro/v1/config/logout"),
            ],
            "connector.cisco": [("POST", "/api/certificate/import"), ("POST", ISE_IMPORT)],
            "connector.fortigate": [("POST", FORTI_IMPORT), ("PUT", FORTI_ADMIN)],
            "connector.paloalto": [("POST", "/api/")],
            "connector.acm": [("POST", "/")],
            "connector.azurekv": [("GET", "/certificates"), ("POST", "/certificates/dod-target/import")],
            "connector.gcpcm": [
                ("GET", "/v1/projects/dod-project/locations/global/certificates"),
                ("PATCH", "/v1/projects/dod-project/locations/global/certificates/dod-target"),
                ("GET", "/v1/projects/dod-project/locations/global/operations/dod-op"),
            ],
        }
        if entry == "connector.kemp":
            upload = re.compile(r"^dod-target-trstctl-[0-9a-f]{12}$")
            with self.lock:
                commands = list(self.commands)
            return (
                any(verb == "addcert" and upload.fullmatch(name) and ("modvs", name) in commands
                    for verb, name in commands)
                and bool(self.readback)
            )
        if entry in expected:
            required = expected[entry]
            if entry == "connector.envoy" and self.readback != self.cert:
                return False
            if not all(item in paths for item in required) or not self.readback:
                return False
            if entry == "connector.f5":
                uploads = [path for method, path in paths if method == "POST" and path.startswith("/mgmt/shared/file-transfer/uploads/")]
                # certificate and key, and the issuers when there are any
                return len(uploads) in (2, 3)
            if entry == "connector.netscaler":
                return self.netscaler_uploads_ok()
            if entry == "connector.paloalto":
                with self.lock:
                    return {"dod-target", self.active} <= self.pairs
            return True
        # Local/shared-volume connectors must cross the filesystem boundary and
        # be read back by this process. Connectors with activation also produce
        # at least one independently executed signal command.
        no_exec = {"connector.traefik", "connector.javakeystore", "connector.elasticsearch"}
        if entry in no_exec:
            return bool(self.readback)
        with self.lock:
            complete = (
                not self.signal_error and len(self.signals) == signal_contract_length(entry)
            )
        return bool(self.readback) and complete

    def netscaler_uploads_ok(self) -> bool:
        """Certificate and key once each, under one name, and for the issuers one file with
        all of them and one with each, which is how the appliance links a chain."""
        with self.lock:
            sent = [json.loads(body)["systemfile"]["filename"] for method, path, _, body in self.requests
                    if method == "POST" and urlparse(path).path == "/nitro/v1/config/systemfile"]
            pair, chain = {self.active + ".crt", self.active + ".key"}, self.active + ".chain"
        others = set(sent) - pair
        issuers = {name for name in others if re.fullmatch(r"trstctl-ic-[0-9a-f]{12}\.crt", name)}
        return (len(sent) == len(set(sent)) and pair <= set(sent)
                and others in ({chain} | issuers, set()) and (chain in others) == bool(issuers))

    def failure_diagnostic(self) -> dict:
        """Return only bounded metadata that cannot carry connector secrets."""
        paths = self.paths()[:64]
        with self.lock:
            return {
                "entry_id": self.entry_id,
                "paths": [{"method": method, "path": path} for method, path in paths],
                "has_readback": bool(self.readback),
                "signal_count": len(self.signals),
                "signal_error": self.signal_error,
            }

    def effect_digest(self) -> str:
        """Hash only receiver state a connector is allowed to mutate."""
        digest = hashlib.sha256()
        with self.lock:
            digest.update(b"cert\0" + self.cert)
            if self.envoy_secret is not None:
                digest.update(json.dumps(self.envoy_secret, sort_keys=True).encode())
            digest.update(b"readback\0" + self.readback)
            digest.update(json.dumps([self.profile, self.active, self.upload, self.pending,
                                      self.commit_started], sort_keys=True).encode())
        for candidate in sorted(self.root.rglob("*")):
            if not candidate.is_file() or candidate.is_symlink():
                continue
            relative = candidate.relative_to(self.root).as_posix().encode()
            digest.update(b"file\0" + relative + b"\0")
            digest.update(candidate.read_bytes())
        return digest.hexdigest()

    def record_signal(self, payload: dict) -> bool:
        with self.lock:
            if (
                not signal_contract_matches(self.entry_id, len(self.signals), payload)
                or not self.signal_paths_ok(payload)
            ):
                self.signal_error = True
                return False
            self.signals.append(payload)
        values = payload.get("args", [])
        if not isinstance(values, list):
            return True
        joined = " ".join(value for value in values if isinstance(value, str))
        pfx_paths = re.findall(r"[/A-Za-z0-9_.:-]+\.pfx", joined)
        password_paths = re.findall(r"[/A-Za-z0-9_.:-]+\.pw", joined)
        if not pfx_paths or not password_paths:
            return True
        certificate = pkcs12_certificate(Path(pfx_paths[0]), password_file=Path(password_paths[0]))
        if certificate:
            with self.lock:
                self.readback = certificate
                self.cert = certificate
        return True


def extract_certificate(body: bytes) -> bytes:
    try:
        value = json.loads(body)
    except Exception:
        match = CERT_RE.search(body)
        return match.group(0) if match else b""
    candidates: list[bytes] = []

    def walk(node) -> None:
        if isinstance(node, dict):
            for child in node.values():
                walk(child)
        elif isinstance(node, list):
            for child in node:
                walk(child)
        elif isinstance(node, str):
            candidates.append(node.encode())
            try:
                candidates.append(base64.b64decode(node, validate=True))
            except Exception:
                pass

    walk(value)
    for candidate in candidates:
        match = CERT_RE.search(candidate)
        if match:
            return match.group(0)
    # A JSON wire string contains escaped newlines, so matching the raw request
    # before decoding would mistake "\\n" for certificate bytes. Raw PEM upload
    # endpoints reach this fallback because their bodies are not JSON.
    match = CERT_RE.search(body)
    return match.group(0) if match else b""


def pkcs12_certificate(path: Path, password_file: Path | None = None, password: str = "") -> bytes:
    if not path.is_file():
        return b""
    command = ["openssl", "pkcs12", "-in", str(path), "-clcerts", "-nokeys"]
    if password_file is not None:
        command.extend(["-passin", f"file:{password_file}"])
    else:
        command.extend(["-passin", f"pass:{password}"])
    try:
        completed = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5,
            check=False,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        )
    except (OSError, subprocess.SubprocessError):
        return b""
    if completed.returncode != 0:
        return b""
    return extract_certificate(completed.stdout)


def auth_ok(state: State, method: str, headers, path: str, body: bytes) -> bool:
    entry = state.entry_id
    authorization = headers.get("Authorization", "")
    if entry in {"connector.registry", "connector.a10"}:
        if path == "/axapi/v3/auth":
            try:
                auth = json.loads(body)["credentials"]
                return auth["username"] == "dod-user" and auth["password"] == "dod-password-connector"
            except (KeyError, TypeError, ValueError):
                return False
        return authorization == "A10 dod-session-token"
    if entry in {"connector.f5", "connector.cisco"}:
        expected = "Basic " + base64.b64encode(b"dod-user:dod-password-connector").decode()
        return authorization == expected
    if entry == "connector.kemp":
        try:
            return path == KEMP_API and json.loads(body)["apikey"] == "dod-token-connector"
        except (KeyError, TypeError, ValueError):
            return False
    if entry in {"connector.fortigate", "connector.envoy"}:
        return authorization == "Bearer dod-token-connector"
    if entry in {"connector.azurekv", "connector.gcpcm"}:
        return authorization == "Bearer dod-bearer-token"
    if entry == "connector.netscaler":
        if urlparse(path).path == "/nitro/v1/config/login":
            try:
                login = json.loads(body)["login"]
                return login["username"] == "dod-user" and login["password"] == "dod-password-connector"
            except (KeyError, TypeError, ValueError):
                return False
        return "NITRO_AUTH_TOKEN=dod-nitro-session" in headers.get("Cookie", "")
    if entry == "connector.acm":
        return verify_sigv4(
            method, path, headers, body,
            access_key="AKIADODTEST", secret_key=b"dod-aws-secret-key-material", region="us-east-1", service="acm",
        )
    if entry == "connector.paloalto":
        return headers.get("X-PAN-KEY", "") == "dod-api-key"
    return True


def form_fields(content_type: str, body: bytes) -> dict[str, bytes]:
    """The fields of a multipart form, a file by its field name."""
    boundary = re.fullmatch(r"multipart/form-data; boundary=([^\s;]+)", content_type)
    if not boundary:
        return {}
    fields: dict[str, bytes] = {}
    for part in body.split(b"--" + boundary.group(1).encode())[1:-1]:
        head, _, value = part.partition(b"\r\n\r\n")
        name = re.search(rb'form-data; name="([^"]+)"', head)
        if name:
            fields[name.group(1).decode()] = value.removesuffix(b"\r\n")
    return fields


def cloud_list_reply(entry: str, path: str) -> bytes | None:
    """A successful authenticated list must look like that provider's response."""
    resource = urlparse(path)
    query = parse_qs(resource.query, keep_blank_values=True)
    if entry == "connector.azurekv" and resource.path == "/certificates":
        if query == {"api-version": ["7.4"], "maxresults": ["1"]}:
            return b'{"value":[]}'
    if entry == "connector.gcpcm" and resource.path == "/v1/projects/dod-project/locations/global/certificates":
        if query == {"pageSize": ["1"]}:
            return b'{"certificates":[]}'
    return None


class Handler(BaseHTTPRequestHandler):
    server_version = "trstctl-dod-connector/1"

    @property
    def state(self) -> State:
        return self.server.state  # type: ignore[attr-defined]

    def log_message(self, *_args) -> None:
        return

    def _body(self) -> bytes:
        length = int(self.headers.get("Content-Length", "0") or "0")
        return self.rfile.read(min(length, 8 << 20))

    def _send(self, status: int, body: bytes = b"{}", content_type: str = "application/json") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/dod/config":
            body = json.dumps({"root": str(self.state.root)}).encode()
            self._send(200, body)
            return
        if parsed.path == "/dod/diagnostic":
            # Failure metadata is deliberately closed and bounded: paths and
            # booleans explain which protocol leg failed without returning a
            # credential, header, request body, or certificate byte.
            body = json.dumps(self.state.failure_diagnostic(), sort_keys=True, separators=(",", ":")).encode()
            self._send(200, body)
            return
        if parsed.path == "/dod/effect-digest":
            body = json.dumps({"sha256": self.state.effect_digest()}, sort_keys=True, separators=(",", ":")).encode()
            self._send(200, body)
            return
        if parsed.path == "/dod/readback":
            query = parse_qs(parsed.query)
            if query.get("path"):
                candidate = Path(query["path"][0]).resolve()
                try:
                    if not self.state.readback_path_ok(candidate):
                        raise ValueError("path is not the connector's installed credential")
                    data = candidate.read_bytes()
                except Exception:
                    self._send(404, b"readback missing")
                    return
                certificate = extract_certificate(data)
                if not certificate and candidate.suffix.lower() in {".p12", ".pfx"}:
                    certificate = pkcs12_certificate(candidate, password="dod-password-connector")
                self.state.readback = certificate if query.get("certificate") and certificate else data
                if not self.state.cert:
                    self.state.cert = certificate
                self._send(200, self.state.readback, "application/octet-stream")
                return
            data = self.state.cert or self.state.readback
            self.state.readback = data
            if self.state.entry_id in DUAL_TARGETS and not self.state.first_readback:
                self.state.first_readback = data
            self._send(200 if data else 404, data or b"readback missing", "application/octet-stream")
            return
        body = b""
        if not auth_ok(self.state, "GET", self.headers, self.path, body):
            self._send(401, b'{"error":"authentication required"}')
            return
        if self.state.entry_id in {"connector.registry", "connector.a10"} and parsed.path.endswith("/oper"):
            kind = parsed.path.split("/")[-2]
            self.state.record("GET", self.path, self.headers, body)
            self._send(200, json.dumps({kind: {"oper": {"file-list": []}}}).encode())
            return
        if self.state.entry_id in BINDING_READS:
            reply = self.state.binding_reply(self.path)
            if reply is None:
                self._send(404)
                return
            self.state.record("GET", self.path, self.headers, body)
            self._send(200, reply)
            return
        if self.state.entry_id in {"connector.azurekv", "connector.gcpcm"}:
            reply = cloud_list_reply(self.state.entry_id, self.path)
            if (self.state.entry_id == "connector.gcpcm"
                    and self.path == "/v1/projects/dod-project/locations/global/operations/dod-op"):
                reply = b'{"name":"projects/dod-project/locations/global/operations/dod-op","done":true}'
            if reply is None:
                self._send(404, b'{"error":"unexpected cloud resource or query"}')
                return
            self.state.record("GET", self.path, self.headers, body)
            self._send(200, reply)
            return
        if self.state.entry_id == "connector.envoy":
            reply = self.state.envoy_reply(self.path)
            if reply is None:
                self._send(404)
                return
            self.state.record("GET", self.path, self.headers, body)
            self._send(200, reply)
            return
        self.state.record("GET", self.path, self.headers, body)
        if self.path.startswith("/v1/sds/secrets/"):
            self._send(404)
            return
        if "/v1/operations/" in self.path:
            self._send(200, b'{"name":"operations/dod-op","done":true}')
            return
        self._send(200)

    def do_POST(self) -> None:
        self._mutate("POST")

    def do_PUT(self) -> None:
        self._mutate("PUT")

    def do_PATCH(self) -> None:
        self._mutate("PATCH")

    def _mutate(self, method: str) -> None:
        body = self._body()
        if self.path.startswith("/dod/signal"):
            try:
                payload = json.loads(body)
            except Exception:
                payload = {"raw": body.decode(errors="replace")}
            if not self.state.record_signal(payload):
                self._send(422, b'{"error":"signal does not match connector activation contract"}')
                return
            self._send(200, b'{"accepted":true}')
            return
        if not auth_ok(self.state, method, self.headers, self.path, body):
            self._send(401, b'{"error":"authentication required"}')
            return
        if self.state.entry_id == "connector.envoy":
            if self.headers.get_content_type() != "application/json":
                self._send(415)
                return
            if not self.state.envoy_write(method, self.path, body):
                self._send(400)
                return
            self.state.record(method, self.path, self.headers, body)
            self._send(200)
            return
        if self.state.entry_id == "connector.kemp":
            reply = self.state.kemp_reply(body) if method == "POST" else None
            if reply is None:
                self._send(400)
                return
            self.state.record(method, self.path, self.headers, body)
            self._send(200, reply)
            return
        if not self.state.binding_write(method, self.path, body):
            self._send(400)
            return
        self.state.record(method, self.path, self.headers, body)
        parsed = urlparse(self.path)
        if parsed.path == "/axapi/v3/auth":
            self._send(200, b'{"authresponse":{"signature":"dod-session-token"}}')
            return
        if parsed.path == "/nitro/v1/config/login":
            self._send(200, b'{"sessionid":"dod-nitro-session"}')
            return
        if self.state.entry_id == "connector.gcpcm" and method == "PATCH":
            self._send(200, b'{"name":"projects/dod-project/locations/global/operations/dod-op","done":false}')
            return
        if self.state.entry_id == "connector.paloalto":
            reply = self.state.pan_response(self.path, self.headers.get("Content-Type", ""), body) if method == "POST" else None
            self._send(200 if reply else 400, reply or b'<response status="error"/>', "application/xml")
            return
        if self.state.entry_id == "connector.fortigate":
            self._send(200, b'{"status":"success"}')
            return
        self._send(200)


def signal_action(args) -> int:
    payload = json.dumps({"entry_id": args.entry, "logical": args.logical, "args": args.args}).encode()
    request = Request(args.endpoint.rstrip("/") + "/dod/signal", data=payload, method="POST", headers={"Content-Type": "application/json"})
    with urlopen(request, timeout=5) as response:
        return 0 if response.status // 100 == 2 else 1


def serve() -> int:
    challenge = env("TRSTCTL_DOD_CHALLENGE")
    entry_id = env("TRSTCTL_DOD_ENTRY_ID")
    identity = env("TRSTCTL_DOD_SUBSTRATE_IDENTITY")
    contract = env("TRSTCTL_DOD_CONTRACT_DIGEST")
    root = Path(tempfile.mkdtemp(prefix="trstctl-dod-connector-"))
    state = State(entry_id, root)
    server = LoopbackHTTPServer(("127.0.0.1", 0), Handler)
    server.state = state  # type: ignore[attr-defined]
    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    endpoint = f"http://127.0.0.1:{server.server_port}"
    json_line({
        "schema_version": 1, "challenge": challenge, "entry_id": entry_id,
        "identity": identity, "contract_digest": contract, "pid": os.getpid(),
        "ready": True, "endpoint": endpoint,
    })
    while not stop.wait(0.1):
        pass
    server.shutdown()
    server.server_close()
    thread.join(timeout=2)
    passed = state.passed() and state.binding_proof()
    if not passed:
        print(
            "DOD_SUBSTRATE_FAILURE "
            + json.dumps(state.failure_diagnostic(), sort_keys=True, separators=(",", ":")),
            file=sys.stderr,
            flush=True,
        )
    json_line({
        "schema_version": 1, "challenge": challenge, "entry_id": entry_id,
        "identity": identity, "contract_digest": contract, "pid": os.getpid(),
        "passed": passed,
    })
    shutil.rmtree(root, ignore_errors=True)
    return 0 if passed else 1


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("serve")
    action = sub.add_parser("signal")
    action.add_argument("--endpoint", required=True)
    action.add_argument("--entry", required=True)
    action.add_argument("--logical", required=True)
    action.add_argument("args", nargs="*")
    args = parser.parse_args()
    if args.command == "signal":
        return signal_action(args)
    return serve()


if __name__ == "__main__":
    raise SystemExit(main())
