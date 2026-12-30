// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"os/exec"
	"path/filepath"
	"testing"
)

func TestConnectorSubstrateRejectsArbitrarySignalsAndReadbackPaths(t *testing.T) {
	repo := filepath.Clean(filepath.Join("..", ".."))
	target := filepath.Join(repo, "tools", "dodcensus", "substrates", "connector_target.py")
	const source = `
import base64
import json
import pathlib
import runpy
import sys
import tempfile

sys.dont_write_bytecode = True
ns = runpy.run_path(sys.argv[1])
State = ns["State"]

# The project management service requires its configured bearer and exposes
# an existing public resource for preview. Neither read nor PUT proves delivery.
import copy
import ssl
import subprocess
with tempfile.TemporaryDirectory() as folder:
    target_root = pathlib.Path(folder) / "target"
    target_root.mkdir()
    state = State("connector.envoy", target_root)
    path = "/v1/sds/secrets/dod-secret"
    assert not ns["auth_ok"](state, "GET", {}, path, b"")
    headers = {"Authorization": "Bearer dod-token-connector"}
    assert ns["auth_ok"](state, "GET", headers, path, b"")
    assert ns["auth_ok"](state, "PUT", headers, path, b"{}")
    before = state.effect_digest()
    prior = state.envoy_reply(path)
    assert prior and not state.envoy_reply(path + "-other")
    assert state.envoy_reply(path + "?wrong=1") is None
    initial = json.loads(prior)["resources"][0]
    chain = base64.b64decode(initial["tls_certificate"]["certificate_chain"]["inline_bytes"], validate=True)
    assert initial["fingerprint"] == ns["hashlib"].sha256(ssl.PEM_cert_to_DER_cert(chain.decode())).hexdigest()
    assert "private_key" not in initial["tls_certificate"]
    state.record("GET", path, headers, b"")
    assert before == state.effect_digest() and not state.passed()
    root = pathlib.Path(folder) / "input"
    root.mkdir()
    def pair(stem):
        key, cert = root / (stem + ".key"), root / (stem + ".crt")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=" + stem + ".example.test", "-days", "1", "-keyout", str(key), "-out", str(cert)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        return key.read_bytes(), cert.read_bytes()
    key, cert = pair("next")
    other_key, other_cert = pair("other")
    resource = {"resources": [{"@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret", "name": "dod-secret", "fingerprint": ns["hashlib"].sha256(ssl.PEM_cert_to_DER_cert(cert.decode())).hexdigest(), "tls_certificate": {"certificate_chain": {"inline_bytes": base64.b64encode(cert).decode()}, "private_key": {"inline_bytes": base64.b64encode(key).decode()}}}]}
    invalid = []
    for field, value in [("name", "other"), ("@type", "type.googleapis.com/other"), ("fingerprint", "0" * 64)]:
        item = copy.deepcopy(resource)
        item["resources"][0][field] = value
        invalid.append(item)
    item = copy.deepcopy(resource)
    item["resources"][0]["tls_certificate"]["private_key"]["inline_bytes"] = base64.b64encode(other_key).decode()
    invalid.append(item)
    item = copy.deepcopy(resource)
    del item["resources"][0]["tls_certificate"]["private_key"]
    invalid.append(item)
    item = copy.deepcopy(resource)
    item["resources"][0]["tls_certificate"]["certificate_chain"]["inline_bytes"] = "not base64"
    invalid.append(item)
    item = copy.deepcopy(resource)
    item["resources"][0]["tls_certificate"]["certificate_chain"]["inline_bytes"] = base64.b64encode(cert + b"\n-----BEGIN CERTIFICATE-----\nYmFk\n-----END CERTIFICATE-----\n").decode()
    invalid.append(item)
    invalid.extend([{"resources": []}, {"resources": resource["resources"] * 2}])
    for item in invalid:
        assert not state.envoy_write("PUT", path, json.dumps(item).encode())
        assert state.effect_digest() == before and state.envoy_reply(path) == prior
    body = json.dumps(resource).encode()
    assert not state.envoy_write("POST", path, body)
    assert not state.envoy_write("PUT", path + "-other", body)
    assert state.envoy_write("PUT", path, body)
    state.record("PUT", path, headers, body)
    public = json.loads(state.envoy_reply(path))["resources"][0]
    assert public["fingerprint"] == resource["resources"][0]["fingerprint"]
    assert base64.b64decode(public["tls_certificate"]["certificate_chain"]["inline_bytes"]) == cert
    assert "private_key" not in public["tls_certificate"] and key not in state.envoy_reply(path)
    assert not state.passed(), "management update alone lacks independent readback"
    state.readback = state.cert
    assert state.passed()
    changed = state.effect_digest()
    assert state.envoy_write("PUT", path, body)
    assert state.effect_digest() == changed
    assert state.passed(), "identical replay preserves an independent receipt"
    second = copy.deepcopy(resource)
    second["resources"][0]["fingerprint"] = ns["hashlib"].sha256(ssl.PEM_cert_to_DER_cert(other_cert.decode())).hexdigest()
    second["resources"][0]["tls_certificate"] = {"certificate_chain": {"inline_bytes": base64.b64encode(other_cert).decode()}, "private_key": {"inline_bytes": base64.b64encode(other_key).decode()}}
    second_body = json.dumps(second).encode()
    assert state.envoy_write("PUT", path, second_body)
    state.record("PUT", path, headers, second_body)
    assert not state.readback and not state.passed(), "a different write invalidates the old observation"
    state.readback = cert
    assert not state.passed(), "stale readback cannot prove the current leaf"
    state.readback = state.cert
    assert state.passed()
    extended = copy.deepcopy(second)
    exact_chain = other_cert + b"\n" + cert
    extended["resources"][0]["tls_certificate"]["certificate_chain"]["inline_bytes"] = base64.b64encode(exact_chain).decode()
    assert state.envoy_write("PUT", path, json.dumps(extended).encode())
    got = json.loads(state.envoy_reply(path))["resources"][0]
    assert base64.b64decode(got["tls_certificate"]["certificate_chain"]["inline_bytes"]) == exact_chain
    assert not state.passed(), "a changed chain also needs fresh readback"
    assert all(not headers and not body for _, _, headers, body in state.requests)

cloud_list = ns["cloud_list_reply"]
azure_list = "/certificates?api-version=7.4&maxresults=1"
google_list = "/v1/projects/dod-project/locations/global/certificates?pageSize=1"
assert cloud_list("connector.azurekv", azure_list) == b'{"value":[]}'
assert cloud_list("connector.gcpcm", google_list) == b'{"certificates":[]}'
assert cloud_list("connector.azurekv", azure_list.replace("maxresults=1", "maxresults=2")) is None
assert cloud_list("connector.gcpcm", google_list.replace("dod-project", "other")) is None
assert cloud_list("connector.gcpcm", google_list.replace("pageSize=1", "pageSize=100")) is None
for entry, path in [("connector.azurekv", azure_list), ("connector.gcpcm", google_list)]:
    with tempfile.TemporaryDirectory() as folder:
        state = State(entry, pathlib.Path(folder))
        assert not ns["auth_ok"](state, "GET", {}, path, b"")
        before = state.effect_digest()
        state.record("GET", path, {}, b"")
        assert state.effect_digest() == before
        assert not state.passed(), "a list alone is not a deployment"

from urllib.parse import urlencode

with tempfile.TemporaryDirectory() as folder:
    for entry, paths in ns["BINDING_READS"].items():
        state = State(entry, pathlib.Path(folder))
        before = state.effect_digest()
        for path in paths:
            assert not ns["auth_ok"](state, "GET", {}, path, b"")
            assert state.binding_reply(path + "/wrong") is None
            assert state.binding_reply(path)
        assert before == state.effect_digest()
        assert not state.binding_proof()
        assert not state.passed()

    state = State("connector.f5", pathlib.Path(folder))
    assert state.binding_reply(ns["F5_PROFILE"])
    before = state.effect_digest()
    assert not state.binding_write("PATCH", ns["F5_PROFILE"], b'{"certKeyChain":[]}')
    assert state.binding_write("PATCH", ns["F5_PROFILE"],
        b'{"certKeyChain":[{"name":"default","cert":"new.crt","key":"new.key"}]}')
    assert before != state.effect_digest()
    assert not state.binding_proof()
    assert b"new.crt" in state.binding_reply(ns["F5_PROFILE"])
    assert not state.binding_proof(), "nobody asked where the key in use is held"
    state.preview_reads.add(ns["F5_KEY"])
    assert state.binding_proof()

    # The issuers arrive first, in a file of their own; the certkey names what a client gets.
    state = State("connector.netscaler", pathlib.Path(folder))
    def upload(name, text):
        content = base64.b64encode(f"-----BEGIN CERTIFICATE-----\n{text}\n-----END CERTIFICATE-----\n".encode()).decode()
        state.record("POST", "/nitro/v1/config/systemfile", {}, json.dumps({"systemfile": {"filename": name, "filecontent": content}}).encode())
    def bind(name):
        return state.binding_write("POST", "/nitro/v1/config/sslcertkey?action=update",
            json.dumps({"sslcertkey": {"certkey": "dod-target", "cert": name}}).encode())
    upload("dod-target-0123-chain.crt", "aXNzdWVy")
    assert not bind("dod-target-0123.crt"), "a certkey for a file that is not there"
    upload("dod-target-0123.crt", "bGVhZg==")
    assert bind("dod-target-0123.crt")
    assert b"bGVhZg==" in state.cert and b"aXNzdWVy" not in state.cert

    state = State("connector.paloalto", pathlib.Path(folder))
    def call(**params):
        return state.pan_response("/api/?" + urlencode(params), "", b"")
    def pair(name, **changed):
        fields = {"type": "import", "category": "keypair", "certificate-name": name, "format": "pem", "passphrase": "p" * 30,
                  "file": "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n-----BEGIN ENCRYPTED PRIVATE KEY-----\n"} | changed
        body = "".join(f'--b\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n' for k, v in fields.items()) + "--b--\r\n"
        return state.pan_response("/api/", "multipart/form-data; boundary=b", body.encode())
    def show():
        return call(type="config", action="show", xpath=ns["PAN_PROFILE"])
    before = state.effect_digest()
    assert b"prior" in show()
    assert state.effect_digest() == before
    assert call(type="config", action="get", xpath=ns["PAN_PROFILE"]) is None
    name = "dod-bound-012345abcdef"
    assert call(type="import", category="certificate", **{"certificate-name": name}) is None, "an import in the address"
    assert pair(name, category="private-key") is None
    assert pair(name, passphrase="") is None
    assert pair(name, file="-----BEGIN CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\n") is None, "an unprotected key"
    assert pair(name)
    assert call(type="config", action="set", xpath=ns["PAN_PROFILE"], element=f"<certificate>{name}</certificate>")
    assert call(type="commit", action="full", cmd=ns["PAN_PARTIAL"]) is None
    assert call(type="commit", action="partial", cmd=ns["PAN_PARTIAL"])
    assert call(type="op", cmd="<show><jobs><id>11</id></jobs></show>") is None
    assert b"prior" in show()
    assert not state.binding_proof()
    assert call(type="op", cmd="<show><jobs><id>37</id></jobs></show>")
    assert not state.binding_proof()
    assert name.encode() in show()
    assert not state.binding_proof(), "nobody asked where the key in use is held"
    held = ns["PAN_CERTIFICATES"] + f"/entry[@name='{name}']/private-key-on-hsm"
    assert b"prior" in call(type="config", action="get", xpath=ns["PAN_CERTIFICATES"] + "/entry/@name")
    assert call(type="config", action="get", xpath=held)
    assert state.binding_proof()
    assert not state.passed(), "a profile change without both uploads and independent readbacks cannot pass"

sequences = {
    "connector.nginx": [("nginx", ["-t"]), ("nginx", ["-s", "reload"])],
    "connector.apache": [("apachectl", ["configtest"]), ("apachectl", ["graceful"])],
    "connector.caddy": [("caddy", ["reload", "--force"])],
    "connector.haproxy": [("haproxy", ["-c", "-f", "/target/haproxy.cfg"]), ("systemctl", ["reload", "haproxy"])],
    "connector.postfix": [("postfix", ["check"]), ("doveconf", ["-n"]), ("postfix", ["reload"]), ("doveadm", ["reload"])],
    "connector.postgresql": [("pg_ctl", ["reload"])],
    "connector.mysql": [("mysql-tls-reload", [])],
    "connector.rabbitmq": [("rabbitmqctl", ["eval", "ssl:clear_pem_cache()."])],
    "connector.tomcat": [("tomcat-tls-reload", [])],
}

for entry, sequence in sequences.items():
    root = pathlib.Path(tempfile.mkdtemp())
    state = State(entry, root)
    state.readback = b"independent certificate readback"
    for logical, args in sequence:
        assert state.record_signal({"entry_id": entry, "logical": logical, "args": args})
    assert state.passed(), entry
    assert not state.record_signal({"entry_id": entry, "logical": sequence[-1][0], "args": sequence[-1][1]}), entry
    assert not state.passed(), entry

    wrong = State(entry, root)
    logical, args = sequence[0]
    assert not wrong.record_signal({"entry_id": "connector.attacker", "logical": logical, "args": args})
    assert not wrong.record_signal({"entry_id": entry, "logical": logical, "args": args + ["attacker"]})
    assert not wrong.passed()

root = pathlib.Path(tempfile.mkdtemp())
caddy = State("connector.caddy", root)
assert not caddy.record_signal({"entry_id": "connector.caddy", "logical": "caddy", "args": ["reload"]})
assert not caddy.passed()
nginx = State("connector.nginx", root)
assert nginx.readback_path_ok((root / "server.crt").resolve())
assert not nginx.readback_path_ok((root / "attacker.crt").resolve())
assert not nginx.readback_path_ok((root / "server.key").resolve())

iis_root = pathlib.Path(tempfile.mkdtemp())
import_dir = iis_root / "import"
pfx = import_dir / "fingerprint.pfx"
pw = import_dir / "fingerprint.pw"
command = (
    f"$pfx='{pfx}'; $pwPath='{pw}'; try {{ Import-PfxCertificate -FilePath $pfx "
    "-CertStoreLocation Cert:\\LocalMachine\\MY -Password $sec | Out-Null } "
    "finally { Remove-Item -LiteralPath $pfx,$pwPath -Force }"
)
iis = State("connector.iis", iis_root)
valid = [
    ("powershell", ["-NoProfile", "-NonInteractive", "-Command", command]),
    ("netsh", ["http", "update", "sslcert", "ipport=0.0.0.0:443", "certhash=" + "A" * 40, "appid={4dc3e181-e14b-4a21-b022-59fc669b0914}", "certstorename=MY"]),
]
for logical, args in valid:
    assert iis.record_signal({"entry_id": "connector.iis", "logical": logical, "args": args})
iis.readback = b"imported certificate"
assert iis.passed()

unsafe = State("connector.iis", iis_root)
assert unsafe.record_signal({"entry_id": "connector.iis", "logical": valid[0][0], "args": valid[0][1]})
assert not unsafe.record_signal({"entry_id": "connector.iis", "logical": "netsh", "args": ["http", "delete", "sslcert", "ipport=0.0.0.0:443"]})
assert not unsafe.passed()
for bad_args in (["rotate_certs"], ["eval","other()."]):
    bad = State("connector.rabbitmq", iis_root)
    assert not bad.record_signal({"entry_id": "connector.rabbitmq","logical":"rabbitmqctl", "args":bad_args})
    assert not bad.passed()

outside = State("connector.iis", iis_root)
bad_command = command.replace(str(import_dir), str(iis_root / "attacker"))
assert not outside.record_signal({"entry_id": "connector.iis", "logical": "powershell", "args": ["-NoProfile", "-NonInteractive", "-Command", bad_command]})
assert not outside.passed()

kemp_root = pathlib.Path(tempfile.mkdtemp())

def kemp_with(name):
    state = State("connector.kemp", kemp_root)
    state.kemp_reply(json.dumps({"cmd": "addcert", "cert": name, "data": "must-not-appear"}).encode())
    state.kemp_reply(json.dumps({"cmd": "modvs", "CertFile": name}).encode())
    state.record("POST", "/accessv2", {}, b'{"apikey":"must-not-appear"}')
    state.readback = b"independent certificate readback"
    return state

assert kemp_with("dod-target-trstctl-a1b2c3d4e5f6").passed()

for invalid in [
    "dod-target-trstctl",
    "dod-target-trstctl-a1b2c3d4e5",
    "dod-target-trstctl-a1b2c3d4e5f6-extra",
    "dod-target-trstctl-A1B2C3D4E5F6",
    "attacker-a1b2c3d4e5f6",
]:
    rejected = kemp_with(invalid)
    assert not rejected.passed(), invalid
    diagnostic = rejected.failure_diagnostic()
    assert set(diagnostic) == {"entry_id", "paths", "has_readback", "signal_count", "signal_error"}
    assert "must-not-appear" not in repr(diagnostic)
    assert diagnostic["paths"] == [{"method": "POST", "path": "/accessv2"}]
`
	command := exec.Command("python3", "-c", source, target) // #nosec G204 -- test executes a fixed local tool or fixture it built itself (CWE-78)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("connector substrate contract adversary failed: %v\n%s", err, output)
	}
}
