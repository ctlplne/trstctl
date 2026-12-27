#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""A stand-in target for the example module: HTTPS on 127.0.0.1:9443 with a
bearer token. It keeps what is installed in memory and prints each request.

    stand-in.py --cert stand-in.pem --key stand-in.key --token-file token
"""

import argparse
import http.server
import json
import ssl

installed = {}


class Handler(http.server.BaseHTTPRequestHandler):
    def answer(self, status, body):
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def allowed(self):
        if self.headers.get("Authorization") == "Bearer " + self.server.token:
            return True
        self.answer(401, {"error": "bad token"})
        return False

    def do_GET(self):
        if not self.allowed():
            return
        if self.path == "/status":
            return self.answer(200, {"ready": True})
        name = self.path.removeprefix("/certificates/")
        if name in installed:
            return self.answer(200, {"fingerprint": installed[name]})
        self.answer(404, {"error": "nothing installed"})

    def do_PUT(self):
        if not self.allowed():
            return
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        name = self.path.removeprefix("/certificates/")
        if not body.get("certificate") or not body.get("private_key"):
            return self.answer(400, {"error": "certificate and private_key are required"})
        installed[name] = body["fingerprint"]
        print("installed", name, body["fingerprint"], flush=True)
        self.answer(200, {"installed": name})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen", default="127.0.0.1:9443")
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--token-file", required=True)
    args = parser.parse_args()
    host, port = args.listen.rsplit(":", 1)
    server = http.server.ThreadingHTTPServer((host, int(port)), Handler)
    with open(args.token_file) as handle:
        server.token = handle.read().strip()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(args.cert, args.key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    print("stand-in listening on", args.listen, flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
