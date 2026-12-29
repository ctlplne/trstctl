# Enrollment client for small devices

`csrc/est_client.c` gets a certificate for a device and renews it. It is one C file
that needs libc and OpenSSL 3.0 or later, runs no other program, works in fixed
buffers and trusts only the CA file you give it. There is no mbedTLS build yet.

## Build

```sh
cc -std=c11 -D_DEFAULT_SOURCE -Os -Wall -Wextra -o est_client csrc/est_client.c -lssl -lcrypto
```

On Alpine: `apk add build-base openssl-dev`, then the line above. The device needs
`libssl3` and `libcrypto3`.

## First enrollment with a one-time token

On the control plane, make a token for the device's name:

```sh
trstctl-cli agents enroll-token -f token-request.json
```

Copy the token to a file on the device, with the CA certificate that signed the
control plane's HTTPS certificate, and run:

```sh
est_client enroll --url https://trstctl.example.com:8443 --ca server-ca.pem \
  --token-file token --name sensor-001 \
  --key key.pem --cert cert.pem --ca-out agent-ca.pem
```

The client makes an ECDSA P-256 key, writes it once to `key.pem` (mode 0600) and
never changes it. `agent-ca.pem` verifies the renewal address. Delete the token.

## Renewal

Run this from a timer. It does nothing until the last third of the certificate's
life (`--before SECONDS` changes that, `--force` renews now):

```sh
est_client renew --url https://trstctl.example.com:9444 --ca agent-ca.pem \
  --key key.pem --cert cert.pem
```

If the answer is lost, run the same command again: the client keeps its request in
`cert.pem.request` until it is answered, so the server returns the same
certificate. A certificate that has ended or was revoked cannot renew; enroll the
device again with a new token.

## Certificates with host names, over EST

Where the device needs a certificate under a certificate rule (for TLS, with DNS
names), use EST. Enrollment takes an access key with `certs:issue` for EST, or a
bootstrap certificate (`--client-cert`, `--client-key`); renewal uses the
certificate itself on the EST mutual-TLS address:

```sh
est_client enroll --protocol est --url https://trstctl.example.com:8443 --ca server-ca.pem \
  --token-file token --name sensor-001 --dns sensor-001.dev.test --key key.pem --cert cert.pem
est_client renew --protocol est --url https://trstctl.example.com:8445 --ca server-ca.pem \
  --key key.pem --cert cert.pem
```

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | done, or renewal not due yet |
| 2 | wrong arguments |
| 3 | a file cannot be read or written |
| 4 | no connection, or the server's certificate is not trusted |
| 5 | the server refused; the line says why |
| 6 | the reply holds no usable certificate |
