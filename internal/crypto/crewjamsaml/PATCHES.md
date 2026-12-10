# Local SAML parser patch (CR-651)

This nested Go module is the runtime source of `github.com/crewjam/saml` v0.5.1,
fetched through `proxy.golang.org` and checked by the root `go.sum` entry
`h1:g+mfp0CrLuLRZCK793PgJcZeg5dS/0CDwoeAX2zcwNI=`. Its upstream BSD-2-Clause
`LICENSE` stays with it. The root `go.mod` replaces that exact module with this
directory so shipped binaries execute the patched source.

Parser changes touch five upstream Go files:

- `schema.go` decodes `Subject.NameID` only from the SAML assertion namespace.
  It keeps the original marshal shape so signed artifact fixtures still match.
- `service_provider.go` requires one assertion before key use and rejects missing
  subject, conditions, confirmation data, signed XML root, and logout response
  issuer before reading them.
- `service_provider.go` also requires a bearer SubjectConfirmation and an
  AudienceRestriction on every assertion, and every restriction must name the SP
  (C0409).
- `xmlenc/gcm.go` refuses ciphertext shorter than the nonce.
- `xmlenc/cbc.go` refuses a missing or partial encrypted block.
- `xmlenc/pubkey.go` registers only the advertised RSA-OAEP decrypter.

Repository integration also labels the upstream debt comments with the local
security owner, replaces old gosec suppression comments with registered
`#nosec` reasons for fixed protocol constants and legacy digest support, and
keeps the runtime source under the repository's architecture checks. These
comment-only adaptations do not change parser behavior.

The full patched upstream source, tests, examples, and fixtures are retained in
`../r2/evidence/crewjamsaml-v0.5.1-patched-tests.tar.gz` (SHA-256
`012307ea4e17f01a6cff5fb45c477f7cb6f7536dc3569e3f6facfa90e6912414`).
The upstream suite passed with the source and dependencies in that archive. Its tests and fixtures stay in
the workspace archive because they include published example private keys and
token strings that the repository's Gitleaks gate correctly detects. The
shipped source copy contains the runtime packages and upstream license; no
scanner rule or test assertion was changed. Two archived upstream fixture
files have trailing spaces removed for `git diff --check`.

The root regressions `TestCR651*` send signed assertions and malformed encrypted
responses through `internal/crypto/samlsp`. They fail against the untouched
v0.5.1 source and pass against this module. Run
`go test ./internal/crypto/samlsp` from the repository root. The root and
nested modules both select etree v1.7.1 and goxmldsig v1.6.1. In the
historical suite two signature-rejection tests compare the verifier's exact
error wording, which changed in the newer dependency. The archived tests
also predate the current decryption helper's signed-response argument.
`make vuln` remains enabled without exclusions. A local module replacement has
no upstream fixed-version metadata for govulncheck, so the direct regression
tests and the parser source diff are required alongside its scan result.
