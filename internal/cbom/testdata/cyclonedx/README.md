# CycloneDX exchange test data

## JSON schemas

The 1.6 files are the official CycloneDX specification schemas shipped in
`github.com/CycloneDX/cyclonedx-go` v0.9.3 (`schema/`): `bom-1.6.schema.json`,
`spdx.schema.json`, and `jsf-0.82.schema.json` (named `jsf-0.82.schemax.json` there).
Copyright (c) OWASP Foundation, licensed under the Apache License 2.0. One change: their
`$comment` annotations are removed and the JSON is re-indented. `$comment` is a note for
people that JSON Schema validators ignore, so validation is unchanged; one upstream note
carried a debt marker that the repository's debt-marker guard would count as trstctl's own.

The `v17/` directory contains the [CycloneDX 1.7 schemas](https://github.com/CycloneDX/specification/tree/1.7/schema).
It includes the BOM, cryptography definitions, SPDX and JSF schemas from tag
`1.7`. Copyright (c) OWASP Foundation, licensed under the Apache License 2.0.
The same formatting and comment changes apply to these four files.

The console tests validate the exported examples and the 1.6 and 1.7 inputs
with Ajv. The running product does not load these schemas.

## Producer examples

The `producer-*.json` files use synthetic data serialized as JSON by
`github.com/CycloneDX/cyclonedx-go` v0.12.0. The 1.4 and 1.5 examples
describe an OpenSSL library. The 1.6 and 1.7 examples add an RSA algorithm,
a public key, a certificate and their relationships. The 1.7 example uses
different test values for the full certificate hash and the fingerprint of
the certificate without its signature. This makes it possible to detect a
reader substituting one for the other.
