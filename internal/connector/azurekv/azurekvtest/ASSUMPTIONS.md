# What this double assumes about Azure Key Vault

Read: the REST reference "Import Certificate" (POST, `value`, `policy`, PKCS #8)
and the certificate client of the Azure SDK for Python. No vault has confirmed
this connector.

1. A PEM bundle is sent as the Base64 of its text, as the reference words it
   ("Base64 encoded representation") and the SDK does. Some public answers send
   the PEM text itself. If wrong: the import is refused. Check: one deploy.
2. The secret of a version imported as PEM returns the PEM text.
3. The order "key, then certificate, then intermediates" in the bundle is accepted.

## Where a key is held

A certificate bundle names its key (`kid`) and policy (`key_props.kty`), and Get Key returns
`key.kty`: `RSA`, `EC`, `RSA-HSM` or `EC-HSM`
(https://learn.microsoft.com/en-us/rest/api/keyvault/keys/get-key/get-key and
.../certificates/get-certificate). An identity without `keys/get` gets 403; then the policy decides for an
imported certificate, whose `issuer.name` is `Unknown` and whose `key_props.kty` is the type of the
imported key. No page says that an
import over an HSM key is refused, so the connector assumes it is not. Check on a vault: create an
`RSA-HSM` certificate and read both.
