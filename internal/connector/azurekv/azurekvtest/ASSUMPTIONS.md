# What this double assumes about Azure Key Vault

Read: the REST reference "Import Certificate" (POST, `value`, `policy`, PKCS #8)
and the certificate client of the Azure SDK for Python. No vault has confirmed
this connector.

1. A PEM bundle is sent as the Base64 of its text, as the reference words it
   ("Base64 encoded representation") and the SDK does. Some public answers send
   the PEM text itself. If wrong: the import is refused. Check: one deploy.
2. The secret of a version imported as PEM returns the PEM text.
3. The order "key, then certificate, then intermediates" in the bundle is accepted.
