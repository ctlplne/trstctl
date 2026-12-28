# What this double assumes about the LoadMaster API

Read: the LoadMaster APIv2 and APIv1 reference (loadmasterapiv2.docs.progress.com,
loadmasterapiv1.docs.progress.com): `addcert`, `listcert`, `addintermediate`,
`listintermediate`, `delcert`, `listvs`, `modvs` with `CertFile`, API keys. No
LoadMaster has confirmed this connector.

1. `data` of `addcert` is the Base64 of one PEM file, the certificate first and the
   unencrypted key after it. The reference says both go into one file; it does not
   give their order. If wrong: the upload is refused and nothing changes. Check:
   one deploy.
2. `listvs` returns `CertFile` as the space-separated identifiers that were set.
   The reference example shows one value. If wrong: the deploy reports that the
   list does not hold the certificate, and readback reports no fingerprint. Check:
   `listvs` after assigning two certificates.
3. An identifier may hold letters, digits, `_`, `.` and `-`, and be as long as the
   virtual service's name plus 21 characters. No page read gives the limit.
4. `addintermediate` of a certificate under a name of the connector's choosing
   makes the LoadMaster send it, and a second copy under another name, which an
   administrator may already have installed, is accepted. If wrong: the deploy
   stops before the virtual service changes.
5. A change made through the API is kept over a restart without a save command,
   and both units of an HA pair take it when addressed at the shared address.
6. An error answers with `status` `fail` and a matching HTTP status, as the
   reference's error example shows.
