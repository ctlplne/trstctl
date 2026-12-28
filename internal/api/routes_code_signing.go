// SPDX-License-Identifier: BUSL-1.1

package api

import "trstctl.com/trstctl/internal/authz"

// codeSigningRoutes are the served code-signing endpoints.
//
// Extracted from the main route table to keep api.go inside the served-surface
// file-size budget. The grouping is by WORKFLOW rather than by convenience: a
// reader asking "what can this product do with code signing" gets one file, and
// the budget stops the central table growing without anybody deciding to let it.
func (a *API) codeSigningRoutes() []route {
	return []route{
		// Code-signing (CLM-06/F50): key-backed and keyless/Sigstore artifact signing
		// over the served path. Requests carry only a digest and key/identity
		// references; the authenticated principal is the signer identity. The service
		// queues transparency-log publication through outbox (AN-6), rather than
		// calling Rekor/Fulcio inline.
		// B-4: which identities signed, and did the transparency entry land.
		{method: "GET", path: "/api/v1/code-signing/identities", opID: "listCodeSigningIdentities", summary: "List signing operations with their transparency-log verification state, newest first", handler: a.listCodeSigningIdentities, query: []param{{name: "key_id", typ: "string", desc: "only the signatures of this key; total then counts all of them"}}, resSchema: "CodeSigningIdentityList", successCode: "200", perm: authz.CertsRead},
		// P9-L2: a signature's recorded Rekor entry, as the bundle stock cosign verifies offline.
		{method: "GET", path: "/api/v1/code-signing/identities/{operation_id}/rekor-bundle", opID: "getCodeSigningRekorBundle", summary: "Read a signing operation's recorded Rekor entry and the cosign bundle that lets stock cosign verify it offline", handler: a.getCodeSigningRekorBundle, pathParams: []param{pathString("operation_id", "Signing operation id")}, resSchema: "CodeSigningRekorBundle", successCode: "200", perm: authz.CertsRead},
		{method: "POST", path: "/api/v1/code-signing/preview", opID: "previewCodeArtifact", summary: "Review an exact managed-key signing plan without signing or publishing", handler: a.previewCodeArtifact, reqSchema: "CodeSigningRequest", resSchema: "CodeSigningPreview", successCode: "200", perm: authz.KeysSign},
		{method: "POST", path: "/api/v1/code-signing/keyless/preview", opID: "previewCodeArtifactKeyless", summary: "Review an exact keyless signing plan without attesting, signing, or publishing", handler: a.previewCodeArtifactKeyless, reqSchema: "CodeSigningKeylessRequest", resSchema: "CodeSigningPreview", successCode: "200", perm: authz.KeysSign},
		// P9: the certificate chain that names a managed key, for stock signing
		// tools, and a certificate request the key signs inside the signer.
		{method: "GET", path: "/api/v1/code-signing/keys/{key_id}/certificate", opID: "getCodeSigningKeyCertificate", summary: "Read the certificate chain of a managed code-signing key: the one attached through the API, or else the one configured beside it", handler: a.getCodeSigningKeyCertificate, pathParams: []param{pathString("key_id", "Code-signing key id")}, resSchema: "CodeSigningKeyCertificate", successCode: "200", perm: authz.KeysRead},
		{method: "PUT", path: "/api/v1/code-signing/keys/{key_id}/certificate", opID: "attachCodeSigningKeyCertificate", summary: "Attach or rotate a managed code-signing key's certificate chain (leaf first), checked against the key; signing tools get it at once, without a restart", handler: a.attachCodeSigningKeyCertificate, pathParams: []param{pathString("key_id", "Code-signing key id")}, reqSchema: "CodeSigningKeyCertificateAttach", resSchema: "CodeSigningKeyCertificate", successCode: "200", mutation: true, perm: authz.KeysWrite},
		{method: "DELETE", path: "/api/v1/code-signing/keys/{key_id}/certificate", opID: "detachCodeSigningKeyCertificate", summary: "Remove the certificate chain attached to a managed code-signing key; the chain configured beside the key, if any, is served again", handler: a.detachCodeSigningKeyCertificate, pathParams: []param{pathString("key_id", "Code-signing key id")}, resSchema: "CodeSigningKeyCertificateDetached", successCode: "200", mutation: true, perm: authz.KeysWrite},
		{method: "POST", path: "/api/v1/code-signing/keys/{key_id}/certificate-issuances", opID: "issueCodeSigningKeyCertificate", summary: "Get the certificate of a managed code-signing key from one of the tenant's CAs: the key signs a request, the CA issues under the profile, and the certificate is attached to the key", handler: a.issueCodeSigningKeyCertificate, pathParams: []param{pathString("key_id", "Code-signing key id")}, reqSchema: "CodeSigningKeyIssueRequest", resSchema: "CodeSigningKeyCertificate", successCode: "200", mutation: true, perm: authz.KeysWrite},
		{method: "GET", path: "/api/v1/code-signing/keys", opID: "listCodeSigningKeys", summary: "List the code-signing keys with their state, where each is held, the certificate that names it and when it last signed", handler: a.listCodeSigningKeys, resSchema: "CodeSigningKeyList", successCode: "200", perm: authz.KeysRead},
		{method: "POST", path: "/api/v1/code-signing/keys", opID: "createCodeSigningKey", summary: "Make a code-signing key in the signer under a new name, without editing the configuration", handler: a.createCodeSigningKey, reqSchema: "CodeSigningKeyCreateRequest", resSchema: "CodeSigningKeyStatus", successCode: "201", mutation: true, perm: authz.KeysWrite},
		{method: "POST", path: "/api/v1/code-signing/keys/{key_id}/exchange", opID: "exchangeCodeSigningKey", summary: "Exchange a code-signing key: make a new key, get it a certificate from one of the tenant's CAs, and close the old key for signing while its certificate keeps verifying", handler: a.exchangeCodeSigningKey, pathParams: []param{pathString("key_id", "Code-signing key id")}, reqSchema: "CodeSigningKeyExchangeRequest", resSchema: "CodeSigningKeyStatus", successCode: "200", mutation: true, perm: authz.KeysWrite},
		{method: "POST", path: "/api/v1/code-signing/keys/{key_id}/disable", opID: "disableCodeSigningKey", summary: "Switch a code-signing key off at once: it refuses to sign until it is switched on again. Whoever may sign with the key, manage keys or approve signatures or key changes may do it, and no second person is asked", handler: a.disableCodeSigningKey, pathParams: []param{pathString("key_id", "Code-signing key id")}, reqSchema: "CodeSigningKeyStateRequest", resSchema: "CodeSigningKeyStatus", successCode: "200", mutation: true, perm: authz.SigningKeyStop},
		{method: "POST", path: "/api/v1/code-signing/keys/{key_id}/enable", opID: "enableCodeSigningKey", summary: "Switch a code-signing key on again", handler: a.enableCodeSigningKey, pathParams: []param{pathString("key_id", "Code-signing key id")}, reqSchema: "CodeSigningKeyStateRequest", resSchema: "CodeSigningKeyStatus", successCode: "200", mutation: true, perm: authz.KeysWrite},
		{method: "POST", path: "/api/v1/code-signing/keys/{key_id}/csr", opID: "createCodeSigningKeyCSR", summary: "Get a certificate request signed by a managed code-signing key inside the signer", handler: a.createCodeSigningKeyCSR, pathParams: []param{pathString("key_id", "Code-signing key id")}, reqSchema: "CodeSigningKeyCSRRequest", resSchema: "CodeSigningKeyCSR", successCode: "200", mutation: true, perm: authz.KeysWrite},
		{method: "POST", path: "/api/v1/code-signing/sign", opID: "signCodeArtifact", summary: "Sign an artifact digest with a managed code-signing key", handler: a.signCodeArtifact, reqSchema: "CodeSigningRequest", resSchema: "CodeSigningSignature", successCode: "200", mutation: true, perm: authz.KeysSign},
		{method: "POST", path: "/api/v1/code-signing/keyless", opID: "signCodeArtifactKeyless", summary: "Sign an artifact digest with a verified Sigstore/Fulcio identity", handler: a.signCodeArtifactKeyless, reqSchema: "CodeSigningKeylessRequest", resSchema: "CodeSigningSignature", successCode: "200", mutation: true, perm: authz.KeysSign},
	}
}
