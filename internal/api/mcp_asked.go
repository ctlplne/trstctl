// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"trstctl.com/trstctl/internal/aimodel"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/notify"
)

// The approval of an assistant's request is a person's only look at it, so everything that was
// asked is shown, whole, one fact a line under the path of its names. Hidden is only what may
// hold a secret, because a request is kept.
const (
	mcpAskedLineLimit = 500
	mcpAskedByteLimit = 64 << 10
	// A list that is short stands on one line.
	mcpAskedShortList     = 5
	mcpAskedShortListSize = 160
	// A text that is long is shown with its length and digest, and up to this much of it.
	mcpAskedDigestedSize = 256
	mcpAskedTextSize     = 4000
	mcpNotShown          = "given, not shown"
)

const (
	hiddenSecretValue = "it is a secret value"
	hiddenPassphrase  = "it is a passphrase" // #nosec G101 -- the words a reviewer is told why an argument is hidden, not a credential (CWE-798)
	hiddenOneTime     = "it is a one-time code or the seed of one"
	hiddenToken       = "it is a token or a credential" // #nosec G101 -- the words a reviewer is told why an argument is hidden, not a credential (CWE-798)
	hiddenSealed      = "it is a sealed value"
	hiddenEvidence    = "it is attestation evidence"
	hiddenPlaintext   = "it is plaintext or ciphertext"

	hiddenRestrictedName = "who may see the names in this area is restricted"
)

// mcpSecretArguments is the one list of arguments whose text a reviewer never reads, each with
// the reason that the reviewer is told. A field of a request that looks like a secret has to be
// here or in mcpNotSecretArguments; a test walks the contract.
var mcpSecretArguments = map[string]string{
	"value": hiddenSecretValue, "values": hiddenSecretValue, "content": hiddenSecretValue,
	"export":   "it is an exported file that can hold secrets",
	"password": "it is a password", "passwd": "it is a password",
	"passphrase": hiddenPassphrase, "current_passphrase": hiddenPassphrase, "new_passphrase": hiddenPassphrase,
	"seed": hiddenOneTime, "code": hiddenOneTime, "otp": hiddenOneTime, "pin": hiddenOneTime,
	"token": hiddenToken, "credential": hiddenToken, "authorization": hiddenToken,
	"private_key": "it is a private key", "private_key_pem": "it is a private key",
	"sealed_key_v2": hiddenSealed, "endpoint_url_sealed": hiddenSealed,
	"browser_cookies": "it holds session cookies",
	"plaintext":       hiddenPlaintext, "ciphertext": hiddenPlaintext, "message": hiddenPlaintext,
	"data":         "it is plaintext or terminal input",
	"attestations": hiddenEvidence, "attestation_credential_json": hiddenEvidence, "smartcard_hsm_attestation": hiddenEvidence,
	"authenticated_request": hiddenEvidence, "device_cvc": hiddenEvidence, "dica_cvc": hiddenEvidence,
	"pkcs11_attestation_chain_der": hiddenEvidence, "payload_base64": hiddenEvidence, "task_envelope_base64": hiddenEvidence,
}

// mcpSealedAddresses are the arguments that hold an address which the product stores sealed
// and shows redacted, because whoever knows it can post there. A request names such an
// address by where it goes and by a digest, never whole. A test walks every place that seals
// or redacts and wants its argument here or in mcpSecretArguments.
var mcpSealedAddresses = map[string]bool{"endpoint_url": true}

// shownSealedAddress is the scheme, the host, the first step of a longer path and a digest of
// the whole address, by which two addresses can be told apart.
func shownSealedAddress(raw string) string {
	raw = strings.TrimSpace(raw)
	shown := notify.RedactEndpoint(raw)
	if u, err := url.Parse(raw); err == nil && u.Scheme != "" && u.Host != "" {
		steps := strings.Split(strings.Trim(u.EscapedPath(), "/"), "/")
		// A path of one step can be the key itself.
		if len(steps) > 1 {
			shown = u.Scheme + "://" + u.Host + "/" + aimodel.ShownRedactor(steps[0]) + "/…"
		}
	}
	return mcpCleanText(shown, mcpAskedValueSize) + " (SHA-256 of the whole address " + crypto.SHA256Hex([]byte(raw)) + ")"
}

// mcpSecretShaped finds a name that may hold a secret. An argument that no list names and that
// looks like this, a key of a free-form object among them, is not shown.
var mcpSecretShaped = regexp.MustCompile(`(?i)secret|passw|passphrase|passwd|token|key|seed|cred|cookie|cipher|plain|sealed|private|attest|cvc|value|content|payload|envelope|authenticated|authorization|bearer|clipboard|possession|signature|jwks|input|(^|[_-])(otp|pin|code|data)([_-]|$)`)

// mcpReferenceArgument finds a name that says where or how something is, not what it holds: a
// reference, an ID, a digest, a setting.
var mcpReferenceArgument = regexp.MustCompile(`(?i)(_(refs?|ids?|sha256|fingerprints?|digest|version|algorithms?|count|seconds|hours|path|field)$)|^(allow|allowed|require|accept|max|min)_`)

// mcpDigestArgument finds a name whose value is a digest or an identifier by its nature, so
// that its hexadecimal characters are what the reviewer compares.
var mcpDigestArgument = regexp.MustCompile(`(?i)(^|_)(id|ids|sha1|sha256|sha512|digests?|fingerprints?|thumbprint|serial|checksum|commit|commit_sha)(_base64)?$|^(sha1|sha256|sha512)_|_(refs?)$`)

// mcpNotSecretArguments are the other names that look like a secret and are none.
var mcpNotSecretArguments = map[string]string{ // #nosec G101 -- names of arguments with why each is no secret, not credentials (CWE-798)
	"key_object":                   "the name of a key object on a BIG-IP",
	"account_secret":               "the name of the stored secret of an account",
	"manifest_signature":           "a signature over a recording's public list of digests",
	"public_jwks":                  "public keys",
	"acme_device_attestation":      "a rule for checking attestations, judged field by field",
	"host_key_attestation":         "a rule for checking attestations, judged field by field",
	"assistant_keys":               "a rule: which keys people may make for their own assistants",
	"payload":                      "the bytes to be signed, which the signature is made public with",
	"copy_key":                     "whether a destination gets a copy of a new key",
	"key_home":                     "the destination that makes the key",
	"attestation_roots_pem":        "public trust anchors",
	"device_attestation_roots_pem": "public trust anchors",
	"pkcs11_attestation_roots_pem": "public trust anchors",
	"client_credentials":           "settings of an API client, judged field by field",
	"credential_refs":              "references to stored credentials",
	"credential_username":          "a user name",
	"data_residency":               "a place",
	"data_set":                     "the data of a rehearsal, judged field by field",
	"desktop_clipboard":            "a policy for the clipboard",
	"extended_key_usages":          "certificate usages",
	"identity_payload":             "public identity data",
	"input":                        "the input of a policy, judged field by field",
	"inputs":                       "a list, each entry judged field by field",
	"jwks":                         "public keys",
	"key":                          "the name of a secret or a setting; a private key is private_key",
	"key_provider":                 "the name of a key service",
	"key_transform":                "how names are rewritten",
	"log_public_keys":              "public keys",
	"private_egress_cidrs":         "network ranges",
	"public_key":                   "a public key",
	"public_key_pem":               "a public key",
	"public_ca_key":                "a public key",
	"signer_public_key_pem":        "a public key",
	"ssh_public_key":               "a public key",
	"remote_key":                   "the name of a secret at the destination",
	"renewal_key":                  "who makes the key at renewal",
	"request_key":                  "the name of an earlier request",
	"project_key":                  "the key of a ticket project",
	"secret_name":                  "the name of a secret",
	"secret_projects":              "names of projects",
	"secrets":                      "a list, each entry judged field by field",
	"signature":                    "a signature over public content",
	"possession_signature":         "a signature over public content",
}

// mcpNameArguments are the arguments that name something, in the areas where names
// themselves can be restricted.
var mcpNameArguments = regexp.MustCompile(`(?i)^(name|names|subject|id|key|keys|prefix|path)$|_(name|names|key|keys|prefix|path|ref|refs)$`)

// Of these areas the names themselves can be restricted.
var mcpHiddenNames = regexp.MustCompile(`^/api/v1/(secrets|transit)(/|$)`)

// mcpHiddenReason says why an argument of that name is not shown, or "".
func mcpHiddenReason(path, argument string) string {
	argument = strings.ToLower(argument)
	if reason, ok := mcpSecretArguments[argument]; ok {
		return reason
	}
	if mcpHiddenNames.MatchString(path) && mcpNameArguments.MatchString(argument) {
		return hiddenRestrictedName
	}
	if _, ok := mcpNotSecretArguments[argument]; ok || !mcpSecretShaped.MatchString(argument) || mcpReferenceArgument.MatchString(argument) {
		return ""
	}
	return "its name says that it may hold a secret"
}

// mcpAsking collects the lines of one request.
type mcpAsking struct {
	a            *API
	ctx          context.Context
	tenant, path string
	lines        []string
}

func (w *mcpAsking) add(name, value string) {
	w.lines = append(w.lines, askedPrefix+name+": "+value)
}

// askedInPlainWords lists what a reviewed request asks for, one "asks:<path>: <value>" for
// each fact. An object that cannot be read now is an error: the same request made again later
// has to give the same lines. A request too large to read is refused whole.
func (a *API) askedInPlainWords(ctx context.Context, r *http.Request, tenantID, path string, body []byte) ([]string, error) {
	w := &mcpAsking{a: a, ctx: ctx, tenant: tenantID, path: path}
	for _, name := range mcpPathParamNames(path) {
		if err := w.value(askedName(name), name, r.PathValue(name)); err != nil {
			return nil, err
		}
	}
	query := r.URL.Query()
	for _, name := range slices.Sorted(maps.Keys(query)) {
		var value any = query.Get(name)
		if len(query[name]) > 1 {
			value = anyList(query[name])
		}
		if err := w.value(askedName(name), name, value); err != nil {
			return nil, err
		}
	}
	if err := w.body(body); err != nil {
		return nil, err
	}
	size := 0
	for _, line := range w.lines {
		size += len(line)
	}
	if len(w.lines) > mcpAskedLineLimit || size > mcpAskedByteLimit {
		return nil, errStatus(http.StatusRequestEntityTooLarge, fmt.Sprintf(
			"this request is too large for one person to read (%d lines, %d bytes; the limit is %d lines and %d bytes). Split it into smaller requests",
			len(w.lines), size, mcpAskedLineLimit, mcpAskedByteLimit))
	}
	return w.lines, nil
}

func (w *mcpAsking) body(body []byte) error {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	var document any
	if decoder.Decode(&document) != nil {
		w.add("body", mcpNotShown+": it is not JSON")
		return nil
	}
	fields, ok := document.(map[string]any)
	if !ok {
		return w.value("body", "body", document)
	}
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		if err := w.value(askedName(name), name, fields[name]); err != nil {
			return err
		}
	}
	return nil
}

// askedName is one step of the path of names. A key of somebody's own may not look like the
// end of the name.
func askedName(key string) string {
	return strings.ReplaceAll(mcpCleanText(strings.ReplaceAll(key, "_", " "), 80), ":", " ")
}

func anyList(values []string) []any {
	out := make([]any, len(values))
	for i, v := range values {
		out[i] = v
	}
	return out
}

// value writes the lines of one argument: name is its path as read, key its own name, by which
// it is judged.
func (w *mcpAsking) value(name, key string, value any) error {
	// An ID names nothing by itself, also where names are restricted.
	text, _ := value.(string)
	if mcpSealedAddresses[strings.ToLower(key)] && strings.TrimSpace(text) != "" {
		w.add(name, shownSealedAddress(text))
		return nil
	}
	_, isID := mcpPublicUUID(text)
	if reason := mcpHiddenReason(w.path, key); reason != "" && !emptyArgument(value) && (!isID || reason != hiddenRestrictedName) {
		if _, yesNo := value.(bool); !yesNo {
			w.add(name, mcpNotShown+": "+reason)
			return nil
		}
	}
	switch value := value.(type) {
	case []any:
		return w.list(name, key, value)
	case map[string]any:
		if len(value) == 0 {
			w.add(name, "none")
		}
		for _, field := range slices.Sorted(maps.Keys(value)) {
			if err := w.value(name+" "+askedName(field), field, value[field]); err != nil {
				return err
			}
		}
		return nil
	case string:
		return w.text(name, key, value)
	}
	w.add(name, scalarWords(value))
	return nil
}

func emptyArgument(value any) bool {
	switch value := value.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(value) == ""
	case []any:
		return len(value) == 0
	case map[string]any:
		return len(value) == 0
	}
	return false
}

func scalarWords(value any) string {
	switch value := value.(type) {
	case nil:
		return "not set"
	case bool:
		return map[bool]string{true: "yes", false: "no"}[value]
	}
	return fmt.Sprintf("%v", value)
}

func (w *mcpAsking) list(name, key string, values []any) error {
	if len(values) == 0 {
		w.add(name, "none")
		return nil
	}
	if len(values) <= mcpAskedShortList {
		// One line, when every entry is one short line of its own.
		probe := &mcpAsking{a: w.a, ctx: w.ctx, tenant: w.tenant, path: w.path}
		var shown []string
		for _, item := range values {
			if _, nested := item.(map[string]any); nested {
				break
			}
			before := len(probe.lines)
			if err := probe.value("_", key, item); err != nil {
				return err
			}
			text, plain := strings.CutPrefix(strings.Join(probe.lines[before:], "\n"), askedPrefix+"_: ")
			if !plain || strings.Contains(text, "\n") {
				break
			}
			shown = append(shown, text)
		}
		if joined := strings.Join(shown, "; "); len(shown) == len(values) && len(joined) <= mcpAskedShortListSize {
			if len(shown) > 1 {
				joined = strconv.Itoa(len(shown)) + ": " + joined
			}
			w.add(name, joined)
			return nil
		}
	}
	for i, item := range values {
		entry := fmt.Sprintf("%s %d of %d", name, i+1, len(values))
		if err := w.value(entry, key, item); err != nil {
			return err
		}
		// An entry past the limit changes nothing but the count in the refusal.
		if len(w.lines) > 4*mcpAskedLineLimit {
			break
		}
	}
	return nil
}

// text writes a text: an ID with the name of its object, public material by what identifies
// it, and everything else as it is, through the net that takes out what is shaped like a key.
func (w *mcpAsking) text(name, key, value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		w.add(name, "empty")
		return nil
	}
	if described, ok, err := w.object(key, value); err != nil {
		return err
	} else if ok {
		w.add(name, described)
		return nil
	}
	if w.public(name, key, value) {
		return nil
	}
	shown := aimodel.ShownRedactor(value)
	if !mcpDigestArgument.MatchString(key) {
		shown = aimodel.ShortenBareHex(shown)
	}
	count := utf8.RuneCountInString(value)
	if count > mcpAskedDigestedSize {
		size := fmt.Sprintf("%d characters, SHA-256 %s", count, crypto.SHA256Hex([]byte(value)))
		if count > mcpAskedTextSize {
			shown = string([]rune(shown)[:min(mcpAskedTextSize, utf8.RuneCountInString(shown))])
			size += fmt.Sprintf("; only the first %d characters are shown", mcpAskedTextSize)
		}
		w.add(name+" size", size)
	}
	// The lines of a policy or a script keep their numbers: joined into one, a comment
	// would swallow what follows it.
	if parts := strings.Split(shown, "\n"); len(parts) > 1 {
		for i, part := range parts {
			if part = mcpCleanText(part, mcpAskedTextSize); part != "" {
				w.add(fmt.Sprintf("%s line %d of %d", name, i+1, len(parts)), part)
			}
		}
		return nil
	}
	if shown = mcpCleanText(shown, mcpAskedTextSize); shown == "" {
		shown = "only characters that cannot be seen"
	}
	w.add(name, shown)
	return nil
}

func withoutSpace(b []byte) []byte { return bytes.Join(bytes.Fields(b), nil) }

// public writes certificates, certificate requests and public keys by what identifies them.
func (w *mcpAsking) public(name, key, value string) bool {
	if words, ok := crypto.DescribeSSHPublicKey(value); ok {
		w.add(name, mcpCleanText(aimodel.ShownRedactor(words), mcpAskedTextSize))
		return true
	}
	if strings.HasSuffix(key, "_der") {
		if der, err := base64.StdEncoding.DecodeString(value); err == nil {
			if words, ok := crypto.DescribeCertificateDER(der); ok {
				w.add(name, mcpPlainText(words))
				return true
			}
		}
	}
	if !strings.HasPrefix(value, "-----BEGIN ") {
		return false
	}
	var found []string
	var written []byte
	rest := []byte(value)
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = next
		if len(block.Headers) != 0 {
			return false
		}
		written = append(written, pem.EncodeToMemory(block)...)
		if strings.HasSuffix(block.Type, "PRIVATE KEY") {
			found = append(found, mcpNotShown+": it is a private key")
		} else if words, ok := crypto.DescribePublicPEM(block); ok {
			found = append(found, mcpCleanText(words, mcpAskedTextSize))
		} else if csr, ok := w.a.askedCertificateRequest(string(pem.EncodeToMemory(block))); ok {
			for _, line := range csr {
				w.lines = append(w.lines, askedPrefix+name+" "+strings.TrimPrefix(line, askedPrefix))
			}
		} else {
			return false
		}
	}
	// Text beside or between the blocks would be approved unread: pem.Decode passes over
	// it. The blocks written again hold nothing but themselves.
	if !bytes.Equal(withoutSpace([]byte(value)), withoutSpace(written)) {
		return false
	}
	for i, words := range found {
		if len(found) > 1 {
			w.add(fmt.Sprintf("%s %d of %d", name, i+1, len(found)), words)
			continue
		}
		w.add(name, words)
	}
	return true
}
