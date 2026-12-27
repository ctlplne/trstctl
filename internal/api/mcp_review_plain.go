// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"trstctl.com/trstctl/internal/aimodel"
	"trstctl.com/trstctl/internal/approvalresource"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/store"
)

// askedPrefix marks the evidence of an approval request that says in plain words what was
// asked.
const askedPrefix = approvalresource.AskedPrefix

// The approval of an assistant's request is a person's only look at it. They see the
// operation and each argument by its name; objects come with the names people know them by.
// What could hold a secret is mentioned and not shown, because a request is kept.
const (
	mcpAskedLines      = 40
	mcpAskedValueSize  = 160
	mcpAskedNames      = 5
	mcpQuotedValueSize = 256
	mcpNotShown        = "given, not shown here"
)

// mcpReadableText names the arguments whose text a reviewer may read. Every other text, a
// credential among them, is only mentioned.
var mcpReadableText = regexp.MustCompile(`^(name|display_name|title|reason|note|comment|description|purpose|summary|kind|type|status|state|to|action|operation|decision|mode|format|algorithm|key_algorithm|profile|profile_name|environment|service|business_unit|application|application_id|team|role|roles|scopes|permissions|severity|source|provider|connector|dns_names?|names|sans|common_name|host|hostname|hosts|address|addresses|ranges|port|principals?|subject|region|version|tags?|labels|timezone|segment|required_agent_role|role_arn|account_id|project|[a-z_]*_(ids?|at|seconds|days|hours|count|version|name|fingerprint|serial))$`)

// Of these areas the names themselves can be restricted.
var mcpHiddenNames = regexp.MustCompile(`^/api/v1/(secrets|transit)(/|$)`)

// mcpNamedObjects gives the kind of object an ID refers to: by the argument's name, or, for
// the {id} of a path, by the collection before it.
var mcpNamedObjects = map[string]func(context.Context, *store.Store, string, string) (string, error){
	"certificate": func(ctx context.Context, s *store.Store, tenant, id string) (string, error) {
		c, err := s.GetCertificate(ctx, tenant, id)
		return c.Subject, err
	},
	"identity": func(ctx context.Context, s *store.Store, tenant, id string) (string, error) {
		i, err := s.GetIdentity(ctx, tenant, id)
		return i.Name, err
	},
	"owner": func(ctx context.Context, s *store.Store, tenant, id string) (string, error) {
		o, err := s.GetOwner(ctx, tenant, id)
		return o.Name, err
	},
	"target": func(ctx context.Context, s *store.Store, tenant, id string) (string, error) {
		t, err := s.GetDeploymentTarget(ctx, tenant, id)
		return t.Name, err
	},
}

var mcpCollectionObjects = map[string]string{"certificates": "certificate", "identities": "identity", "owners": "owner", "targets": "target"}

func mcpObjectKind(argument, path string) string {
	if argument == "id" {
		before, _, _ := strings.Cut(path, "/{id}")
		return mcpCollectionObjects[before[strings.LastIndex(before, "/")+1:]]
	}
	kind := strings.TrimSuffix(strings.TrimSuffix(argument, "s"), "_id")
	kind = strings.TrimPrefix(strings.TrimPrefix(kind, "replace_"), "connector_")
	if _, known := mcpNamedObjects[kind]; known {
		return kind
	}
	return ""
}

// askedInPlainWords lists what a reviewed request asks for, one "asks:<argument>: <value>"
// for each argument. An object that cannot be read now is an error: the same request made
// again later has to give the same lines.
func (a *API) askedInPlainWords(ctx context.Context, r *http.Request, tenantID, path string, body []byte) ([]string, error) {
	var lines []string
	add := func(argument, value string) {
		if value != "" && len(lines) < mcpAskedLines {
			lines = append(lines, askedPrefix+strings.ReplaceAll(argument, "_", " ")+": "+value)
		}
	}
	for _, name := range mcpPathParamNames(path) {
		value, err := a.askedValue(ctx, tenantID, path, name, r.PathValue(name))
		if err != nil {
			return nil, err
		}
		add(name, value)
	}
	query := r.URL.Query()
	for _, name := range slices.Sorted(maps.Keys(query)) {
		value, err := a.askedValue(ctx, tenantID, path, name, query.Get(name))
		if err != nil {
			return nil, err
		}
		add(name, value)
	}
	var fields map[string]any
	if len(body) > 0 && json.Unmarshal(body, &fields) != nil {
		add("body", mcpNotShown)
	}
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		if text, ok := fields[name].(string); ok {
			if csr, ok := a.askedCertificateRequest(text); ok {
				lines = append(lines, csr...)
				continue
			}
		}
		value, err := a.askedValue(ctx, tenantID, path, name, fields[name])
		if err != nil {
			return nil, err
		}
		add(name, value)
	}
	return lines, nil
}

// askedCertificateRequest reads a certificate request among the arguments. It is public, and
// the names in it, not the object that it is sent for, are what the approval certifies.
func (a *API) askedCertificateRequest(value string) ([]string, bool) {
	if !strings.Contains(value, "CERTIFICATE REQUEST-----") {
		return nil, false
	}
	_, info, err := crypto.ParsePublicCSRPEMWithInspector([]byte(value), a.inspectSubjectCSR())
	if err != nil {
		return []string{askedPrefix + "certificate request: cannot be read"}, true
	}
	return append([]string{askedPrefix + "certificate request: signs a key of the requester for the names below"}, csrAsked(info)...), true
}

func (a *API) askedValue(ctx context.Context, tenantID, path, argument string, value any) (string, error) {
	switch value := value.(type) {
	case nil:
		return "", nil
	case bool:
		return map[bool]string{true: "yes", false: "no"}[value], nil
	case float64:
		return strings.TrimSuffix(fmt.Sprintf("%v", value), ".0"), nil
	case string:
		return a.askedText(ctx, tenantID, path, argument, value)
	case []any:
		shown := make([]string, 0, mcpAskedNames)
		for _, item := range value[:min(len(value), mcpAskedNames)] {
			text, err := a.askedValue(ctx, tenantID, path, argument, item)
			if err != nil {
				return "", err
			}
			shown = append(shown, text)
		}
		if len(value) == 0 {
			return "none", nil
		}
		if slices.Contains(shown, mcpNotShown) {
			return fmt.Sprintf("%d, not shown here", len(value)), nil
		}
		list := strings.Join(shown, "; ")
		if more := len(value) - len(shown); more > 0 {
			list += fmt.Sprintf("; and %d more", more)
		}
		if len(value) > 1 {
			list = fmt.Sprintf("%d: %s", len(value), list)
		}
		return list, nil
	case map[string]any:
		if len(value) == 0 {
			return "", nil
		}
		return "settings for " + mcpPlainText(strings.Join(slices.Sorted(maps.Keys(value)), ", ")), nil
	}
	return mcpNotShown, nil
}

func (a *API) askedText(ctx context.Context, tenantID, path, argument, value string) (string, error) {
	if strings.TrimSpace(value) == "" {
		return "", nil
	}
	if id, ok := mcpPublicUUID(value); ok {
		kind := mcpObjectKind(argument, path)
		if kind == "" || a.store == nil {
			return id, nil
		}
		name, err := mcpNamedObjects[kind](ctx, a.store, tenantID, id)
		if store.IsNotFound(err) {
			return id + " (unknown)", nil
		}
		if err != nil {
			return "", err
		}
		return mcpPlainText(name) + " (" + id + ")", nil
	}
	named := argument == "name" || argument == "subject" || argument == "id"
	if !mcpReadableText.MatchString(argument) && argument != "id" || named && mcpHiddenNames.MatchString(path) {
		return mcpNotShown, nil
	}
	return mcpPlainText(value), nil
}

// mcpPlainText makes a text of somebody else safe to read beside a decision: one line, no
// characters that hide or reorder others, and an end.
func mcpPlainText(value string) string { return mcpCleanText(value, mcpAskedValueSize) }

// mcpQuoted cleans a name that the tenant's own objects carry, for return as the
// value of a field of its own. It is the same cleaning, with room for a DNS name,
// after the redactor has taken out anything shaped like a key or a token.
func mcpQuoted(value string) string {
	return mcpCleanText(mcpEmailAddress.ReplaceAllString(aimodel.DefaultRedactor(value), "[address]"), mcpQuotedValueSize)
}

// mcpEmailAddress finds a personal address inside a name.
var mcpEmailAddress = regexp.MustCompile(`[^\s@<>"']+@[^\s@<>"']+`)

// mcpCleanText is mcpPlainText with the length given.
func mcpCleanText(value string, limit int) string {
	value = strings.Join(strings.FieldsFunc(strings.ToValidUTF8(value, "�"), func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}), " ")
	value = strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.Cf, unicode.Co, unicode.Cs) {
			return -1
		}
		return r
	}, value)
	if utf8.RuneCountInString(value) > limit {
		value = string([]rune(value)[:limit]) + "…"
	}
	return value
}

// approvalAsked is one argument of a request, for a person to read.
type approvalAsked struct {
	Argument string `json:"argument"`
	Text     string `json:"text"`
}

func askedFromEvidence(refs []string) []approvalAsked {
	var asked []approvalAsked
	for _, ref := range refs {
		line, ok := strings.CutPrefix(ref, askedPrefix)
		if !ok {
			continue
		}
		argument, value, _ := strings.Cut(line, ": ")
		asked = append(asked, approvalAsked{Argument: argument, Text: value})
	}
	return asked
}

// withoutErasedSubject masks the data subject of an erasure in the lines that
// say what was asked. An erasure rewrites every record that names its subject,
// the approval request that asks for it among them; a request that names the
// subject would be rewritten while it is being spent. The reviewer sees which
// subject it is by its masked form and the review it names.
func withoutErasedSubject(lines []string, body []byte) []string {
	var request struct {
		Subject string `json:"subject"`
	}
	if json.Unmarshal(body, &request) != nil || strings.TrimSpace(request.Subject) == "" {
		return lines
	}
	subject := strings.TrimSpace(request.Subject)
	masked := maskedSubject(subject)
	out := make([]string, len(lines))
	for i, line := range lines {
		out[i] = strings.ReplaceAll(line, mcpPlainText(subject), masked)
		out[i] = strings.ReplaceAll(out[i], subject, masked)
	}
	return out
}

// maskedSubject keeps the first character of a subject and its domain, if it
// has one, and hides the rest.
func maskedSubject(subject string) string {
	local, domain, hasDomain := strings.Cut(subject, "@")
	first, _ := utf8.DecodeRuneInString(local)
	masked := string(first) + "***"
	if hasDomain {
		masked += "@" + domain
	}
	return masked
}
