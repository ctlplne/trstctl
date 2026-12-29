// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/store"
)

// Two people who edit one record must not overwrite each other without knowing it. Every
// answer that carries an editable record gets "edit_revision", a digest of the fields that an
// edit can change. An edit that sends the revision it started from in If-Match is refused with
// 409 when the record has changed since, and the refusal carries the record as it is now. The
// header is optional, so a client that does not send it works as before.

const (
	editRevisionField   = "edit_revision"
	recordChangedCode   = "record_changed"
	maxRevisionListRead = 100
	lastChangeSearch    = 200
)

// editable describes the record that one edit operation replaces.
type editable struct {
	// read is the operation that answers with the record, or with a list that holds it.
	read string
	// schema is the schema of one record.
	schema string
	// items is the field of the read's answer that holds the list; empty when the answer is the record.
	items string
	// match maps a field of the record to the path value, or request field, that names it.
	match map[string]string
	// query names the request fields that the read takes as its query.
	query []string
	// fields are the record fields that the edit changes, when they are not named as the
	// request fields are.
	fields []string
	// events are the types, or type prefixes, of the events that change the record.
	events []string
	// also are record fields that the edit changes beside those named as request fields, such
	// as the time of the last save where a request field is never answered.
	also []string
	// headerOnly leaves the body unread for the comparison: it holds secret material, and the
	// operation reads and wipes it itself.
	headerOnly bool
}

// editables lists the edit operations that compare revisions, by operation ID.
var editables = map[string]editable{
	"savePAMAutoApprovalRule":                {read: "listPAMAutoApprovalRules", schema: "PAMAutoApprovalRule", items: "items", match: map[string]string{"id": "id"}, events: []string{"pam.auto_approval_rule."}},
	"updateAccessBundle":                     {read: "getAccessBundle", schema: "AccessBundle", match: map[string]string{"id": "id"}, events: []string{"access.bundle."}},
	"savePAMDiscoverySource":                 {read: "listPAMDiscoverySources", schema: "PAMDiscoverySource", items: "items", match: map[string]string{"provider_id": "provider_id"}, events: []string{"pam.discovery."}},
	"setPAMEmergencyResponders":              {read: "listPAMEmergencyResponders", schema: "PAMEmergencyResponders", events: []string{"pam.emergency."}},
	"savePAMFolder":                          {read: "listPAMFolders", schema: "PAMFolder", items: "items", match: map[string]string{"name": "name"}, events: []string{"pam.folder."}},
	"savePAMGatewayPool":                     {read: "listPAMGatewayPools", schema: "PAMGatewayPool", items: "items", match: map[string]string{"name": "name"}, events: []string{"pam.gateway_pool."}},
	"upsertMember":                           {read: "listMembers", schema: "Member", items: "items", match: map[string]string{"subject": "subject"}, fields: []string{"display_name", "email", "roles", "scim_identity", "source"}, events: []string{"tenant.member.", "access."}},
	"updateOwnProfile":                       {read: "listMembers", schema: "Member", items: "items", match: map[string]string{"subject": "@subject"}, fields: []string{"display_name", "email", "roles", "scim_identity", "source"}, events: []string{"tenant.member."}},
	"setSignInChecks":                        {read: "getSignInChecks", schema: "SignInChecks", events: []string{"tenant.sign_in_checks."}},
	"setPersonalAccessKeys":                  {read: "getPersonalAccessKeys", schema: "PersonalKeySetting", events: []string{"tenant.personal_keys."}},
	"defineTenantCustomRole":                 {read: "listAccessRoles", schema: "Role", items: "items", match: map[string]string{"name": "name"}, events: []string{"access.role."}},
	"updatePAMTarget":                        {read: "getPAMTarget", schema: "PAMTarget", match: map[string]string{"id": "id"}, events: []string{"pam.target."}},
	"updatePAMTemplate":                      {read: "getPAMTemplate", schema: "PAMAccessTemplate", match: map[string]string{"id": "id"}, events: []string{"pam.template."}},
	"putACMECAAPolicy":                       {read: "getACMECAAPolicy", schema: "ACMECAAPolicy", events: []string{"tenant.acme_caa_policy."}},
	"updateACMEDNS01ProviderConfig":          {read: "getACMEDNS01ProviderConfig", schema: "ACMEDNS01ProviderConfig", match: map[string]string{"id": "id"}, events: []string{"acme.dns01.provider_config."}},
	"updateACMEEABPolicy":                    {read: "listACMEEABCredentials", schema: "ACMEEABCredential", items: "items", match: map[string]string{"key_id": "kid"}, events: []string{"acme.eab."}},
	"putAuditFeed":                           {read: "listAuditFeeds", schema: "AuditFeed", items: "items", match: map[string]string{"id": "id"}, events: []string{"audit.feed.destination."}},
	"registerBrokerAgent":                    {read: "listBrokerAgents", schema: "BrokerAgent", items: "items", match: map[string]string{"agent_id": "agent_id"}, events: []string{"broker.agent."}},
	"attachCodeSigningKeyCertificate":        {read: "getCodeSigningKeyCertificate", schema: "CodeSigningKeyCertificate", fields: []string{"chain_pem"}, match: map[string]string{"key_id": "key_id"}, events: []string{"codesign.certificate"}},
	"updateConnectorTarget":                  {read: "getConnectorTarget", schema: "DeploymentTarget", match: map[string]string{"id": "id"}, events: []string{"deployment_target."}},
	"updateCTMonitoring":                     {read: "getCTMonitoring", schema: "CTMonitoring", fields: []string{"watched_domains", "logs"}, events: []string{"discovery.source.", "discovery.schedule."}},
	"updateDiscoverySource":                  {read: "listDiscoverySources", schema: "DiscoverySource", items: "items", match: map[string]string{"id": "id"}, events: []string{"discovery.source."}},
	"putEdgeSegmentPolicy":                   {also: []string{"attestation_roots", "pkcs11_attestation_roots", "updated_at"}, read: "listEdgeSegmentPolicies", schema: "EdgeSegmentPolicy", items: "items", match: map[string]string{"segment_id": "segmentID"}, events: []string{"edge.segment."}},
	"setSlackApprovalChannel":                {read: "getSlackApp", schema: "SlackApp", fields: []string{"approval_channel_id"}, events: []string{"slack.app."}},
	"putTicketIntakeSchedule":                {read: "getTicketIntakeSchedule", schema: "TicketIntakeSchedule", query: []string{"system", "name"}, events: []string{"ticket.intake."}},
	"putMDMPollSchedule":                     {read: "listMDMPollSchedules", schema: "MDMPollSchedule", items: "items", match: map[string]string{"mdm": "mdm"}, events: []string{"mdm.poll."}},
	"updateMDMSCEPPolicy":                    {read: "getMDMSCEPPolicy", schema: "MDMSCEPPolicy", match: map[string]string{"id": "id"}, events: []string{"mdm.scep_policy."}},
	"updateNotificationChannel":              {read: "getNotificationChannel", schema: "NotificationChannel", fields: []string{"channel_type", "credential_ref", "enabled", "label", "updated_at"}, match: map[string]string{"id": "id"}, events: []string{"notification.channel."}},
	"updateNotificationRoutingPolicy":        {read: "getNotificationRoutingPolicy", schema: "NotificationRoutingPolicy", match: map[string]string{"id": "id"}, events: []string{"notification.routing_policy."}},
	"updateObserver":                         {read: "listObservers", schema: "Observer", items: "items", match: map[string]string{"id": "id"}, events: []string{"observer."}},
	"putCMDBReconcileSchedule":               {read: "getCMDBReconcileSchedule", schema: "CMDBReconcileSchedule", events: []string{"cmdb.schedule."}},
	"updateOwner":                            {read: "getOwner", schema: "Owner", match: map[string]string{"id": "id"}, events: []string{"owner.", "events.owner."}},
	"updatePQCMigrationCampaign":             {read: "getPQCMigrationCampaign", schema: "PQCMigrationCampaign", match: map[string]string{"id": "id"}, events: []string{"pqc.migration_campaign."}},
	"putProviderAccessPolicy":                {read: "getProviderAccessPolicy", schema: "ProviderAccessPolicy", events: []string{"tenant.provider_access."}},
	"reviseRehearsalScenario":                {read: "getRehearsalScenario", schema: "RehearsalScenario", match: map[string]string{"id": "id"}, events: []string{"rehearsal.scenario."}},
	"putSecretProjectMember":                 {read: "getSecretProject", schema: "SecretProjectMember", items: "members", match: map[string]string{"subject": "subject"}, fields: []string{"role", "environments"}, events: []string{"secret.project."}},
	"replaceSecretScopedSync":                {read: "getSecretScopedSync", schema: "SecretScopedSync", match: map[string]string{"id": "id"}, events: []string{"secret.scoped_sync."}},
	"setSecretScopedSyncMode":                {read: "getSecretScopedSync", schema: "SecretScopedSync", match: map[string]string{"id": "id"}, events: []string{"secret.scoped_sync."}},
	"rotateSecret":                           {headerOnly: true, read: "listSecrets", schema: "SecretMeta", items: "items", fields: []string{"version"}, match: map[string]string{"name": "name"}, events: []string{"secret."}},
	"updateSecretSyncWorkloadIdentitySource": {read: "getSecretSyncWorkloadIdentitySource", schema: "SecretSyncWorkloadIdentitySource", match: map[string]string{"id": "id"}, events: []string{"secret.sync.workload_identity_source."}},
	"selectSetupIssuer":                      {read: "getTenantSetupChecklist", schema: "TenantSetupChecklist", fields: []string{"setup_issuer_id", "setup_issuer_source", "organization_name"}, events: []string{"setup.", "tenant.renamed"}},
	"renameTenant":                           {read: "getTenantSetupChecklist", schema: "TenantSetupChecklist", fields: []string{"setup_issuer_id", "setup_issuer_source", "organization_name"}, events: []string{"tenant.renamed"}},
	"putControlPlaneKeygen":                  {read: "getControlPlaneKeygen", schema: "ControlPlaneKeygen", fields: []string{"enabled"}, events: []string{"tenant.control_plane_keygen."}},
	"setTenantLocalSignin":                   {read: "getTenantLocalSignin", schema: "TenantLocalSigninPolicy", fields: []string{"enabled"}, events: []string{"tenant.local_signin."}},
	"putProviderPermissions":                 {read: "getProviderPermissions", schema: "ProviderPermissions", events: []string{"tenant.provider_permissions."}},
	"putSingleOperator":                      {read: "getSingleOperator", schema: "SingleOperator", fields: []string{"enabled"}, events: []string{"tenant.single_operator."}},
	"updateCMDBSyncInstance":                 {read: "getCMDBSyncInstance", schema: "CMDBSyncInstance", match: map[string]string{"id": "id"}, fields: []string{"settings", "state"}, events: []string{"cmdb_sync.instance."}},
	"putTenantSignIn":                        {read: "getTenantSignIn", schema: "TenantSignIn", fields: []string{"draft", "live"}, events: []string{"provider.sign_in_"}},
	"setEstateViewer":                        {read: "listEstateViewers", schema: "EstateViewer", items: "items", match: map[string]string{"subject": "subject"}, events: []string{"estate.viewer."}},
	"updateWorkloadAttesterTrustSource":      {read: "getWorkloadAttesterTrustSource", schema: "WorkloadAttesterTrustSource", match: map[string]string{"id": "id"}, events: []string{"workload.attester_trust_source."}},
}

// unrevisedWrites lists the PUT and PATCH operations that replace nothing a person edits, with
// the reason. Every other such operation belongs in editables.
var unrevisedWrites = map[string]string{ // #nosec G101 -- names of operations with a reason in words, not credentials (CWE-798)
	"appendPAMServiceDependentReviewPage": "adds the next page of a review, and a different page is refused",
	"savePAMServiceDependentHost":         "a switch for one host that names the state it sets",
	"setSetupGuideCompletion":             "a switch that names the state it sets",
	"changeExpiryCoverage":                "takes previous_revision in its request",
	"updateOrderedRollout":                "takes revision in its request",
	"setCMDBSyncCredential":               "replaces a credential that no answer shows",
}

// revisionPreconditionKey carries the check that the mutation recorder runs before the first
// execution of an edit. A repeated request with the same Idempotency-Key is answered from its
// record and is not compared again.
type revisionPreconditionKey struct{}

type revisionPrecondition func(ctx context.Context, tenantID string, apply func() error) error

// revisionSchemas declares edit_revision in the schema of every editable record and notes which
// fields it covers.
func revisionSchemas(routes []route, schemas map[string]*Schema) {
	requests := map[string]string{}
	for _, r := range routes {
		requests[r.opID] = r.reqSchema
	}
	covered := map[string][]string{}
	for opID, record := range editables {
		fields := record.fields
		if len(fields) == 0 && schemas[requests[opID]] != nil && schemas[record.schema] != nil {
			for name := range schemas[requests[opID]].Properties {
				if name != editRevisionField && schemas[record.schema].Properties[name] != nil {
					fields = append(fields, name)
				}
			}
		}
		covered[record.schema] = append(append(covered[record.schema], fields...), record.also...)
		if request := schemas[requests[opID]]; request != nil {
			request.Properties[editRevisionField] = &Schema{Type: "string",
				Description: "The edit_revision of the record that the edit started from, as an alternative to If-Match. The edit is refused when the record changed since."}
		}
	}
	for name, fields := range covered {
		schema := schemas[name]
		if schema == nil || len(fields) == 0 {
			continue
		}
		slices.Sort(fields)
		schema.revisedFields = slices.Compact(fields)
		schema.Properties[editRevisionField] = &Schema{Type: "string",
			Description: "Changes when a field that an edit replaces changes. Send it in If-Match with an edit to have the edit refused when somebody else changed the record first."}
	}
}

// editRevision digests the named fields of one record. A field that is absent and one that is
// empty are the same.
func editRevision(record map[string]any, fields []string) (string, error) {
	kept := map[string]any{}
	for _, name := range fields {
		switch value := record[name].(type) {
		case nil:
		case string:
			if value != "" {
				kept[name] = value
			}
		case []any:
			if len(value) > 0 {
				kept[name] = value
			}
		case map[string]any:
			if len(value) > 0 {
				kept[name] = value
			}
		default:
			kept[name] = value
		}
	}
	canonical, err := json.Marshal(kept)
	if err != nil {
		return "", err
	}
	defer secret.Wipe(canonical)
	return crypto.SHA256Hex(canonical)[:32], nil
}

func answersCarryRevisions(schema string, schemas map[string]*Schema) bool {
	found := false
	visitSchema(schemas[schema], schemas, map[*Schema]bool{}, func(s *Schema) {
		found = found || len(s.revisedFields) > 0
	})
	return found
}

// addRevisions adds edit_revision to the editable records in the successful JSON answers of next.
func (a *API) addRevisions(schema string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		held := &heldResponse{ResponseWriter: w, status: http.StatusOK}
		defer held.body.wipe()
		next(held, r)
		body := held.body.Bytes()
		media, _, _ := mime.ParseMediaType(w.Header().Get("Content-Type"))
		if held.status >= 200 && held.status < 300 && media == "application/json" {
			marked, err := a.withRevisions(a.spec.Components.Schemas[schema], body)
			if err != nil {
				a.logInternalError(w, err)
			} else if marked != nil {
				defer secret.Wipe(marked)
				body = marked
				w.Header().Del("Content-Length")
			}
		}
		w.WriteHeader(held.status)
		_, _ = w.Write(body)
	}
}

func decodeAnswer(body []byte) (any, error) {
	var answer any
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	err := decoder.Decode(&answer)
	return answer, err
}

// withRevisions returns body with the revisions added, or nil when it holds no record.
func (a *API) withRevisions(schema *Schema, body []byte) ([]byte, error) {
	answer, err := decodeAnswer(body)
	if err != nil {
		return nil, err
	}
	marked := false
	if err := a.markRevisions(schema, answer, &marked); err != nil || !marked {
		return nil, err
	}
	return json.Marshal(answer)
}

func (a *API) markRevisions(s *Schema, value any, marked *bool) error {
	if s != nil && s.Ref != "" {
		s = a.spec.Components.Schemas[refName(s)]
	}
	if s == nil {
		return nil
	}
	switch typed := value.(type) {
	case []any:
		for _, item := range typed {
			if err := a.markRevisions(s.Items, item, marked); err != nil {
				return err
			}
		}
	case map[string]any:
		for name, property := range s.Properties {
			if typed[name] != nil && property.namesField == "" {
				if err := a.markRevisions(property, typed[name], marked); err != nil {
					return err
				}
			}
		}
		if len(s.revisedFields) > 0 {
			revision, err := editRevision(typed, s.revisedFields)
			if err != nil {
				return err
			}
			typed[editRevisionField], *marked = revision, true
		}
	}
	return nil
}

// compareRevision makes an edit that carries If-Match wait for its turn and compare.
func (a *API) compareRevision(r route, reads map[string]route, next http.HandlerFunc) http.HandlerFunc {
	record := editables[r.opID]
	return func(w http.ResponseWriter, req *http.Request) {
		base := strings.Trim(strings.TrimSpace(req.Header.Get("If-Match")), `"`)
		if base == "" && !record.headerOnly {
			// A record that was read and sent back carries its revision. A body that is no
			// JSON object has none; the operation says what is wrong with it.
			base, _ = jsonBodyStringField(req, editRevisionField)
		}
		if base == "" || a.store == nil {
			next(w, req)
			return
		}
		keys, err := recordKeys(req, record)
		if err != nil {
			a.writeError(w, err)
			return
		}
		check := revisionPrecondition(func(ctx context.Context, tenantID string, apply func() error) error {
			lock := record.schema
			for _, name := range sortedKeys(keys) {
				lock += "\x1f" + keys[name]
			}
			err := a.store.WithRecordEditLock(ctx, tenantID, lock, func(ctx context.Context) error {
				if err := a.refuseChangedRecord(ctx, req, tenantID, record, reads[record.read], keys, base); err != nil {
					return err
				}
				return apply()
			})
			if errors.Is(err, store.ErrRecordEditBusy) {
				return errStatus(http.StatusConflict, "Other changes of this are being saved right now. Read it again, then send your change.")
			}
			return err
		})
		next(w, req.WithContext(context.WithValue(req.Context(), revisionPreconditionKey{}, check)))
	}
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// recordKeys reads what names the record: path values, fields of the request body and, for
// "@subject", the caller. It leaves the body as it found it.
func recordKeys(req *http.Request, record editable) (map[string]string, error) {
	keys := map[string]string{}
	var fromBody []string
	for field, name := range record.match {
		switch {
		case name == "@subject":
			subject, err := requestPrincipalSubject(req.Context())
			if err != nil {
				return nil, err
			}
			keys[field] = subject
		case req.PathValue(name) != "":
			keys[field] = req.PathValue(name)
		default:
			fromBody = append(fromBody, field)
		}
	}
	for _, field := range append(fromBody, record.query...) {
		value, err := jsonBodyStringField(req, field)
		if err != nil {
			return nil, err
		}
		keys[field] = value
	}
	return keys, nil
}

// refuseChangedRecord reads the record as it is now and compares its revision with base. The
// refusal shows the record, and who changed it, only to a caller who may read it.
func (a *API) refuseChangedRecord(ctx context.Context, req *http.Request, tenantID string, record editable, read route, keys map[string]string, base string) error {
	current, err := a.currentRecord(ctx, req, record, read.handler, keys)
	if err != nil {
		return err
	}
	fields := a.spec.Components.Schemas[record.schema].revisedFields
	revision := ""
	if current != nil {
		if revision, err = editRevision(current, fields); err != nil {
			return err
		}
		current[editRevisionField] = revision
	}
	if revision == base {
		return nil
	}
	principal, _ := req.Context().Value(principalCtxKey).(authz.Principal)
	if !principal.Can(read.perm, authz.Scope{TenantID: tenantID}) {
		refusal := errStatus(http.StatusConflict, "This changed after you read it. Read it again, then send your change.")
		refusal.ext = map[string]any{"code": recordChangedCode}
		return refusal
	}
	ids := make([]string, 0, len(record.match))
	for field := range record.match {
		ids = append(ids, keys[field])
	}
	by, name, at := a.lastChange(ctx, tenantID, record, ids)
	detail := "Somebody else changed this after you read it."
	if current == nil {
		detail = "Somebody else removed this after you read it."
	} else if by != "" {
		detail = fmt.Sprintf("%s changed this on %s, after you read it.", store.PersonWords(by, name), at.UTC().Format("2006-01-02 at 15:04 UTC"))
	}
	refusal := errStatus(http.StatusConflict, detail+" Read it again, then send your change.")
	refusal.ext = map[string]any{"code": recordChangedCode, "current": current}
	if by != "" {
		refusal.ext["changed_by"], refusal.ext["changed_at"] = by, at.UTC().Format(time.RFC3339)
		if name != "" {
			refusal.ext["changed_by_name"] = name
		}
	}
	return refusal
}

// lastChange finds who last changed the record, and when, in the change history. It is asked
// only when an edit is refused.
func (a *API) lastChange(ctx context.Context, tenantID string, record editable, ids []string) (by, name string, at time.Time) {
	if a.audit == nil {
		return "", "", time.Time{}
	}
	query := audit.Query{TenantID: tenantID, Latest: true, Limit: lastChangeSearch}
	if len(ids) > 0 {
		query.Contains = ids[0]
	}
	records, err := a.audit.Search(ctx, query)
	if err != nil {
		return "", "", time.Time{}
	}
	var newest uint64
	for _, event := range records {
		if event.Actor == nil || event.Sequence < newest || !slices.ContainsFunc(record.events, func(prefix string) bool {
			return strings.HasPrefix(event.Type, prefix)
		}) {
			continue
		}
		newest, by, at = event.Sequence, event.Actor.Subject, event.Time
	}
	if by != "" && a.store != nil {
		if names, err := a.store.SubjectNames(ctx, tenantID, []string{by}); err == nil {
			name = names[by]
		}
	}
	return by, name, at
}

// currentRecord runs the read operation for the caller and picks the record out of its answer.
// It returns nil when there is no such record.
func (a *API) currentRecord(ctx context.Context, req *http.Request, record editable, read http.HandlerFunc, keys map[string]string) (map[string]any, error) {
	if read == nil {
		return nil, errors.New("api: an edit operation has no read to compare with")
	}
	cursor := ""
	for range maxRevisionListRead {
		get := req.Clone(context.WithValue(ctx, revisionPreconditionKey{}, nil))
		get.Method, get.Body, get.ContentLength = http.MethodGet, http.NoBody, 0
		query := url.Values{}
		for _, name := range record.query {
			query.Set(name, keys[name])
		}
		if record.items != "" {
			query.Set("limit", "100")
			if cursor != "" {
				query.Set("cursor", cursor)
			}
		}
		get.URL = &url.URL{Path: req.URL.Path, RawQuery: query.Encode()}
		answer := &heldResponse{ResponseWriter: discardedResponse{header: http.Header{}}, status: http.StatusOK}
		read(answer, get)
		if answer.status == http.StatusNotFound {
			return nil, nil
		}
		if answer.status != http.StatusOK {
			return nil, errStatus(http.StatusServiceUnavailable, "The record could not be read again, so nothing was changed. Try again.")
		}
		decoded, err := decodeAnswer(answer.body.Bytes())
		if err != nil {
			return nil, err
		}
		object, _ := decoded.(map[string]any)
		if record.items == "" {
			return object, nil
		}
		items, _ := object[record.items].([]any)
		for _, item := range items {
			found, _ := item.(map[string]any)
			if found != nil && recordNamed(found, record, keys) {
				return found, nil
			}
		}
		if cursor, _ = object["next_cursor"].(string); cursor == "" {
			return nil, nil
		}
	}
	return nil, nil
}

func recordNamed(found map[string]any, record editable, keys map[string]string) bool {
	for field := range record.match {
		if value, _ := found[field].(string); value != keys[field] {
			return false
		}
	}
	return true
}

type discardedResponse struct{ header http.Header }

func (d discardedResponse) Header() http.Header       { return d.header }
func (discardedResponse) Write(b []byte) (int, error) { return len(b), nil }
func (discardedResponse) WriteHeader(int)             {}
