// SPDX-License-Identifier: BUSL-1.1

package cmdbsync

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/approvalresource"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/trust"
	"trstctl.com/trstctl/internal/egress"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
)

const (
	callTimeout = 8 * time.Second
	// previewLookups bounds how many records a preview reads from ServiceNow.
	previewLookups = 25
)

// Service does the work of the feature.
type Service struct {
	Store  *store.Store
	Log    *events.Log
	Outbox *orchestrator.Outbox
	Crypto tenantseal.Access
	// Ceiling is the operator's bound on private destinations.
	Ceiling []string
	Egress  *egress.Guard
	Logger  *slog.Logger
	Now     func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) record(ctx context.Context, tenantID, eventType string, payload any) error {
	return record(ctx, s.Store, s.Log, tenantID, eventType, payload)
}

func (s *Service) instance(ctx context.Context, tenantID, id string) (Instance, error) {
	return (Reader{s.Store}).Instance(ctx, tenantID, id)
}

// credentialAAD binds a sealed credential to where it is sent and as whom, so
// that a changed address never receives it.
// The password opens only for the destination that it was given for: the address, the
// sign-in, and also the certificate authority and the private networks, by which somebody
// could put a server of their own behind the same address.
func credentialAAD(tenantID, instanceID string, s Settings) []byte {
	bound := []string{"cmdb-sync", tenantID, instanceID, s.URL, s.Auth, s.Username}
	if s.CAPEM != "" || len(s.PrivateEgress) > 0 {
		bound = append(bound, s.CAPEM, strings.Join(s.PrivateEgress, ","))
	}
	return []byte(strings.Join(bound, "\x00"))
}

// destinationChanged reports that the password would go somewhere else than it was given for.
func destinationChanged(had, want Settings) bool {
	return !slices.Equal(credentialAAD("", "", had), credentialAAD("", "", want))
}

// authorityWords names each certificate that the connection trusts.
func authorityWords(caPEM string) string {
	var out []string
	for rest := []byte(caPEM); ; {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = next
		if words, ok := crypto.DescribePublicPEM(block); ok {
			out = append(out, words)
		}
	}
	return strings.Join(out, "; ")
}

type connection struct {
	*client
}

func (c connection) close() {
	secret.Wipe(c.credential)
	c.http.CloseIdleConnections()
}

// client reaches one instance: its own origin only, through the outbound guard,
// with its own write credential.
func (s *Service) client(ctx context.Context, tenantID string, i Instance) (connection, error) {
	var none connection
	var sealed, credential []byte
	err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT sealed FROM cmdb_sync_credentials WHERE tenant_id = $1 AND instance_id = $2`, tenantID, i.ID).Scan(&sealed)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil {
		return none, err
	}
	if len(sealed) == 0 || s.Crypto == nil {
		return none, refuse("The write credential of this instance is not here. Set it again.")
	}
	if err := s.Crypto.WithTenant(ctx, tenantID, func(c tenantseal.Cipher) error {
		var err error
		credential, err = c.Open(sealed, credentialAAD(tenantID, i.ID, i.Settings))
		return err
	}); err != nil {
		return none, refuse("The stored write credential cannot be opened for this address and user. Set it again.")
	}
	options := netsec.SafeClientOptions{}
	if len(i.Settings.PrivateEgress) > 0 {
		prefixes, err := netsec.PrivateEgressWithinCeiling(i.Settings.PrivateEgress, s.Ceiling)
		if err != nil {
			secret.Wipe(credential)
			return none, refuse("The private network of this instance is outside what the operator of this installation allows now.")
		}
		options.AllowPrivateCIDRs = prefixes
	}
	transport := netsec.SafeTransportWithOptions(options)
	if i.Settings.CAPEM != "" {
		trusted, err := mtls.HTTPTransportForServerName([]byte(i.Settings.CAPEM), "")
		if err != nil {
			secret.Wipe(credential)
			return none, refuse("The certificate authority given for this instance cannot be read.")
		}
		trusted.DialContext, trusted.DialTLSContext = transport.DialContext, nil
		transport = trusted
	}
	bound, err := netsec.BindTransportToOrigin(i.Settings.URL, trust.HardenTransport(transport))
	if err != nil {
		secret.Wipe(credential)
		return none, refuse("The address of this instance cannot be used.")
	}
	httpClient := netsec.ClientFor(bound, callTimeout, func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse })
	if s.Egress.Enabled() {
		httpClient.Transport = s.Egress.WrapTransport(httpClient.Transport)
	}
	return connection{&client{http: httpClient, settings: i.Settings, credential: credential, now: s.now}}, nil
}

// Credential is a write secret as a request carries it.
type Credential []byte

// UnmarshalJSON preserves JSON string values in wipeable byte memory.
func (c *Credential) UnmarshalJSON(raw []byte) error {
	previous := *c
	*c = nil
	defer secret.Wipe(previous)
	var decoded secret.JSONBytes
	if !json.Valid(raw) {
		return errors.New("credential must be a valid JSON string")
	}
	if err := decoded.UnmarshalJSON(raw); err != nil {
		return errors.New("credential must be a valid JSON string")
	}
	for remaining := decoded; len(remaining) > 0; {
		value, size := utf8.DecodeRune(remaining)
		if unicode.IsControl(value) {
			secret.Wipe(decoded)
			return errors.New("credential must not contain control characters")
		}
		remaining = remaining[size:]
	}
	*c = Credential(decoded)
	return nil
}

// SaveRequest creates an instance or changes one that is not switched on.
type SaveRequest struct {
	Settings
	Credential Credential `json:"credential,omitempty"`
}

// Save records the settings of an instance and seals its credential. It writes
// nothing to ServiceNow. mayEgress says whether the person may send the control
// plane to private addresses.
func (s *Service) Save(ctx context.Context, tenantID, id string, req SaveRequest, create, mayEgress bool) (Instance, error) {
	defer secret.Wipe(req.Credential)
	settings, err := req.normalize()
	if err != nil {
		return Instance{}, err
	}
	previous, err := s.instance(ctx, tenantID, id)
	switch {
	case create && err == nil:
		return Instance{}, refuseAs(http.StatusConflict, "This instance already exists. Open it before changing its settings.")
	case err != nil && (!create || !errors.Is(err, ErrNotFound)):
		return Instance{}, err
	case !create && previous.State == StateEnabled:
		return Instance{}, refuseAs(http.StatusConflict, "Switch %s off before you change it.", previous.Settings.Name)
	case !create && (previous.Settings.Class != settings.Class || previous.Settings.Mode != settings.Mode) && len(previous.Counts) > 0:
		return Instance{}, refuseAs(http.StatusConflict, "trstctl already follows records of %s with this class and mode. Add another instance instead, or remove this one first.", previous.Settings.Name)
	}
	needsCredential := create || destinationChanged(previous.Settings, settings)
	if needsCredential && len(req.Credential) == 0 {
		return Instance{}, refuse("Give the password, API key or token of the integration user.")
	}
	if len(settings.PrivateEgress) > 0 {
		if !mayEgress {
			return Instance{}, refuseAs(http.StatusForbidden, "Reaching a private address needs the permission egress:private. Ask an administrator who has it.")
		}
		if _, err := netsec.PrivateEgressWithinCeiling(settings.PrivateEgress, s.Ceiling); err != nil {
			return Instance{}, refuse("The private network is outside what the operator of this installation allows: %v.", err)
		}
	}
	if settings.CAPEM != "" {
		if _, err := mtls.HTTPTransportForServerName([]byte(settings.CAPEM), ""); err != nil {
			return Instance{}, refuse("The certificate authority is not a PEM certificate.")
		}
	}
	saved := InstanceSaved{InstanceID: id, Settings: settings}
	if len(req.Credential) == 0 {
		err = s.record(ctx, tenantID, EventInstanceSaved, saved)
	} else {
		err = s.recordWithCredential(ctx, tenantID, id, settings, req.Credential, EventInstanceSaved, saved)
	}
	if err != nil {
		return Instance{}, err
	}
	return s.instance(ctx, tenantID, id)
}

// Protect the credential before recording a change. Hold the wrapping key
// stable through commit and store only the sealed bytes, in the same tenant
// transaction as the event and projection. The event carries no credential.
func (s *Service) recordWithCredential(ctx context.Context, tenantID, id string, settings Settings, credential []byte, eventType string, payload any) error {
	if s.Crypto == nil {
		return refuse("This installation cannot seal secrets. Check its key encryption key and try again.")
	}
	return s.Store.WithGlobalKeyStateAdmission(ctx, store.KeyStateShared, func(admitted context.Context) error {
		return s.Crypto.WithTenant(admitted, tenantID, func(c tenantseal.Cipher) error {
			sealed, err := c.Seal(credential, credentialAAD(tenantID, id, settings))
			defer secret.Wipe(sealed)
			if err != nil {
				return err
			}
			if len(sealed) == 0 {
				return errors.New("missing sealed ServiceNow credential")
			}
			return s.Store.WithTenantEvent(admitted, tenantID, func(eventCtx context.Context, tx pgx.Tx) error {
				if _, err := tx.Exec(eventCtx, `INSERT INTO cmdb_sync_credentials (tenant_id, instance_id, sealed) VALUES ($1, $2, $3)
					ON CONFLICT (tenant_id, instance_id) DO UPDATE SET sealed = EXCLUDED.sealed`, tenantID, id, sealed); err != nil {
					return err
				}
				return recordTx(eventCtx, tx, s.Store, s.Log, tenantID, "", eventType, payload)
			})
		})
	})
}

// SetCredential replaces the write secret, also while the instance is on, and
// lets a paused instance try again.
func (s *Service) SetCredential(ctx context.Context, tenantID, id string, credential Credential) (Instance, error) {
	defer secret.Wipe(credential)
	i, err := s.instance(ctx, tenantID, id)
	if err != nil {
		return i, err
	}
	if len(credential) == 0 {
		return i, refuse("Give the password, API key or token of the integration user.")
	}
	state := InstanceStateRecorded{InstanceID: i.ID, LastSuccessAt: i.LastSuccessAt}
	if err := s.recordWithCredential(ctx, tenantID, id, i.Settings, credential, EventInstanceState, state); err != nil {
		return i, err
	}
	return s.instance(ctx, tenantID, i.ID)
}

func (s *Service) resume(ctx context.Context, tenantID string, i Instance) (Instance, error) {
	if err := s.record(ctx, tenantID, EventInstanceState, InstanceStateRecorded{InstanceID: i.ID, LastSuccessAt: i.LastSuccessAt}); err != nil {
		return i, err
	}
	return s.instance(ctx, tenantID, i.ID)
}

// PreviewRecord is what the first run would do for one certificate.
type PreviewRecord struct {
	CertificateID string   `json:"certificate_id"`
	Name          string   `json:"name"`
	Action        string   `json:"action"`
	SysID         string   `json:"sys_id,omitempty"`
	Changes       []string `json:"changes,omitempty"`
	Note          string   `json:"note,omitempty"`
}

// Preview is what switching on would write. It read ServiceNow for the records
// that it lists and wrote nothing.
type Preview struct {
	InstanceID string          `json:"instance_id"`
	Total      int             `json:"total"`
	Records    []PreviewRecord `json:"records"`
}

// Preview reads ServiceNow and says what the next run would write.
func (s *Service) Preview(ctx context.Context, tenantID, id string) (Preview, error) {
	out := Preview{InstanceID: id, Records: []PreviewRecord{}}
	i, err := s.instance(ctx, tenantID, id)
	if err != nil {
		return out, err
	}
	c, err := s.client(ctx, tenantID, i)
	if err != nil {
		return out, err
	}
	defer c.close()
	due, _, have, err := s.due(ctx, tenantID, i)
	if err != nil {
		return out, err
	}
	out.Total = len(due)
	fields := i.Settings.recordFields()
	// One read even with nothing to write shows a wrong address, user or class now.
	if len(due) == 0 {
		if _, err := c.find(ctx, correlationField+"=trstctl:"+tenantID, []string{"sys_id"}, 1); err != nil {
			return out, previewError(err)
		}
	}
	for _, w := range due[:min(len(due), previewLookups)] {
		r, err := s.previewRecord(ctx, tenantID, i, c.client, w, have[w.ItemID], fields)
		if err != nil {
			var said refusal
			if !errors.As(err, &said) {
				return out, previewError(err)
			}
			r.Action, r.Note = "cannot_write", said.sentence
		}
		out.Records = append(out.Records, r)
	}
	return out, s.finishPreview(ctx, tenantID, i)
}

// Leave the network read outside the edit lock. A stop, reactivation or
// change of destination while it was in flight invalidates that reply.
func (s *Service) finishPreview(ctx context.Context, tenantID string, seen Instance) error {
	err := s.Store.WithRecordEditLock(ctx, tenantID, "cmdb-sync:"+seen.ID, func(ctx context.Context) error {
		current, err := s.instance(ctx, tenantID, seen.ID)
		if err != nil {
			return err
		}
		if !current.samePreviewScope(seen) {
			return refuseAs(http.StatusConflict, "This instance changed while ServiceNow was responding. Preview it again.")
		}
		return s.record(ctx, tenantID, EventInstancePreviewed, InstanceRef{InstanceID: seen.ID, Digest: seen.Settings.digest()})
	})
	if errors.Is(err, store.ErrRecordEditBusy) {
		return refuseAs(http.StatusConflict, "Another change to this instance is in progress. Preview it again after the change.")
	}
	return err
}

func (i Instance) samePreviewScope(seen Instance) bool {
	sameTime := func(a, b *time.Time) bool {
		if a == nil || b == nil {
			return a == b
		}
		return a.Equal(*b)
	}
	return i.ID == seen.ID && i.State == seen.State && i.Settings.digest() == seen.Settings.digest() &&
		sameTime(i.EnabledAt, seen.EnabledAt) && sameTime(i.DisabledAt, seen.DisabledAt)
}

func previewError(err error) error {
	var ce *callError
	if errors.As(err, &ce) {
		return refuseAs(http.StatusBadGateway, "%s", ce.words)
	}
	return err
}

func (s *Service) previewRecord(ctx context.Context, tenantID string, i Instance, c *client, w wanted, item Item, fields []string) (PreviewRecord, error) {
	r := PreviewRecord{CertificateID: w.CertificateID, Name: w.Name, Action: "create", SysID: item.SysID}
	values, err := (Reader{s.Store}).columns(ctx, tenantID, i.Settings, w)
	if err != nil {
		return r, err
	}
	key := correlation(tenantID, w.ItemID)
	values[correlationField] = key
	match, err := c.lookup(ctx, key, item.SysID, w, fields, pendingCreate(i, w, item))
	if err != nil {
		return r, err
	}
	if match.status != "" {
		r.Action, r.Note = match.status, match.note
		return r, nil
	}
	remote := match.record
	if remote == nil {
		for column, value := range values {
			r.Changes = append(r.Changes, column+": "+value)
		}
		slices.Sort(r.Changes)
		return r, nil
	}
	r.SysID = remote["sys_id"]
	changes, conflicts := item.compare(i.Settings, key, values, remote, s.now())
	for column, value := range changes {
		r.Changes = append(r.Changes, column+": "+remote[column]+" -> "+value)
	}
	for _, conflict := range conflicts {
		r.Changes = append(r.Changes, conflict.Field+": stays "+conflict.Theirs+" (conflict; trstctl has "+conflict.Ours+")")
	}
	slices.Sort(r.Changes)
	switch {
	case len(conflicts) > 0:
		r.Action = "conflict"
	case len(changes) > 0:
		r.Action = "update"
	default:
		r.Action = "unchanged"
	}
	return r, nil
}

// ReadyToEnable checks what must hold before somebody decides to switch on, and
// returns what that decision says.
func (s *Service) ReadyToEnable(ctx context.Context, tenantID, id string) (Instance, []string, error) {
	i, err := s.instance(ctx, tenantID, id)
	if err != nil {
		return i, nil, err
	}
	if i.State == StateEnabled {
		return i, nil, refuseAs(http.StatusConflict, "%s is switched on already.", i.Settings.Name)
	}
	if !i.Previewed {
		return i, nil, refuseAs(http.StatusConflict, "Preview %s first, so that you see what it would write.", i.Settings.Name)
	}
	// An older build could admit more than one instance for a table.
	// Preserve those drafts, but require resolving the overlap before approval.
	if err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return checkInstance(ctx, tx, tenantID, id, i.Settings)
	}); err != nil {
		return i, nil, err
	}
	return i, approvalStatement(i), nil
}

func approvalStatement(i Instance) []string {
	var fields []string
	for _, f := range i.Settings.Fields {
		fields = append(fields, f.Column+" ("+f.Ownership+")")
	}
	// The approver reads these lines beside the request.
	lines := []string{
		"automatic reconciliation: keep writing until switched off, including after a license or edition change",
		"writes to: the table " + i.Settings.Class + " at " + i.Settings.URL + " through the " + i.Settings.API + " API",
		"signs in as: " + i.Settings.Username + " (" + i.Settings.Auth + ")",
		"certificates: " + i.Settings.Scope.words() + "; on renewal " + i.Settings.Mode,
		"fields: " + strings.Join(fields, ", "),
		"settings: " + i.Settings.digest(),
	}
	if i.Settings.CAPEM != "" {
		lines = append(lines, "trusts for this address only: "+authorityWords(i.Settings.CAPEM))
	}
	if len(i.Settings.PrivateEgress) > 0 {
		lines = append(lines, "reaches the private networks: "+strings.Join(i.Settings.PrivateEgress, ", "))
	}
	for n := range lines {
		lines[n] = approvalresource.AskedPrefix + lines[n]
	}
	return lines
}

// Enable switches the writing on. The caller has had it decided.
func (s *Service) Enable(ctx context.Context, tenantID, id string) (Instance, error) {
	i, _, err := s.ReadyToEnable(ctx, tenantID, id)
	if err != nil {
		return i, err
	}
	return s.EnableApproved(ctx, tenantID, i)
}

// EnableApproved checks both the scope reviewed by the approver and the
// last stop. An approval for an earlier period cannot reopen the instance.
func (s *Service) EnableApproved(ctx context.Context, tenantID string, approved Instance) (Instance, error) {
	i, _, err := s.ReadyToEnable(ctx, tenantID, approved.ID)
	if err != nil {
		return i, err
	}
	if !approved.Previewed || !i.samePreviewScope(approved) {
		return i, refuseAs(http.StatusConflict, "The instance or its approval changed. Preview it again and request a new decision.")
	}
	actor, ok := events.ActorFromContext(ctx)
	if !ok || actor.Subject == "" {
		return i, refuseAs(http.StatusForbidden, "An authenticated requester is required.")
	}
	request, err := s.Store.LatestOperationApprovalForResource(ctx, tenantID, "cmdb_sync_instance", i.ID, "enable")
	if err != nil && !errors.Is(err, store.ErrApprovalRequestNotFound) {
		return i, err
	}
	if err != nil {
		return i, refuseAs(http.StatusForbidden, "Ask another person to approve this preview before enabling writes.")
	}
	valid, err := s.independentApproval(ctx, tenantID, i, request.ID, actor.Subject)
	if err != nil {
		return i, err
	}
	if !valid {
		return i, refuseAs(http.StatusForbidden, "A second person must approve these exact settings after the last stop.")
	}
	if err := recordWithID(ctx, s.Store, s.Log, tenantID, activationID(tenantID, request.ID), EventInstanceEnabled, InstanceRef{InstanceID: i.ID, Digest: i.Settings.digest()}); err != nil {
		return i, err
	}
	return s.instance(ctx, tenantID, i.ID)
}

// Stopped says what stays in ServiceNow after the writing was switched off.
type Stopped struct {
	Instance Instance `json:"instance"`
	Stays    string   `json:"stays"`
}

// Disable stops the writing.
func (s *Service) Disable(ctx context.Context, tenantID, id string) (Stopped, error) {
	i, err := s.instance(ctx, tenantID, id)
	if err != nil {
		return Stopped{}, err
	}
	if i.State == StateEnabled {
		if err := s.record(ctx, tenantID, EventInstanceDisabled, InstanceRef{InstanceID: id}); err != nil {
			return Stopped{}, err
		}
		if i, err = s.instance(ctx, tenantID, id); err != nil {
			return Stopped{}, err
		}
	}
	records := 0
	for _, n := range i.Counts {
		records += n
	}
	stays := "trstctl writes nothing more to " + i.Settings.Name + ". The records that it wrote stay in ServiceNow as they are and will grow out of date: " +
		plural(records, "record") + " of " + i.Settings.Class + " are followed here. Delete or keep them in ServiceNow, and take the integration user's rights away there."
	return Stopped{Instance: i, Stays: stays}, nil
}

func plural(n int, word string) string {
	if n != 1 {
		word += "s"
	}
	return strconv.Itoa(n) + " " + word
}

// Remove forgets an instance that is off: its settings, credential and record list.
func (s *Service) Remove(ctx context.Context, tenantID, id string) (Instance, error) {
	i, err := s.instance(ctx, tenantID, id)
	if err != nil {
		return i, err
	}
	if i.State == StateEnabled {
		return i, refuseAs(http.StatusConflict, "Switch %s off before you remove it.", i.Settings.Name)
	}
	return i, s.record(ctx, tenantID, EventInstanceRemoved, InstanceRef{InstanceID: id})
}

// SyncNow ends a pause, looks at failed records again and reads ServiceNow for
// edits at the next run.
func (s *Service) SyncNow(ctx context.Context, tenantID, id string) (Instance, error) {
	i, err := s.instance(ctx, tenantID, id)
	if err != nil {
		return i, err
	}
	if i.State != StateEnabled {
		return i, refuseAs(http.StatusConflict, "%s is not switched on.", i.Settings.Name)
	}
	authority, err := s.writeAuthority(ctx, tenantID, i)
	if err != nil {
		return i, err
	}
	if authority == "" {
		return i, refuseAs(http.StatusConflict, reviewRequired)
	}
	items, err := s.records(ctx, tenantID, id)
	if err != nil {
		return i, err
	}
	for _, item := range items {
		if item.RetryAt == nil {
			continue
		}
		item.RetryAt, item.Decision = nil, nil
		if err := s.record(ctx, tenantID, EventItemRecorded, item); err != nil {
			return i, err
		}
	}
	return s.resume(ctx, tenantID, i)
}

// The decisions a person can make about a record.
const (
	// DecideKeep leaves the value in ServiceNow and stops writing that field.
	DecideKeep = "keep"
	// DecideOverwrite writes trstctl's value over the one that was shown.
	DecideOverwrite = "overwrite"
	// DecideRecreate makes a deleted record again.
	DecideRecreate = "recreate"
)

// Decide records what a person said about a conflict or a deleted record.
func (s *Service) Decide(ctx context.Context, tenantID, instanceID, itemID string, d Decision) (Item, error) {
	d.Reason = strings.TrimSpace(d.Reason)
	if d.Reason == "" || utf8.RuneCountInString(d.Reason) > 500 {
		return Item{}, refuse("Say why, in at most 500 characters.")
	}
	item, err := (Reader{s.Store}).Item(ctx, tenantID, instanceID, itemID)
	if err != nil {
		return item, err
	}
	item.Kept, item.Written = maps.Clone(item.Kept), maps.Clone(item.Written)
	switch d.Decision {
	case DecideRecreate:
		if item.Status != StatusMissing {
			return item, refuseAs(http.StatusConflict, "This record is not missing.")
		}
		item.SysID, item.Written, item.Kept, item.Conflicts, item.RelatedTo, item.Error = "", nil, nil, nil, "", ""
		item.Status, item.RetryAt = StatusFailed, nil
	case DecideKeep, DecideOverwrite:
		if d.Field == correlationField {
			return item, refuseAs(http.StatusConflict, "Verify the owner of this CI in ServiceNow. Its correlation_id cannot be changed by a field decision.")
		}
		n := slices.IndexFunc(item.Conflicts, func(c Conflict) bool { return c.Field == d.Field })
		kept, isKept := item.Kept[d.Field]
		switch {
		case n >= 0 && d.Decision == DecideKeep:
			if item.Kept == nil {
				item.Kept = map[string]string{}
			}
			item.Kept[d.Field] = item.Conflicts[n].Theirs
			delete(item.Written, d.Field)
		case n >= 0 || isKept && d.Decision == DecideOverwrite:
			// The value that was shown becomes the one that may be written over.
			// A later change in ServiceNow is a new conflict.
			theirs := kept
			if n >= 0 {
				theirs = item.Conflicts[n].Theirs
			}
			if item.Written == nil {
				item.Written = map[string]string{}
			}
			item.Written[d.Field] = theirs
			delete(item.Kept, d.Field)
		default:
			return item, refuseAs(http.StatusConflict, "There is no open conflict on %s.", d.Field)
		}
		if n >= 0 {
			item.Conflicts = slices.Delete(slices.Clone(item.Conflicts), n, n+1)
		}
		if item.Status == StatusConflict && len(item.Conflicts) == 0 {
			item.Status = StatusSynced
		}
	default:
		return item, refuse("The decision is keep, overwrite or recreate.")
	}
	if d.Decision != DecideKeep {
		item.Digest = ""
	}
	item.Decision = &d
	if err := s.record(ctx, tenantID, EventItemRecorded, item); err != nil {
		return item, err
	}
	return (Reader{s.Store}).Item(ctx, tenantID, instanceID, itemID)
}
