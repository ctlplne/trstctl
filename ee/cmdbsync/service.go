// SPDX-License-Identifier: LicenseRef-trstctl-EE

package cmdbsync

import (
	"context"
	"encoding/pem"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"trstctl.com/trstctl/internal/crypto"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/approvalresource"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/trust"
	"trstctl.com/trstctl/internal/egress"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/license"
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
	// Mode answers the license at the moment of each act.
	Mode   func() license.Mode
	Logger *slog.Logger
	Now    func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) licensed() bool { return s.Mode == nil || s.Mode() == license.ModeEnabled }

// writable refuses anything new once the license lapsed.
func (s *Service) writable() error {
	if !s.licensed() {
		return refuseAs(http.StatusForbidden, "The Enterprise license is not in force now, so trstctl writes nothing to ServiceNow. You can read the records, switch instances off and remove them; renew the license to start again.")
	}
	return nil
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

// UnmarshalJSON keeps the secret in bytes.
func (c *Credential) UnmarshalJSON(raw []byte) error {
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return errors.New("credential must be a string")
	}
	for _, b := range raw[1 : len(raw)-1] {
		if b == '\\' || b < 0x21 || b > 0x7e {
			return errors.New("credential must be printable characters without spaces")
		}
	}
	*c = append(Credential(nil), raw[1:len(raw)-1]...)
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
	if err := s.writable(); err != nil {
		return Instance{}, err
	}
	settings, err := req.normalize()
	if err != nil {
		return Instance{}, err
	}
	all, err := (Reader{s.Store}).Instances(ctx, tenantID, "")
	if err != nil {
		return Instance{}, err
	}
	var previous *Instance
	for _, other := range all {
		switch {
		case other.ID == id:
			previous = &other
		case strings.EqualFold(other.Settings.Name, settings.Name):
			return Instance{}, refuseAs(http.StatusConflict, "An instance named %s is configured already.", other.Settings.Name)
		case strings.EqualFold(other.Settings.URL, settings.URL) && other.Settings.Class == settings.Class:
			return Instance{}, refuseAs(http.StatusConflict, "%s already writes %s on this instance. Two of them would overwrite each other.", other.Settings.Name, settings.Class)
		}
	}
	switch {
	case !create && previous == nil:
		return Instance{}, ErrNotFound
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
	if err := s.record(ctx, tenantID, EventInstanceSaved, InstanceSaved{InstanceID: id, Settings: settings}); err != nil {
		return Instance{}, err
	}
	if len(req.Credential) > 0 {
		if err := s.seal(ctx, tenantID, id, settings, req.Credential); err != nil {
			return Instance{}, err
		}
	}
	return s.instance(ctx, tenantID, id)
}

func (s *Service) seal(ctx context.Context, tenantID, id string, settings Settings, credential []byte) error {
	if s.Crypto == nil {
		return refuse("This installation cannot seal secrets. Check its key encryption key and try again.")
	}
	var sealed []byte
	if err := s.Crypto.WithTenant(ctx, tenantID, func(c tenantseal.Cipher) error {
		var err error
		sealed, err = c.Seal(credential, credentialAAD(tenantID, id, settings))
		return err
	}); err != nil {
		return err
	}
	return s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO cmdb_sync_credentials (tenant_id, instance_id, sealed) VALUES ($1, $2, $3)
			ON CONFLICT (tenant_id, instance_id) DO UPDATE SET sealed = EXCLUDED.sealed`, tenantID, id, sealed)
		return err
	})
}

// SetCredential replaces the write secret, also while the instance is on, and
// lets a paused instance try again.
func (s *Service) SetCredential(ctx context.Context, tenantID, id string, credential Credential) (Instance, error) {
	defer secret.Wipe(credential)
	if err := s.writable(); err != nil {
		return Instance{}, err
	}
	i, err := s.instance(ctx, tenantID, id)
	if err != nil {
		return i, err
	}
	if len(credential) == 0 {
		return i, refuse("Give the password, API key or token of the integration user.")
	}
	if err := s.seal(ctx, tenantID, id, i.Settings, credential); err != nil {
		return i, err
	}
	return s.resume(ctx, tenantID, i)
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
	if err := s.writable(); err != nil {
		return out, err
	}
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
	fields := append([]string{"sys_id", correlationField}, i.Settings.owned()...)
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
	return out, s.record(ctx, tenantID, EventInstancePreviewed, InstanceRef{InstanceID: id, Digest: i.Settings.digest()})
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
	var remote map[string]string
	if item.SysID != "" {
		record, found, err := c.get(ctx, item.SysID, fields)
		if err != nil {
			return r, err
		}
		if !found {
			r.Action, r.Note = "missing", "The record is not there any more."
			return r, nil
		}
		remote = record
	} else {
		existing, err := c.find(ctx, correlationField+"="+key, fields, 3)
		if err == nil && len(existing) == 0 {
			existing, err = c.byFingerprint(ctx, w.Lineage, w.Fingerprint, fields)
		}
		if err != nil {
			return r, err
		}
		if len(existing) > 1 {
			r.Action, r.Note = "duplicate", "Several records exist: "+names(existing, "")+"."
			return r, nil
		}
		if len(existing) == 1 {
			remote, r.SysID = existing[0], existing[0]["sys_id"]
		}
	}
	if remote == nil {
		for column, value := range values {
			r.Changes = append(r.Changes, column+": "+value)
		}
		slices.Sort(r.Changes)
		return r, nil
	}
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
	if err := s.writable(); err != nil {
		return Instance{}, nil, err
	}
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
	var fields []string
	for _, f := range i.Settings.Fields {
		fields = append(fields, f.Column+" ("+f.Ownership+")")
	}
	// The approver reads these lines beside the request.
	lines := []string{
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
	return i, lines, nil
}

// Enable switches the writing on. The caller has had it decided.
func (s *Service) Enable(ctx context.Context, tenantID, id string) (Instance, error) {
	i, _, err := s.ReadyToEnable(ctx, tenantID, id)
	if err != nil {
		return i, err
	}
	if err := s.record(ctx, tenantID, EventInstanceEnabled, InstanceRef{InstanceID: id, Digest: i.Settings.digest()}); err != nil {
		return i, err
	}
	return s.instance(ctx, tenantID, id)
}

// Stopped says what stays in ServiceNow after the writing was switched off.
type Stopped struct {
	Instance Instance `json:"instance"`
	Stays    string   `json:"stays"`
}

// Disable stops the writing. It works without a license.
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
	if err := s.writable(); err != nil {
		return Instance{}, err
	}
	i, err := s.instance(ctx, tenantID, id)
	if err != nil {
		return i, err
	}
	if i.State != StateEnabled {
		return i, refuseAs(http.StatusConflict, "%s is not switched on.", i.Settings.Name)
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
	if d.Decision != DecideKeep {
		if err := s.writable(); err != nil {
			return item, err
		}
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
