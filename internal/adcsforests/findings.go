// SPDX-License-Identifier: BUSL-1.1

package adcsforests

import (
	"context"
	"encoding/json"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/api"
	adcsdiscovery "trstctl.com/trstctl/internal/discovery/adcs"
	"trstctl.com/trstctl/internal/store"
)

func itoa(n int) string { return strconv.Itoa(n) }

// caName is the authority's name in HOST\CA-Name.
func caName(config string) string {
	_, name, _ := relay.SplitCAConfig(config)
	return name
}

// commonName is the first CN of a certificate's issuer name as the inventory writes it.
func commonName(dn string) string {
	var part strings.Builder
	escaped := false
	for _, r := range dn + "," {
		switch {
		case escaped:
			part.WriteRune(r)
			escaped = false
		case r == '\\':
			escaped = true
		case r == ',' || r == '+':
			if name, ok := strings.CutPrefix(strings.TrimSpace(part.String()), "CN="); ok {
				return name
			}
			part.Reset()
		default:
			part.WriteRune(r)
		}
	}
	return ""
}

// ledgerRow is one certificate that a forest's authority issued.
type ledgerRow struct {
	CAConfig   string
	RequestID  int
	Serial     string
	Template   string
	Requester  string
	CommonName string
	NotAfter   time.Time
}

// Ledger reads what the forest's authorities issued and have not expired.
func (s *Service) ledger(ctx context.Context, tenantID, forestID, caConfig string) ([]ledgerRow, error) {
	out := []ledgerRow{}
	err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT ca_config, request_id, serial, template, requester, common_name, not_after
			FROM adcs_forest_certs WHERE tenant_id = $1 AND forest_id = $2 AND ($3 = '' OR ca_config = $3) AND not_after > $4
			ORDER BY ca_config, request_id`, tenantID, forestID, caConfig, s.now())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r ledgerRow
			if err := rows.Scan(&r.CAConfig, &r.RequestID, &r.Serial, &r.Template, &r.Requester, &r.CommonName, &r.NotAfter); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// inventory is a certificate of this installation's inventory that a forest's
// authority issued: the same serial, issued under that authority's name.
type inventory struct {
	CertificateID, Fingerprint, Issuer, OwnerID string
}

// A serial is meaningful only within one issuing authority. Neither the
// inventory's issuer CN nor a ledger's HOST\CA-Name identifies a forest on its
// own. Require a one-to-one match in both directions across the tenant.
type certificateKey struct {
	serial string
	name   string
}

func keyOf(serial, name string) certificateKey {
	return certificateKey{relay.ForestSerial(serial), strings.ToLower(name)}
}

func (s *Service) inventoryOf(ctx context.Context, tenantID, forestID string, ledger []ledgerRow) (map[certificateKey]inventory, error) {
	serials := make([]string, 0, len(ledger))
	for _, r := range ledger {
		serials = append(serials, relay.ForestSerial(r.Serial))
	}
	out := map[certificateKey]inventory{}
	err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		issued, err := tx.Query(ctx, `SELECT forest_id::text, ca_config, serial
            FROM adcs_forest_certs WHERE tenant_id=$1 AND not_after>$2
            AND ltrim(lower(translate(serial,' :','')), '0') = ANY($3)`, tenantID, s.now(), serials)
		if err != nil {
			return err
		}
		defer issued.Close()
		unique := map[certificateKey]bool{}
		for issued.Next() {
			var id, config, serial string
			if err := issued.Scan(&id, &config, &serial); err != nil {
				return err
			}
			key := keyOf(serial, caName(config))
			_, seen := unique[key]
			unique[key] = !seen && id == forestID && key.serial != "" && key.name != ""
		}
		if err := issued.Err(); err != nil {
			return err
		}

		rows, err := tx.Query(ctx, `SELECT id::text, fingerprint, issuer, coalesce(owner_id::text, ''), serial
            FROM certificates WHERE tenant_id=$1 AND ltrim(lower(translate(serial,' :','')), '0') = ANY($2)`, tenantID, serials)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var i inventory
			var serial string
			if err := rows.Scan(&i.CertificateID, &i.Fingerprint, &i.Issuer, &i.OwnerID, &serial); err != nil {
				return err
			}
			key := keyOf(serial, commonName(i.Issuer))
			if !unique[key] {
				continue
			}
			if _, seen := out[key]; seen {
				delete(out, key)
				unique[key] = false
				continue
			}
			out[key] = i
		}
		return rows.Err()
	})
	return out, err
}

// found is a ledger certificate with what the inventory knows of it.
type found struct {
	ledgerRow
	inventory
	Sites []api.MoveSite
}

// The kinds of a site that a program's own move knows about. The free list of
// sites no longer names a certificate that a move replaced, also after it was
// put back, so the move is what says where it is.
const (
	siteMoving     = "moving"
	siteMoved      = "moved"
	siteRolledBack = "rolled_back"
)

// A move describes one site. Other sites can share its certificate.
func (s *Service) movedSites(ctx context.Context, moves Moves, tenantID string) (map[string]map[string]api.MoveSite, error) {
	programs, err := s.Programs(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	out := map[string]map[string]api.MoveSite{}
	for _, p := range programs {
		records, err := s.groups(ctx, tenantID, p.ID)
		if err != nil {
			return nil, err
		}
		for _, record := range records {
			for _, move := range record.Moves {
				status, started, err := moves.IssuerMoveStatus(ctx, tenantID, move.ID)
				if err != nil {
					return nil, err
				}
				if !started {
					continue
				}
				taken := map[string]string{}
				for _, site := range move.Sites {
					taken[site.Key] = strings.ToLower(site.Fingerprint)
				}
				for _, site := range status.Sites {
					kind := siteMoving
					switch {
					case site.State == "served" || site.State == "installed":
						kind = siteMoved
					case move.RolledBack:
						kind = siteRolledBack
					}
					// A later move of the same certificate says more than one that was taken back.
					if fingerprint := taken[site.Key]; fingerprint != "" && (kind != siteRolledBack || out[fingerprint][site.Key].Kind == "") {
						if out[fingerprint] == nil {
							out[fingerprint] = map[string]api.MoveSite{}
						}
						out[fingerprint][site.Key] = api.MoveSite{Key: site.Key, Kind: kind, Name: site.Name, Place: site.Place, Fingerprint: fingerprint}
					}
				}
			}
		}
	}
	return out, nil
}

// place joins a forest's certificates with the sites that the free product
// knows for them. A certificate in no inventory, or with no site, is unplaced:
// nobody knows where it is used.
func (s *Service) place(ctx context.Context, moves Moves, tenantID, forestID, caConfig string) ([]found, error) {
	ledger, err := s.ledger(ctx, tenantID, forestID, caConfig)
	if err != nil || len(ledger) == 0 {
		return nil, err
	}
	held, err := s.inventoryOf(ctx, tenantID, forestID, ledger)
	if err != nil {
		return nil, err
	}
	sites := map[string][]api.MoveSite{}
	var issuers []string
	for _, i := range held {
		if !slices.Contains(issuers, i.Issuer) {
			issuers = append(issuers, i.Issuer)
		}
	}
	sort.Strings(issuers)
	for _, issuer := range issuers {
		list, err := moves.MoveSitesOfIssuer(ctx, tenantID, issuer)
		if err != nil {
			return nil, err
		}
		for _, site := range list {
			sites[strings.ToLower(site.Fingerprint)] = append(sites[strings.ToLower(site.Fingerprint)], site)
		}
	}
	moved, err := s.movedSites(ctx, moves, tenantID)
	if err != nil {
		return nil, err
	}
	out := make([]found, 0, len(ledger))
	for _, r := range ledger {
		f := found{ledgerRow: r, inventory: held[keyOf(r.Serial, caName(r.CAConfig))]}
		if f.Fingerprint != "" {
			fp := strings.ToLower(f.Fingerprint)
			f.Sites = sites[fp]
			// Replace only the location the move covered. A returned
			// installation takes precedence over its rollback record.
			for key, site := range moved[fp] {
				i := slices.IndexFunc(f.Sites, func(s api.MoveSite) bool { return s.Key == key })
				switch {
				case i < 0:
					f.Sites = append(f.Sites, site)
				case site.Kind != siteRolledBack:
					f.Sites[i] = site
				}
			}
			if len(moved[fp]) > 0 {
				sort.Slice(f.Sites, func(i, j int) bool { return f.Sites[i].Key < f.Sites[j].Key })
			}
		}
		out = append(out, f)
	}
	return out, nil
}

// placed are the sites where the certificate is actually known to be installed.
func (f found) placed() []api.MoveSite {
	var out []api.MoveSite
	for _, site := range f.Sites {
		if site.Kind != "cannot_move" || site.Address != "" {
			out = append(out, site)
		}
	}
	return out
}

// gone requires the replacement at every known installation.
func (f found) gone() bool {
	places := f.placed()
	return len(places) > 0 && !slices.ContainsFunc(places, func(site api.MoveSite) bool { return site.Kind != siteMoved })
}

// Certificate is one certificate of a forest.
type Certificate struct {
	Domain     string    `json:"domain"`
	Authority  string    `json:"ca_config"`
	RequestID  int       `json:"request_id"`
	Serial     string    `json:"serial"`
	Template   string    `json:"template"`
	Requester  string    `json:"enrolled_by"`
	CommonName string    `json:"common_name"`
	NotAfter   time.Time `json:"not_after"`
	Places     []string  `json:"places"`
	// Inventoried says whether this installation has the certificate itself.
	Inventoried bool `json:"inventoried"`
}

// accountDomain is the domain part of DOMAIN\account, or "".
func accountDomain(account string) string {
	if d, _, ok := strings.Cut(account, `\`); ok {
		return d
	}
	return ""
}

// Certificates is one page of a forest's certificates.
func (s *Service) Certificates(ctx context.Context, moves Moves, tenantID, forestID string, limit int, cursor string) (Page[Certificate], error) {
	f, err := s.Forest(ctx, tenantID, forestID)
	if err != nil {
		return Page[Certificate]{}, err
	}
	all, err := s.place(ctx, moves, tenantID, forestID, "")
	if err != nil {
		return Page[Certificate]{}, err
	}
	start := 0
	if cursor != "" {
		if start, err = strconv.Atoi(cursor); err != nil || start < 0 || start > len(all) {
			return Page[Certificate]{}, invalid("The cursor is not one of this list.")
		}
	}
	out := Page[Certificate]{Items: []Certificate{}}
	for i := start; i < len(all) && len(out.Items) < limit; i++ {
		c := all[i]
		places := []string{}
		for _, site := range c.placed() {
			switch site.Kind {
			case siteMoved:
				places = append(places, site.Place+" (moved to the new issuer)")
			case siteRolledBack:
				places = append(places, site.Place+" (taken back)")
			default:
				places = append(places, site.Place)
			}
		}
		domain := accountDomain(c.Requester)
		if domain == "" {
			domain = f.DNSName
		}
		out.Items = append(out.Items, Certificate{Domain: domain, Authority: c.CAConfig, RequestID: c.RequestID, Serial: c.Serial,
			Template: c.Template, Requester: c.Requester, CommonName: c.CommonName, NotAfter: c.NotAfter, Places: places,
			Inventoried: c.Fingerprint != ""})
	}
	if next := start + len(out.Items); next < len(all) {
		out.Next = itoa(next)
	}
	return out, nil
}

// Page is a list answer.
type Page[T any] struct {
	Items []T    `json:"items"`
	Next  string `json:"next_cursor,omitempty"`
}

// Template is what the free discovery recorded of a template that an authority publishes.
type Template struct {
	Name        string     `json:"name"`
	DisplayName string     `json:"display_name,omitempty"`
	Enrollers   []string   `json:"may_enroll"`
	Live        int        `json:"certificates"`
	ObservedAt  *time.Time `json:"observed_at,omitempty"`
}

// Trust is one trust of a forest.
type Trust struct {
	Partner   string `json:"partner"`
	Direction string `json:"direction"`
	Kind      string `json:"kind"`
	// Forest is the registered forest of that name, if there is one.
	Forest string `json:"forest,omitempty"`
}

// Count is a name with a number.
type Count struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// Dependency is what depends on one authority of a forest.
type Dependency struct {
	Authority    string     `json:"ca_config"`
	Certificates int        `json:"certificates"`
	Placed       int        `json:"at_known_sites"`
	Unplaced     int        `json:"unplaced"`
	Moved        int        `json:"moved"`
	Templates    []Template `json:"templates"`
	Accounts     []Count    `json:"enrolled_by"`
	Applications []Count    `json:"applications"`
	Hosts        []string   `json:"sites"`
	// IfEnded says in sentences what would break if the authority ended today.
	IfEnded []string `json:"if_ended_today"`
}

// Dependencies is what depends on what in one forest.
type Dependencies struct {
	Forest      string       `json:"forest"`
	Reach       Reach        `json:"reach"`
	Authorities []Dependency `json:"authorities"`
	Trusts      []Trust      `json:"trusts"`
	TrustsAt    *time.Time   `json:"trusts_read_at,omitempty"`
	TrustError  string       `json:"trust_error,omitempty"`
}

func (s *Service) trusts(ctx context.Context, tenantID, forestID string) ([]Trust, error) {
	forests, err := s.Forests(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	out := []Trust{}
	err = s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT partner, direction, kind FROM adcs_forest_trusts WHERE tenant_id = $1 AND forest_id = $2 ORDER BY partner`, tenantID, forestID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t Trust
			if err := rows.Scan(&t.Partner, &t.Direction, &t.Kind); err != nil {
				return err
			}
			for _, f := range forests {
				if strings.EqualFold(f.DNSName, t.Partner) {
					t.Forest = f.Name
				}
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, err
}

// The generic posture listing is capped tenant-wide. Read this source in
// full so a second matching CA cannot hide past the end of a page.
type publication struct {
	name, host string
	raw        json.RawMessage
	current    bool
}

type publications []publication

func publicationsFor(ctx context.Context, tx pgx.Tx, tenantID string, f Forest, now time.Time) (publications, error) {
	// A failed or incomplete scan leaves the old posture visible. Only a
	// successful read by the bound relay under the current source counts.
	// Domain is a display label, sometimes "unattributed", not a DNS name.
	rows, err := tx.Query(ctx, `WITH latest AS (
		SELECT tenant_id,source_id,execution,required_agent_id,executed_by_agent_id,
			status,rejected,failed,blocked,error,created_at,started_at,completed_at
		FROM discovery_runs
		WHERE tenant_id=$1 AND source_id=$2::text::uuid AND NOT dry_run
		ORDER BY created_at DESC,id DESC LIMIT 1 FOR SHARE
	)
	SELECT p.service,p.dns_name,p.observed_service,
		p.observed_by=a.name AND p.observed_at BETWEEN r.started_at AND r.completed_at
	FROM adcs_enrollment_service_posture p
	JOIN discovery_sources s ON s.tenant_id=$1 AND s.id=$2::text::uuid
	JOIN agents a ON a.tenant_id=$1 AND a.id=$3
	JOIN latest r ON r.tenant_id=$1 AND r.source_id=s.id
	WHERE p.tenant_id=$1 AND p.source_id=$2
		AND s.deleted_at IS NULL AND s.kind='adcs'
		AND r.execution='relay' AND r.required_agent_id=a.id AND r.executed_by_agent_id=a.id
		AND r.status='succeeded' AND r.rejected=0 AND r.failed=0 AND r.blocked=0 AND r.error=''
		AND r.created_at >= greatest(s.updated_at,$4::timestamptz,$5::timestamptz)
		AND r.started_at>=r.created_at AND r.completed_at<=$6
	ORDER BY p.domain,p.service LIMIT $7 FOR SHARE OF p`, tenantID, f.SourceID, f.RelayID, f.CreatedAt, now.Add(-readFresh), now, adcsdiscovery.MaxEnrollmentServices+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out publications
	for rows.Next() {
		var row publication
		if err := rows.Scan(&row.name, &row.host, &row.raw, &row.current); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// published requires one matching CA and explicit evidence of its complete
// template list. Old observations with an omitted list cannot establish zero.
func (p publications) published(config, forestDNS string) ([]string, bool) {
	host, name, ok := relay.SplitCAConfig(config)
	if !ok || len(p) > adcsdiscovery.MaxEnrollmentServices {
		return nil, false
	}
	if !strings.Contains(host, ".") {
		host += "." + forestDNS
	}
	var names []string
	for _, row := range p {
		if !strings.EqualFold(row.name, name) {
			continue
		}
		var seen adcsdiscovery.EnrollmentService
		if names != nil || !row.current || !strings.EqualFold(row.host, host) ||
			json.Unmarshal(row.raw, &seen) != nil || !strings.EqualFold(seen.Name, name) ||
			!strings.EqualFold(seen.DNSName, host) || seen.Templates == nil {
			return nil, false
		}
		names = seen.Templates
	}
	return names, names != nil
}

// matches says whether a certificate's template column names this template:
// certutil prints the name of an old template and the object identifier of a
// newer one, sometimes followed by its name.
func templateMatches(column string, t adcsdiscovery.Template) bool {
	for _, word := range strings.Fields(column) {
		if t.OID != "" && word == t.OID {
			return true
		}
	}
	return strings.EqualFold(column, t.Name) || (t.DisplayName != "" && strings.EqualFold(column, t.DisplayName))
}

func counts(m map[string]int) []Count {
	out := make([]Count, 0, len(m))
	for name, n := range m {
		out = append(out, Count{Name: name, Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// Dependencies says for each authority of the forest what depends on it.
// Applications come from the owners of the certificates, so they are named only
// for a reader of owners.
func (s *Service) Dependencies(ctx context.Context, moves Moves, tenantID, forestID string, readOwners bool) (Dependencies, error) {
	f, err := s.Forest(ctx, tenantID, forestID)
	if err != nil {
		return Dependencies{}, err
	}
	out := Dependencies{Forest: f.Name, TrustsAt: f.TrustsAt, TrustError: f.TrustError, Authorities: []Dependency{}}
	if out.Reach, err = s.reachOf(ctx, tenantID, f); err != nil {
		return out, err
	}
	if out.Trusts, err = s.trusts(ctx, tenantID, forestID); err != nil {
		return out, err
	}
	var seen publications
	var templates []store.ADCSTemplatePosture
	err = s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		seen, err = publicationsFor(ctx, tx, tenantID, f, s.now())
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT template,display_name,observed_template,observed_at
			FROM adcs_template_posture WHERE tenant_id=$1 AND source_id=$2
			ORDER BY template LIMIT $3`, tenantID, f.SourceID, adcsdiscovery.MaxTemplates)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var row store.ADCSTemplatePosture
			if err := rows.Scan(&row.Template, &row.DisplayName, &row.ObservedTemplate, &row.ObservedAt); err != nil {
				return err
			}
			templates = append(templates, row)
		}
		return rows.Err()
	})
	if err != nil {
		return out, err
	}
	applications := map[string]string{}
	if readOwners {
		owners, err := s.Store.ListOwners(ctx, tenantID)
		if err != nil {
			return out, err
		}
		for _, o := range owners {
			applications[o.ID] = o.ApplicationID
		}
	}
	for _, config := range f.CAConfigs {
		certs, err := s.place(ctx, moves, tenantID, forestID, config)
		if err != nil {
			return out, err
		}
		d := Dependency{Authority: config, Certificates: len(certs), Templates: []Template{}, Hosts: []string{}, IfEnded: []string{}}
		accounts, apps := map[string]int{}, map[string]int{}
		for _, c := range certs {
			if c.gone() {
				d.Moved++
			} else if places := c.placed(); len(places) > 0 {
				d.Placed++
				for _, p := range places {
					if p.Kind == siteMoved {
						continue
					}
					if !slices.Contains(d.Hosts, p.Name+" at "+p.Place) {
						d.Hosts = append(d.Hosts, p.Name+" at "+p.Place)
					}
				}
			}
			if c.Requester != "" {
				accounts[c.Requester]++
			}
			if app := applications[c.OwnerID]; app != "" {
				apps[app]++
			}
		}
		d.Unplaced = d.Certificates - d.Placed - d.Moved
		d.Accounts, d.Applications = counts(accounts), counts(apps)
		published, observed := seen.published(config, f.DNSName)
		for _, name := range published {
			t := Template{Name: name, Enrollers: []string{}}
			for _, row := range templates {
				var observedTemplate adcsdiscovery.Template
				if row.Template != name || json.Unmarshal(row.ObservedTemplate, &observedTemplate) != nil {
					continue
				}
				at := row.ObservedAt
				t.DisplayName, t.ObservedAt = row.DisplayName, &at
				t.Enrollers = nonNil(observedTemplate.EnrollmentPrincipals)
				for _, c := range certs {
					if templateMatches(c.Template, observedTemplate) {
						t.Live++
					}
				}
			}
			d.Templates = append(d.Templates, t)
		}
		d.IfEnded = ifEnded(d, observed, f, out.Trusts)
		out.Authorities = append(out.Authorities, d)
	}
	return out, nil
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return itoa(n) + " " + many
}

func ifEnded(d Dependency, observed bool, f Forest, trusts []Trust) []string {
	name := caName(d.Authority)
	var out []string
	if d.Certificates == 0 {
		out = append(out, "No unexpired certificate of "+name+" was read.")
	}
	if d.Placed > 0 {
		out = append(out, plural(d.Placed, "certificate that is", "certificates that are")+" installed at known sites would stop being accepted once "+name+" is no longer trusted or its revocation list expires.")
	}
	if d.Unplaced > 0 {
		out = append(out, plural(d.Unplaced, "certificate of "+name+" was", "certificates of "+name+" were")+" not found at any site. Nobody knows what would break. Scan the hosts and check for duplicate issuer names and serials. An ambiguous match cannot identify a site.")
	}
	if d.Moved > 0 {
		out = append(out, plural(d.Moved, "certificate was", "certificates were")+" moved already: their sites serve the new issuer and are not affected.")
	}
	switch {
	case !observed:
		out = append(out, "Discovery needs a current, complete template list for "+d.Authority+". Check the CA host and relay, then run the forest's AD CS source.")
	case len(d.Templates) > 0:
		out = append(out, plural(len(d.Templates), "template", "templates")+" would stop enrolling: an account or computer that enrolls through "+name+" gets no new certificate.")
	}
	foreign := 0
	own := strings.ToUpper(strings.Split(f.DNSName, ".")[0])
	for _, a := range d.Accounts {
		if dom := accountDomain(a.Name); dom != "" && !strings.EqualFold(dom, own) && !strings.EqualFold(dom, "NT AUTHORITY") {
			foreign += a.Count
		}
	}
	if foreign > 0 && len(trusts) > 0 {
		out = append(out, plural(foreign, "certificate was", "certificates were")+" enrolled by accounts of another domain, so users or computers that come in through a trust depend on "+name+".")
	}
	return out
}
