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

// movedSites maps each certificate that a program's move took to where it is.
func (s *Service) movedSites(ctx context.Context, moves Moves, tenantID string) (map[string]api.MoveSite, error) {
	programs, err := s.Programs(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	out := map[string]api.MoveSite{}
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
					if fingerprint := taken[site.Key]; fingerprint != "" && (kind != siteRolledBack || out[fingerprint].Kind == "") {
						out[fingerprint] = api.MoveSite{Key: site.Key, Kind: kind, Name: site.Name, Place: site.Place, Fingerprint: fingerprint}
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
			f.Sites = sites[strings.ToLower(f.Fingerprint)]
			// Once the hosts serve a taken-back certificate again, the free list names its
			// sites; the move's own record stands in only until then.
			if site, ok := moved[strings.ToLower(f.Fingerprint)]; ok && (site.Kind != siteRolledBack || len(f.placed()) == 0) {
				f.Sites = []api.MoveSite{site}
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

// gone says whether the certificate's site serves the new issuer's certificate.
func (f found) gone() bool { return len(f.Sites) == 1 && f.Sites[0].Kind == siteMoved }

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

// posture is what the free AD CS discovery recorded for the forest's source.
type posture struct {
	services  []store.ADCSEnrollmentServicePosture
	templates []store.ADCSTemplatePosture
}

func (s *Service) postureOf(ctx context.Context, tenantID, sourceID string) (posture, error) {
	var out posture
	services, err := s.Store.ListADCSEnrollmentServicePosture(ctx, tenantID, 10000)
	if err != nil {
		return out, err
	}
	for _, service := range services {
		if service.SourceID == sourceID {
			out.services = append(out.services, service)
		}
	}
	templates, err := s.Store.ListADCSTemplatePosture(ctx, tenantID, 10000)
	if err != nil {
		return out, err
	}
	for _, t := range templates {
		if t.SourceID == sourceID {
			out.templates = append(out.templates, t)
		}
	}
	return out, nil
}

// published are the templates the authority offers, and whether discovery has
// observed the authority at all.
func (p posture) published(config string) (names []string, observed bool) {
	name := caName(config)
	for _, service := range p.services {
		if !strings.EqualFold(service.Service, name) {
			continue
		}
		var seen adcsdiscovery.EnrollmentService
		if json.Unmarshal(service.ObservedService, &seen) != nil {
			continue
		}
		return seen.Templates, true
	}
	return nil, false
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
	seen, err := s.postureOf(ctx, tenantID, f.SourceID)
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
		published, observed := seen.published(config)
		for _, name := range published {
			t := Template{Name: name, Enrollers: []string{}}
			for _, row := range seen.templates {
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
		out = append(out, "Discovery has not observed "+name+", so its templates and enrollment rights are unknown. Run the forest's AD CS source.")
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
