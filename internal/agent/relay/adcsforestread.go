// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	"trstctl.com/trstctl/internal/adcsdb"
	"trstctl.com/trstctl/internal/crypto/ldapbind"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/discovery/adcs"
)

// The read of one Active Directory forest for a migration across forests: the
// trusts of its root domain, and the unexpired certificates that each of its
// authorities has issued, with the template and the account that asked. The
// control plane queues it only where the installation may use that feature, and
// only to the relay that serves the forest.
//
// It reads. The directory is searched and certutil views; nothing is written in
// either.

// KindADCSForestRead is one page of a forest read.
const KindADCSForestRead = "adcs.forest_read"

// ADCSForestPageRows is how many certificates one report carries. A report is
// bounded, so a large authority is read in pages.
const ADCSForestPageRows = 1500

const (
	maxADCSForestAuthorities = 32
	maxADCSForestTrusts      = 200
	forestCertColumns        = "RequestID,Request.Disposition,SerialNumber,NotAfter,CommonName,CertificateTemplate,Request.RequesterName"
)

// ADCSForestReadIntent is the same page the store checks at each handoff.
type ADCSForestReadIntent = adcs.ForestReadIntent

// ADCSForestCertificate is one unexpired certificate an authority issued.
type ADCSForestCertificate struct {
	CAConfig   string    `json:"ca_config"`
	RequestID  int       `json:"request_id"`
	Serial     string    `json:"serial"`
	Template   string    `json:"template,omitempty"`
	Requester  string    `json:"requester,omitempty"`
	CommonName string    `json:"common_name,omitempty"`
	NotAfter   time.Time `json:"not_after"`
}

// ADCSForestTrust is one trustedDomain object of the forest's root domain.
type ADCSForestTrust struct {
	Partner   string `json:"partner"`
	Direction string `json:"direction"`
	Kind      string `json:"kind"`
}

// ADCSForestReport is one page. Error says in words why nothing more can be
// read; a page with an error carries no certificates.
type ADCSForestReport struct {
	ReadID       string                  `json:"read_id"`
	Page         int                     `json:"page"`
	Trusts       []ADCSForestTrust       `json:"trusts,omitempty"`
	TrustsRead   bool                    `json:"trusts_read"`
	TrustError   string                  `json:"trust_error,omitempty"`
	Certificates []ADCSForestCertificate `json:"certificates,omitempty"`
	Rejected     int                     `json:"rejected,omitempty"`
	Done         bool                    `json:"done"`
	CAIndex      int                     `json:"ca_index"`
	AfterID      int                     `json:"after_request_id"`
	Error        string                  `json:"error,omitempty"`
}

// ValidateADCSForestIntent checks what the relay is about to be asked.
func ValidateADCSForestIntent(i ADCSForestReadIntent) error {
	if i.ReadID == "" || i.ForestID == "" || i.RequiredAgentID == "" || len(i.CAConfigs) == 0 || len(i.CAConfigs) > maxADCSForestAuthorities ||
		i.Page < 0 || i.CAIndex < 0 || i.CAIndex >= len(i.CAConfigs) || i.AfterRequestID < 0 {
		return errors.New("relay: not a forest read")
	}
	for _, config := range i.CAConfigs {
		if !ValidCAConfig(config) {
			return errors.New("relay: a forest read names something that is not a certsrv CA")
		}
	}
	return nil
}

// ValidateADCSForestReport holds a report against the queued page.
func ValidateADCSForestReport(i ADCSForestReadIntent, r ADCSForestReport) error {
	switch {
	case r.ReadID != i.ReadID || r.Page != i.Page:
		return errors.New("relay: forest report answers another read")
	case len(r.Certificates) > ADCSForestPageRows || len(r.Trusts) > maxADCSForestTrusts || r.Rejected < 0:
		return errors.New("relay: forest report exceeds its bounds")
	case r.Error != "" && (len(r.Certificates) > 0 || r.Done):
		return errors.New("relay: a failed forest page carries no certificates and ends nothing")
	case len(r.Error) > maxADCSPendingField || len(r.TrustError) > maxADCSPendingField:
		return errors.New("relay: forest report's reason is too long")
	case r.Error == "" && !r.Done && (r.CAIndex < i.CAIndex || r.CAIndex >= len(i.CAConfigs) ||
		(r.CAIndex == i.CAIndex && r.AfterID <= i.AfterRequestID)):
		return errors.New("relay: forest report does not move forward")
	}
	allowed := map[string]bool{}
	for _, config := range i.CAConfigs {
		allowed[config] = true
	}
	for _, c := range r.Certificates {
		if !allowed[c.CAConfig] || c.RequestID <= 0 || c.Serial == "" || c.NotAfter.IsZero() ||
			len(c.Serial) > maxADCSPendingField || len(c.Template) > maxADCSPendingField ||
			len(c.Requester) > maxADCSPendingField || len(c.CommonName) > maxADCSPendingField {
			return errors.New("relay: forest report holds a certificate that the read did not ask for")
		}
	}
	for _, t := range r.Trusts {
		if t.Partner == "" || len(t.Partner) > maxADCSPendingField || len(t.Direction) > 32 || len(t.Kind) > 32 {
			return errors.New("relay: forest report holds a trust that cannot be read")
		}
	}
	return nil
}

// ForestSerial is a certificate serial as the inventory writes it: lower-case
// hex without separators or leading zeros.
func ForestSerial(v string) string {
	v = strings.ToLower(strings.Map(func(r rune) rune {
		if r == ' ' || r == ':' {
			return -1
		}
		return r
	}, v))
	return strings.TrimLeft(v, "0")
}

func clipForestField(v string) string {
	v = clipPendingField(v)
	if !utf8.ValidString(v) {
		return ""
	}
	return v
}

// forestPage reads one page of one authority: first the request ids after the
// cursor, then the rows of that range.
func forestPage(ctx context.Context, certutil string, intent ADCSForestReadIntent, now time.Time) (ADCSForestReport, error) {
	out := ADCSForestReport{ReadID: intent.ReadID, Page: intent.Page, CAIndex: intent.CAIndex, AfterID: intent.AfterRequestID}
	config := intent.CAConfigs[intent.CAIndex]
	after := "RequestID>" + strconv.Itoa(intent.AfterRequestID) + ",Disposition=20"
	idRows, err := readCertutilCSV(ctx, certutil, "-config", config, "-restrict", after, "-view", "-out", "RequestID", "csv")
	if err != nil {
		return out, err
	}
	// The second query must cover exactly the selected request IDs. A
	// missing or duplicated row can make an authority look safe to retire.
	ids := make([]int, 0, len(idRows))
	for _, fields := range idRows {
		row, err := adcsdb.ParseDBRow(fields)
		if err != nil || row.RequestID <= intent.AfterRequestID {
			return out, errors.New("relay: certutil returned an unreadable or stale request ID")
		}
		ids = append(ids, row.RequestID)
	}
	sort.Ints(ids)
	for i := 1; i < len(ids); i++ {
		if ids[i-1] == ids[i] {
			return out, errors.New("relay: certutil repeated a request ID")
		}
	}
	more := len(ids) > ADCSForestPageRows
	if more {
		ids = ids[:ADCSForestPageRows]
	}
	if len(ids) > 0 {
		hi := ids[len(ids)-1]
		rows, err := readCertutilCSV(ctx, certutil, "-config", config, "-restrict",
			"RequestID>"+strconv.Itoa(intent.AfterRequestID)+",RequestID<="+strconv.Itoa(hi)+",Disposition=20",
			"-view", "-out", forestCertColumns, "csv")
		if err != nil {
			return out, err
		}
		if len(rows) != len(ids) {
			return out, errors.New("relay: the issued request set changed during the forest read")
		}
		expected := make(map[int]bool, len(ids))
		for _, id := range ids {
			expected[id] = true
		}
		for _, fields := range rows {
			row, err := adcsdb.ParseDBRow(fields)
			if err != nil || !expected[row.RequestID] {
				return out, errors.New("relay: certutil returned a request outside the selected set or repeated a row")
			}
			delete(expected, row.RequestID)
			serial := ForestSerial(row.Serial)
			if !ValidADCSSerial(serial) || row.NotAfter.IsZero() || row.Disposition != adcsdb.DispositionIssued {
				out.Rejected++
				continue
			}
			if !row.NotAfter.After(now) {
				continue
			}
			out.Certificates = append(out.Certificates, ADCSForestCertificate{CAConfig: config, RequestID: row.RequestID,
				Serial: clipForestField(serial), Template: clipForestField(row.Template), Requester: clipForestField(row.Requester),
				CommonName: clipForestField(row.Subject), NotAfter: row.NotAfter})
		}
		out.AfterID = hi
	}
	switch {
	case more:
	case intent.CAIndex+1 < len(intent.CAConfigs):
		out.CAIndex, out.AfterID = intent.CAIndex+1, 0
	default:
		out.Done = true
	}
	return out, nil
}

var trustDirections = map[string]string{"1": "incoming", "2": "outgoing", "3": "both ways"}

func trustKind(trustType, attributes string) string {
	bits, _ := strconv.Atoi(attributes)
	switch {
	case bits&0x8 != 0:
		return "forest"
	case bits&0x20 != 0:
		return "within one forest"
	case trustType == "3":
		return "kerberos realm"
	}
	return "external"
}

// readForestTrusts lists the trustedDomain objects of the forest's root domain,
// which is the configuration naming context without its first part.
func readForestTrusts(ctx context.Context, intent ADCSForestReadIntent, material Material) ([]ADCSForestTrust, error) {
	password := material[strings.TrimSpace(intent.PasswordRef)]
	if len(password) == 0 {
		return nil, errors.New("the directory password was not handed to this relay")
	}
	var caPEM []byte
	if intent.TLSCARef != "" {
		if caPEM = material[intent.TLSCARef]; len(caPEM) == 0 {
			return nil, errors.New("the directory's CA certificate was not handed to this relay")
		}
	}
	bounded, cancel := context.WithTimeout(ctx, adcsDialTimeout)
	defer cancel()
	wire, err := ldapbind.DialVerifiedDirectory(bounded, intent.URL, intent.BindDN, password, caPEM, intent.TLSServerName, egressControl(nil))
	secret.Wipe(password)
	if err != nil {
		return nil, errors.New("the directory did not accept a sign-in from this relay")
	}
	conn := ldap.NewConn(wire, true)
	conn.SetTimeout(adcsDialTimeout)
	conn.Start()
	defer func() { _ = conn.Close() }()
	_, root, found := strings.Cut(intent.ConfigurationDN, ",")
	if !found {
		return nil, errors.New("the configuration naming context names no domain")
	}
	res, err := conn.Search(ldap.NewSearchRequest("CN=System,"+root, ldap.ScopeSingleLevel, ldap.NeverDerefAliases,
		maxADCSForestTrusts, int(adcsDialTimeout.Seconds()), false, "(objectClass=trustedDomain)",
		[]string{"trustPartner", "trustDirection", "trustType", "trustAttributes"}, nil))
	if err != nil {
		return nil, errors.New("the directory did not list its trusts")
	}
	out := []ADCSForestTrust{}
	for _, entry := range res.Entries {
		partner := clipForestField(entry.GetAttributeValue("trustPartner"))
		if partner == "" {
			continue
		}
		direction := trustDirections[entry.GetAttributeValue("trustDirection")]
		if direction == "" {
			direction = "off"
		}
		out = append(out, ADCSForestTrust{Partner: partner, Direction: direction,
			Kind: trustKind(entry.GetAttributeValue("trustType"), entry.GetAttributeValue("trustAttributes"))})
	}
	return out, nil
}

func runADCSForestRead(ctx context.Context, ch Channel, job Job) bool {
	var intent ADCSForestReadIntent
	if err := decodeJobPayload(job.Payload, &intent); err != nil || ValidateADCSForestIntent(intent) != nil {
		report(ctx, ch, job, OutcomeFailed, "job payload is not a forest read")
		return false
	}
	answer := func(r ADCSForestReport) bool {
		detail, err := json.Marshal(r)
		if err != nil {
			report(ctx, ch, job, OutcomeFailed, "the forest page could not be encoded")
			return false
		}
		report(ctx, ch, job, OutcomeExecuted, string(detail))
		return r.Error == ""
	}
	failed := func(reason string) bool {
		return answer(ADCSForestReport{ReadID: intent.ReadID, Page: intent.Page, CAIndex: intent.CAIndex,
			AfterID: intent.AfterRequestID, Error: reason})
	}
	if CertutilPath == "" {
		return failed("this relay has no certutil; a forest is read by a domain-joined Windows relay")
	}
	config := intent.CAConfigs[intent.CAIndex]
	if !certutilCAEgressAllowed(ctx, config) {
		return failed("the CA host is outside this relay's egress policy")
	}
	bounded, cancel := context.WithTimeout(ctx, certutilTimeout)
	defer cancel()
	page, err := forestPage(bounded, CertutilPath, intent, time.Now().UTC())
	if err != nil {
		return failed(clipForestField("certutil could not read " + config + " from this relay"))
	}
	if intent.Page == 0 {
		trusts, err := redeemForestTrusts(ctx, ch, job, intent)
		if err != nil {
			page.TrustError = clipForestField(err.Error())
		} else {
			page.Trusts, page.TrustsRead = trusts, true
		}
	}
	return answer(page)
}

// redeemForestTrusts takes the directory password for this one attempt and
// reads the trusts with it.
func redeemForestTrusts(ctx context.Context, ch Channel, job Job, intent ADCSForestReadIntent) ([]ADCSForestTrust, error) {
	items, err := ch.RedeemJobCredential(ctx, job.JobID, job.Attempt)
	if err != nil {
		return nil, errors.New("the directory password was not granted to this attempt")
	}
	material, destroy, err := AdoptMaterial(items)
	if err != nil {
		return nil, errors.New("the directory password could not be held in locked memory")
	}
	defer destroy()
	return readForestTrusts(ctx, intent, material)
}
