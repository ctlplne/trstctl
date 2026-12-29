// SPDX-License-Identifier: BUSL-1.1

package approvalauthority

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// Request is one signing request, in the form the approval-token command reads.
type Request struct {
	KeyHandle string `json:"key_handle"`
	Purpose   int32  `json:"purpose"`
	Hash      string `json:"hash"`
	Padding   string `json:"padding"`
	DigestB64 string `json:"digest_b64"`
	// MessageB64 is the content the digest was taken over: a certificate or
	// revocation list body, a status answer, a token, or the request to end a key.
	MessageB64 string `json:"message_b64,omitempty"`
	// MessageOmitted says why message_b64 is absent: "too_large" or "unavailable".
	MessageOmitted string `json:"message_omitted,omitempty"`
	// TenantID, Principal and OperationID are what the control plane asserts. The
	// authority records them and decides nothing by them.
	TenantID    string `json:"tenant_id,omitempty"`
	Principal   string `json:"principal,omitempty"`
	OperationID string `json:"operation_id,omitempty"`
}

// MessageLimit bounds the content a request may show.
const MessageLimit = 4 << 20

// NewRequest describes intent to an approval authority.
func NewRequest(intent crypto.SignIntent) Request {
	request := Request{
		KeyHandle: intent.KeyHandle, Purpose: intent.Purpose, Hash: string(intent.Hash), Padding: string(intent.Padding),
		DigestB64: base64.StdEncoding.EncodeToString(intent.Digest),
		TenantID:  intent.Approval.TenantID, Principal: intent.Approval.Principal, OperationID: intent.Approval.OperationID,
	}
	switch {
	case len(intent.Message) == 0:
		request.MessageOmitted = "unavailable"
	case len(intent.Message) > MessageLimit:
		request.MessageOmitted = "too_large"
	default:
		request.MessageB64 = base64.StdEncoding.EncodeToString(intent.Message)
	}
	return request
}

func (r Request) intent() (crypto.SignIntent, error) {
	digest, err := base64.StdEncoding.DecodeString(r.DigestB64)
	if err != nil || len(digest) == 0 || r.KeyHandle == "" {
		return crypto.SignIntent{}, errors.New("the request names no key or no digest")
	}
	message, err := base64.StdEncoding.DecodeString(r.MessageB64)
	if err != nil {
		return crypto.SignIntent{}, errors.New("the request's content is not base64")
	}
	return crypto.SignIntent{
		KeyHandle: r.KeyHandle, Purpose: r.Purpose, Hash: crypto.Hash(r.Hash), Padding: crypto.RSAPadding(r.Padding),
		Digest: digest, Message: message,
	}, nil
}

// Answer is the authority's decision. Token is the signer's authorization for
// exactly the digest asked about, and is set only when Approved.
type Answer struct {
	Approved bool   `json:"approved"`
	Token    []byte `json:"token,omitempty"`
	Reason   string `json:"reason,omitempty"`
	// Request names a request that is held for a person.
	Request string `json:"request,omitempty"`
}

// Status is what the authority says about itself.
type Status struct {
	Mode       string `json:"mode"`
	ReviewedBy string `json:"reviewed_by,omitempty"`
	RulesError string `json:"rules_error,omitempty"`
	LogError   string `json:"log_error,omitempty"`
	Log        Head   `json:"log"`
	Held       int    `json:"held"`
}

// The names of the files and folders in an authority's directory.
const (
	RulesFile  = "rules.yaml"
	SecretFile = "secret/sign-auth.bin"
	StateDir   = "state"
	heldDir    = "held"
	grantedDir = "granted"

	firstStartRule = "first start"
	// grantLifetime is how long a person's approval of a held request lasts.
	grantLifetime = time.Hour
	// repeatWindow is how long a signature that was approved passes again, for a
	// caller that did not get or lost the answer. It also bounds what is kept in
	// memory.
	repeatWindow = 24 * time.Hour
	heldLimit    = 200
)

// Held is a request that waits for a person.
type Held struct {
	ID      string    `json:"id"`
	Kind    string    `json:"kind"`
	Key     string    `json:"key"`
	Facts   []string  `json:"facts"`
	First   time.Time `json:"first_asked"`
	Last    time.Time `json:"last_asked"`
	AskedBy string    `json:"asserted_principal,omitempty"`
}

type grant struct {
	Person string    `json:"person"`
	Until  time.Time `json:"until"`
}

// Options configures an Authority.
type Options struct {
	// Dir holds rules.yaml and the state directory.
	Dir string
	// RulesPath replaces <Dir>/rules.yaml, for a rule file mounted elsewhere.
	RulesPath string
	// Authorizer mints the signer's tokens from the authorization secret.
	Authorizer *crypto.SignAuthorizer
	// Mirror, when set, receives a copy of every log line.
	Mirror io.Writer
	Now    func() time.Time
}

// Authority decides signing requests.
type Authority struct {
	dir        string
	authorizer *crypto.SignAuthorizer
	log        *decisionLog
	now        func() time.Time

	mu         sync.Mutex
	rulesPath  string
	rules      Rules
	rulesError error
	rulesSeen  string
	// recent holds, per rule, when it approved within the last hour.
	recent map[string][]time.Time
	// approved holds when each signature of the last day was approved, so a
	// repeated question gets the same answer and is counted once. swept is when
	// the older ones were last dropped.
	approved map[string]time.Time
	swept    time.Time
	// started holds the keys whose own CA certificate the first start approved.
	started map[string]bool
}

// Open reads the rules, verifies the log and returns an Authority.
func Open(options Options) (*Authority, error) {
	a := &Authority{
		dir: options.Dir, authorizer: options.Authorizer, now: options.Now,
		recent: map[string][]time.Time{}, approved: map[string]time.Time{}, started: map[string]bool{},
	}
	if a.rulesPath = options.RulesPath; a.rulesPath == "" {
		a.rulesPath = filepath.Join(a.dir, RulesFile)
	}
	if a.now == nil {
		a.now = time.Now
	}
	if a.authorizer == nil {
		return nil, errors.New("the authorization secret is missing")
	}
	a.reload()
	if a.rulesError != nil {
		return nil, a.rulesError
	}
	state := filepath.Join(a.dir, StateDir)
	for _, sub := range []string{heldDir, grantedDir} {
		if err := os.MkdirAll(filepath.Join(state, sub), 0o700); err != nil {
			return nil, err
		}
	}
	// A fresh state folder, as on a new volume, gets its own log key.
	if files, err := segments(state); err != nil {
		return nil, err
	} else if len(files) == 0 {
		if err := createLogKey(state); err != nil {
			return nil, err
		}
	}
	var err error
	if a.log, err = openLog(state, options.Mirror, a.remember); err != nil {
		return nil, err
	}
	return a, nil
}

// Close releases the log.
func (a *Authority) Close() error { return a.log.close() }

func (a *Authority) remember(entry Entry) {
	if entry.Decision != DecisionApproved {
		return
	}
	if !a.alreadyApproved(entry.Digest) && a.now().Sub(entry.Time) < repeatWindow {
		a.approved[entry.Digest] = entry.Time
	}
	if a.now().Sub(a.swept) > time.Hour {
		a.swept = a.now()
		maps.DeleteFunc(a.approved, func(_ string, at time.Time) bool { return a.swept.Sub(at) >= repeatWindow })
	}
	if entry.Rule == firstStartRule {
		a.started[entry.Key] = true
	}
	if entry.Rule != "" && a.now().Sub(entry.Time) < time.Hour {
		a.recent[entry.Rule] = append(a.recent[entry.Rule], entry.Time)
	}
}

// alreadyApproved reports whether this signature was approved within the last
// day. The caller holds a.mu.
func (a *Authority) alreadyApproved(digest string) bool {
	at, found := a.approved[digest]
	return found && a.now().Sub(at) < repeatWindow
}

// reload reads the rule file when it changed. A file that does not read leaves
// the rules that were in force, and Status says what is wrong.
func (a *Authority) reload() {
	data, err := os.ReadFile(a.rulesPath) // #nosec G304 -- the authority's own directory (CWE-22)
	if err != nil {
		a.rulesError = fmt.Errorf("the rule file: %w", err)
		return
	}
	if seen := crypto.SHA256Hex(data); seen != a.rulesSeen {
		a.rulesSeen = seen
		rules, err := ParseRules(data)
		if a.rulesError = err; err == nil {
			a.rules = rules
		}
	}
}

// Status reports the authority's state.
func (a *Authority) Status() Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.reload()
	status := Status{Mode: a.rules.Mode, ReviewedBy: a.rules.ReviewedBy}
	if a.rulesError != nil {
		status.RulesError = a.rulesError.Error()
	}
	head, err := a.log.status()
	status.Log = head
	if err != nil {
		status.LogError = err.Error()
	}
	held, _ := ListHeld(a.dir)
	status.Held = len(held)
	return status
}

// Decide answers one request. The decision is on disk before the answer leaves.
// An error means the authority could not decide or record, not that it refused.
func (a *Authority) Decide(request Request) (Answer, error) {
	entry := Entry{
		Time: a.now().UTC(), Key: request.KeyHandle,
		// Cut here too: a held request keeps who asked.
		Tenant: cut(request.TenantID, maxStated), Principal: cut(request.Principal, maxStated), Operation: cut(request.OperationID, maxStated),
	}
	intent, err := request.intent()
	var content crypto.SignContent
	if err == nil {
		entry.Digest = crypto.SHA256Hex([]byte(fmt.Sprintf("%q %d %q %q %x", intent.KeyHandle, intent.Purpose, intent.Hash, intent.Padding, intent.Digest)))
		content, err = crypto.ReadSignContent(intent, entry.Time)
	}
	a.mu.Lock()
	a.reload()
	watching := a.rules.Mode == ModeWatch
	switch {
	case err != nil:
		entry.Decision, entry.Reason = DecisionRefused, strings.TrimPrefix(err.Error(), "crypto: ")
		if request.MessageOmitted != "" {
			entry.Reason += " (the control plane left it out: " + request.MessageOmitted + ")"
		}
	default:
		describe(&entry, content)
		a.judge(&entry, content)
	}
	if watching && entry.Decision != DecisionApproved {
		entry.Decision = DecisionWouldRefuse
	}
	if entry.Decision == DecisionApproved {
		a.remember(entry)
	}
	a.mu.Unlock()

	if err := a.log.append(entry); err != nil {
		return Answer{}, err
	}
	answer := Answer{Reason: entry.Reason, Request: entry.Request}
	if entry.Decision != DecisionApproved && entry.Decision != DecisionWouldRefuse {
		return answer, nil
	}
	if intent.Digest == nil {
		return answer, nil
	}
	if answer.Token, err = a.authorizer.Authorize(intent); err != nil {
		return Answer{}, err
	}
	answer.Approved = true
	return answer, nil
}

func describe(entry *Entry, content crypto.SignContent) {
	entry.Kind, entry.Key, entry.Subject = string(content.Kind), content.Key, content.Subject
	for _, names := range [][]string{content.DNSNames, content.IPs, content.URIs, content.Emails, content.Principals} {
		entry.Names = append(entry.Names, names...)
	}
}

// judge sets the entry's decision. The caller holds a.mu.
func (a *Authority) judge(entry *Entry, content crypto.SignContent) {
	repeated := a.alreadyApproved(entry.Digest)
	if content.Kind == crypto.SignedCACertificate || content.Kind == crypto.SignedKeyDestruction {
		a.judgeByPerson(entry, content, repeated)
		return
	}
	var reasons []string
	for _, rule := range a.rules.Rules {
		if crypto.SignedKind(rule.Allow) != content.Kind {
			continue
		}
		reason := rule.check(content)
		if reason == "" && !repeated && rule.PerHour > 0 && a.countLastHour(rule.Name) >= rule.PerHour {
			reason = fmt.Sprintf("it has already approved %d in the last hour, its limit", rule.PerHour)
		}
		if reason == "" {
			entry.Decision, entry.Rule = DecisionApproved, rule.Name
			if repeated {
				entry.Rule, entry.Reason = "", "asked again; counted once"
			}
			return
		}
		reasons = append(reasons, fmt.Sprintf("rule %q: %s", rule.Name, reason))
	}
	entry.Decision = DecisionRefused
	if len(reasons) == 0 {
		entry.Reason = fmt.Sprintf("no rule allows a %s with key %s", content.Kind, content.Key)
		return
	}
	entry.Reason = strings.Join(reasons, "; ")
}

func (a *Authority) countLastHour(rule string) int {
	cutoff := a.now().Add(-time.Hour)
	times := a.recent[rule]
	first := 0
	for first < len(times) && times[first].Before(cutoff) {
		first++
	}
	a.recent[rule] = times[first:]
	return len(a.recent[rule])
}

// judgeByPerson handles what no rule may allow: a CA certificate and the end of
// a key.
func (a *Authority) judgeByPerson(entry *Entry, content crypto.SignContent, repeated bool) {
	if repeated {
		entry.Decision, entry.Reason = DecisionApproved, "asked again; already approved"
		return
	}
	first := a.rules.FirstStart
	if content.Kind == crypto.SignedCACertificate && content.SelfSigned && a.now().Before(first.Until) &&
		matches(first.Keys, content.Key) && !a.started[content.Key] {
		entry.Decision, entry.Rule = DecisionApproved, firstStartRule
		return
	}
	id := crypto.SHA256Hex([]byte(string(content.Kind) + "\n" + content.Key + "\n" + strings.Join(content.Facts, "\n")))[:16]
	entry.Request = id
	state := filepath.Join(a.dir, StateDir)
	var given grant
	grantPath := filepath.Join(state, grantedDir, id+".json")
	if a.rules.Mode == ModeEnforce && readJSON(grantPath, &given) == nil && a.now().Before(given.Until) {
		// One approval is one signature.
		if err := os.Remove(grantPath); err == nil {
			_ = os.Remove(filepath.Join(state, heldDir, id+".json"))
			entry.Decision, entry.Person = DecisionApproved, given.Person
			return
		}
	}
	entry.Decision = DecisionHeld
	entry.Reason = fmt.Sprintf("a %s needs a person: run \"trstctl-authority approve %s\" on the approval authority's host, then try again",
		strings.ReplaceAll(string(content.Kind), "_", " "), id)
	if a.rules.Mode != ModeEnforce {
		return
	}
	held := Held{ID: id, Kind: string(content.Kind), Key: content.Key, Facts: content.Facts, First: entry.Time, AskedBy: entry.Principal}
	path := filepath.Join(state, heldDir, id+".json")
	var known Held
	if readJSON(path, &known) == nil {
		held.First = known.First
	} else if waiting, err := ListHeld(a.dir); err == nil && len(waiting) >= heldLimit {
		_ = os.Remove(filepath.Join(state, heldDir, waiting[0].ID+".json"))
	}
	held.Last = entry.Time
	if err := writeJSON(path, held); err != nil {
		entry.Reason += " (the request could not be kept: " + err.Error() + ")"
	}
}

// ListHeld returns the requests that wait for a person, oldest first.
func ListHeld(dir string) ([]Held, error) {
	paths, err := filepath.Glob(filepath.Join(dir, StateDir, heldDir, "*.json"))
	if err != nil {
		return nil, err
	}
	var out []Held
	for _, path := range paths {
		var held Held
		if err := readJSON(path, &held); err == nil {
			out = append(out, held)
		}
	}
	slices.SortFunc(out, func(a, b Held) int { return a.Last.Compare(b.Last) })
	return out, nil
}

// Approve records a person's word for one held request.
func Approve(dir, id, person string, now time.Time) (Held, error) {
	var held Held
	if id == "" || strings.ContainsAny(id, `/\.`) || readJSON(filepath.Join(dir, StateDir, heldDir, id+".json"), &held) != nil {
		return held, fmt.Errorf("no request %q is waiting; \"trstctl-authority pending\" lists them", id)
	}
	if strings.TrimSpace(person) == "" {
		return held, errors.New("say who approves")
	}
	return held, writeJSON(filepath.Join(dir, StateDir, grantedDir, id+".json"), grant{Person: person, Until: now.Add(grantLifetime).UTC()})
}

func readJSON(path string, out any) error {
	data, err := os.ReadFile(path) // #nosec G304 -- the authority's own state directory (CWE-22)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, out)
}

func writeJSON(path string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	temporary := path + ".tmp"
	if err := os.WriteFile(temporary, data, 0o600); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}
