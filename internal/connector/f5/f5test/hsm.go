// SPDX-License-Identifier: BUSL-1.1

package f5test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
)

// HSM keys, device pairs and the few commands that keys in an HSM need. What is
// assumed about each is in ASSUMPTIONS.md. It models what F5's pages say, and
// refuses what they do not offer.

// NetworkHSM is one network HSM that any number of units are clients of.
type NetworkHSM struct {
	Vendor     string // as sys crypto fips external-hsm names it: thales, safenet or auto
	Partitions []string
	// keys maps a key ID to its label and partition.
	keys     map[string]hsmKey
	capacity int
	down     bool
}

type hsmKey struct{ label, partition string }

// NewNetworkHSM returns a network HSM with these partitions.
func NewNetworkHSM(vendor string, partitions ...string) *NetworkHSM {
	return &NetworkHSM{Vendor: vendor, Partitions: partitions, keys: map[string]hsmKey{}, capacity: 1000}
}

// Keys lists the labels of the keys that the HSM holds, sorted.
func (h *NetworkHSM) Keys() []string {
	var out []string
	for _, k := range h.keys {
		out = append(out, k.label)
	}
	sort.Strings(out)
	return out
}

// Full leaves no room for another key, and Down makes the HSM stop answering.
func (h *NetworkHSM) Full()       { h.capacity = len(h.keys) }
func (h *NetworkHSM) Down(b bool) { h.down = b }

type hsmState struct {
	model, version string
	card           map[string]string // key ID -> object name; nil without a card
	cardCapacity   int
	net            *NetworkHSM
	// rfs says that the local cache of an nShield client knows the key IDs.
	rfs map[string]bool

	peer        *Server
	name        string
	active      bool
	group       string
	autoSync    bool
	cardSynced  bool
	pending     bool
	denyBash    bool
	commands    []string
	outsideHSM  bool // a device that makes a software key although asked for more
	loseAnswer  bool // the next key create succeeds and its answer is lost
	createFails bool
	onRequest   func(method, path, body string)
	nextID      int
}

// WithModel sets what the unit says it is.
func (s *Server) WithModel(model, version string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hsm.model, s.hsm.version = model, version
}

// WithFIPSCard gives the unit an onboard card for n keys.
func (s *Server) WithFIPSCard(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hsm.card, s.hsm.cardCapacity = map[string]string{}, n
}

// WithNetworkHSM makes the unit a client of h.
func (s *Server) WithNetworkHSM(h *NetworkHSM) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hsm.net, s.hsm.rfs = h, map[string]bool{}
}

// Pair makes a and b the units of one device group, a active. cardSynced says
// that the administrator ran fips-card-sync at set-up.
func Pair(a, b *Server, group string, autoSync, cardSynced bool) {
	for i, s := range []*Server{a, b} {
		s.mu.Lock()
		s.hsm.peer = []*Server{b, a}[i]
		s.hsm.name = []string{"bigip-a.example", "bigip-b.example"}[i]
		s.hsm.group, s.hsm.autoSync, s.hsm.cardSynced, s.hsm.active = group, autoSync, cardSynced, i == 0
		s.mu.Unlock()
	}
}

// Failover swaps which unit of a pair is active.
func Failover(a, b *Server) {
	for _, s := range []*Server{a, b} {
		s.mu.Lock()
		s.hsm.active = !s.hsm.active
		s.mu.Unlock()
	}
}

// OtherChange leaves a change of someone else on the unit that was not synced.
func (s *Server) OtherChange() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hsm.pending = true
}

// DenyBash makes the account one that may not use the command line.
func (s *Server) DenyBash() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hsm.denyBash = true
}

// MakeKeysOutsideHSM makes the device create a software key when a key in an
// HSM is asked for.
func (s *Server) MakeKeysOutsideHSM() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hsm.outsideHSM = true
}

// LoseNextCreateAnswer makes the next key create succeed without an answer, and
// FailCreate makes every key create fail.
func (s *Server) LoseNextCreateAnswer() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hsm.loseAnswer = true
}

// FailCreate makes every key create fail, or work again.
func (s *Server) FailCreate(fail bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hsm.createFails = fail
}

// OnRequest runs f before each request is handled, without the lock held.
func (s *Server) OnRequest(f func(method, path, body string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hsm.onRequest = f
}

// CardKeys lists the object names of the keys in the unit's card, sorted.
func (s *Server) CardKeys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, name := range s.hsm.card {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// Commands lists what was run on the unit's command line.
func (s *Server) Commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.hsm.commands...)
}

// HasKeyObject reports whether the unit has the key object.
func (s *Server) HasKeyObject(name string) bool { return s.InstalledKey(name) }

// KeyObjects lists the names of the unit's key objects, sorted.
func (s *Server) KeyObjects() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for name := range s.keys {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func (s *Server) newKeyID() string {
	s.hsm.nextID++
	return crypto.SHA256Hex([]byte(s.srv.URL + strconv.Itoa(s.hsm.nextID)))[:32]
}

// createKey makes a key object as sys/crypto/key does with securityType, and as
// "create sys crypto key" does. The lock is held.
func (s *Server) createKey(name, securityType, keyType, size, curve, partition string) (int, string) {
	if s.keys[name] != nil {
		return http.StatusConflict, "key already exists"
	}
	if s.hsm.createFails {
		return http.StatusBadRequest, "key creation failed"
	}
	var alg crypto.Algorithm
	switch {
	case keyType == "rsa-private" && size == "2048":
		alg = crypto.RSA2048
	case keyType == "rsa-private" && size == "3072":
		alg = crypto.RSA3072
	case keyType == "rsa-private" && size == "4096":
		alg = crypto.RSA4096
	case keyType == "ec-private" && (curve == "" || curve == "prime256v1"):
		alg, curve = crypto.ECDSAP256, "prime256v1"
	case keyType == "ec-private" && curve == "secp384r1":
		alg = crypto.ECDSAP384
	case keyType == "ec-private" && curve == "secp521r1":
		alg = crypto.ECDSAP521
	default:
		return http.StatusBadRequest, "unsupported key type or size"
	}
	object := &keyObject{securityType: securityType, keyType: keyType, curve: curve}
	object.size, _ = strconv.Atoi(size)
	if s.hsm.outsideHSM {
		securityType, object.securityType = "normal", "normal"
	}
	label := strings.TrimSuffix(name, ".key")
	switch securityType {
	case "normal":
	case "fips":
		if s.hsm.card == nil {
			return http.StatusBadRequest, "no FIPS card"
		}
		if len(s.hsm.card) >= s.hsm.cardCapacity {
			return http.StatusBadRequest, "private f5km_fips_get_keys failed: -18"
		}
		object.keyID = s.newKeyID()
		s.hsm.card[object.keyID] = name
	case "nethsm":
		h := s.hsm.net
		if h == nil || h.down {
			return http.StatusBadRequest, "network HSM is not reachable"
		}
		if len(h.keys) >= h.capacity {
			return http.StatusBadRequest, "no space in the partition"
		}
		object.partition = partition
		if partition == "" {
			object.partition = "auto"
		} else if !slices.Contains(h.Partitions, partition) {
			return http.StatusBadRequest, "no such partition"
		}
		object.keyID = s.newKeyID()
		h.keys[object.keyID] = hsmKey{label: label, partition: object.partition}
		s.hsm.rfs[object.keyID] = true
	default:
		return http.StatusBadRequest, "unsupported security type"
	}
	signer, err := crypto.GenerateLockedKey(alg)
	if err != nil {
		return http.StatusInternalServerError, "key generation failed"
	}
	s.keys[name], s.deviceKeys[name] = object, signer
	s.changed()
	return http.StatusOK, ""
}

// deleteKey removes a key object; a key in the card goes with it, a key in a
// network HSM stays. The lock is held.
func (s *Server) deleteKey(name string) {
	if k := s.keys[name]; k != nil && k.securityType == "fips" && s.hsm.card != nil {
		delete(s.hsm.card, k.keyID)
	}
	delete(s.keys, name)
	s.changed()
}

// changed marks a change of configuration that the group has not seen, and
// syncs it at once with automatic sync. The lock is held.
func (s *Server) changed() {
	if s.hsm.peer == nil {
		return
	}
	s.hsm.pending = true
	if s.hsm.autoSync {
		s.syncToPeer()
	}
}

// syncToPeer carries this unit's configuration to the other one, as ConfigSync
// does. A key in the card arrives in the other card only where the cards were
// synced at set-up. The lock is held, and the peer's is taken here.
func (s *Server) syncToPeer() {
	p := s.hsm.peer
	p.mu.Lock()
	defer p.mu.Unlock()
	for name, k := range p.keys {
		if s.keys[name] == nil {
			if k.securityType == "fips" && p.hsm.card != nil {
				delete(p.hsm.card, k.keyID)
			}
			delete(p.keys, name)
			delete(p.deviceKeys, name)
		}
	}
	for name, k := range s.keys {
		copied := *k
		p.keys[name] = &copied
		if signer := s.deviceKeys[name]; signer != nil {
			p.deviceKeys[name] = signer
		}
		if k.securityType == "fips" && p.hsm.card != nil && s.hsm.cardSynced {
			p.hsm.card[k.keyID] = name
		}
	}
	p.certs = map[string]bool{}
	for name := range s.certs {
		p.certs[name] = true
		if data, ok := s.uploads[name]; ok {
			p.uploads[name] = data
		}
	}
	p.csrs = map[string]csrObject{}
	for name, c := range s.csrs {
		p.csrs[name] = c
		p.files[csrDir+name] = s.files[csrDir+name]
	}
	p.profiles = map[string][]Chain{}
	for name, chains := range s.profiles {
		p.profiles[name] = append([]Chain(nil), chains...)
	}
	s.hsm.pending, p.hsm.pending = false, false
}

var (
	tmshCreate = regexp.MustCompile(`^create sys crypto key ([A-Za-z0-9_.-]+) security-type nethsm nethsm-partition-name ([A-Za-z0-9_.-]+) key-type (rsa-private|ec-private) (key-size|curve-name) ([a-z0-9]+)$`)
	tmshList   = regexp.MustCompile(`^list sys crypto key ([A-Za-z0-9_.-]+)$`)
	tmshDrop   = regexp.MustCompile(`^delete sys crypto fips key ([0-9a-f]{32})$`)
)

// bash runs the commands that keys in an HSM need, and nothing else. The lock is
// held.
func (s *Server) bash(line string) string {
	s.hsm.commands = append(s.hsm.commands, line)
	if line == "rfs-sync --update" {
		if h := s.hsm.net; h != nil {
			for id := range h.keys {
				s.hsm.rfs[id] = true
			}
		}
		return ""
	}
	if line == "rfs-sync --commit" {
		return ""
	}
	cmd, ok := strings.CutPrefix(line, "tmsh ")
	if !ok {
		return "bash: command not found"
	}
	switch {
	case cmd == "run util fips-util info":
		if s.hsm.card == nil {
			return "No FIPS device found"
		}
		return fmt.Sprintf("Label:              F5-FIPS\nTotalUserKeys:      %d\nAvailableUserKeys:  %d\n", s.hsm.cardCapacity, s.hsm.cardCapacity-len(s.hsm.card))
	case cmd == "show sys crypto fips key":
		if s.hsm.card == nil {
			return "No FIPS device found"
		}
		ids := make([]string, 0, len(s.hsm.card))
		for id := range s.hsm.card {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		var b strings.Builder
		fmt.Fprintf(&b, "\n--------------------------\nFIPS 140 Hardware Device\n--------------------------\n=== private keys (%d)\nID                                MOD.LEN(bits)\n", len(ids))
		for _, id := range ids {
			fmt.Fprintf(&b, "%s  2048\n    /Common/%s\n", id, s.hsm.card[id])
		}
		return b.String()
	}
	if m := tmshCreate.FindStringSubmatch(cmd); m != nil {
		size, curve := "", m[5]
		if m[4] == "key-size" {
			size, curve = m[5], ""
		}
		if status, why := s.createKey(m[1]+".key", "nethsm", m[3], size, curve, m[2]); status != http.StatusOK {
			return why
		}
		return ""
	}
	if m := tmshList.FindStringSubmatch(cmd); m != nil {
		name := m[1]
		if !strings.HasSuffix(name, ".key") {
			name += ".key"
		}
		k := s.keys[name]
		if k == nil {
			return "01020036:3: The requested key was not found."
		}
		var b strings.Builder
		fmt.Fprintf(&b, "sys crypto key %s {\n", name)
		if k.keyID != "" {
			fmt.Fprintf(&b, "    key-id %s\n", k.keyID)
		}
		if k.size != 0 {
			fmt.Fprintf(&b, "    key-size %d\n", k.size)
		}
		fmt.Fprintf(&b, "    key-type %s\n", k.keyType)
		if k.partition != "" {
			fmt.Fprintf(&b, "    nethsm-partition-name %s\n", k.partition)
		}
		fmt.Fprintf(&b, "    security-type %s\n}\n", k.securityType)
		return b.String()
	}
	if m := tmshDrop.FindStringSubmatch(cmd); m != nil {
		delete(s.hsm.card, m[1])
		return ""
	}
	return "Syntax Error: unexpected argument"
}

func items(values ...map[string]any) map[string]any {
	if values == nil {
		values = []map[string]any{}
	}
	return map[string]any{"items": values}
}

// hsmRoute answers the addresses that only keys in an HSM need. It reports
// whether the request was one of them. The lock is held.
func (s *Server) hsmRoute(w http.ResponseWriter, r *http.Request, body []byte) bool {
	path := r.URL.Path
	switch {
	case r.Method == http.MethodGet && path == "/mgmt/tm/cm/device":
		self := s.hsm.name
		if self == "" {
			self = "bigip.example"
		}
		state := "active"
		if s.hsm.peer != nil && !s.hsm.active {
			state = "standby"
		}
		s.ok(w, items(map[string]any{"name": self, "selfDevice": "true", "failoverState": state,
			"marketingName": s.hsm.model, "version": s.hsm.version}))
	case r.Method == http.MethodPost && path == "/mgmt/tm/sys/config":
		s.ok(w, map[string]any{"kind": "tm:sys:config:savestate", "command": "save"})
	case r.Method == http.MethodGet && path == "/mgmt/tm/cm/sync-status":
		status := "In Sync"
		if s.hsm.pending {
			status = "Changes Pending"
		}
		s.ok(w, map[string]any{"entries": map[string]any{"https://localhost/mgmt/tm/cm/sync-status/0": map[string]any{
			"nestedStats": map[string]any{"entries": map[string]any{"status": map[string]any{"description": status}}}}}})
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/mgmt/tm/cm/device-group/"):
		if s.hsm.group == "" || objectName(strings.TrimPrefix(path, "/mgmt/tm/cm/device-group/")) != s.hsm.group {
			http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
			return true
		}
		auto := "disabled"
		if s.hsm.autoSync {
			auto = "enabled"
		}
		s.ok(w, map[string]any{"name": s.hsm.group, "type": "sync-failover", "autoSync": auto})
	case r.Method == http.MethodPost && path == "/mgmt/tm/cm":
		var cmd struct {
			Command string `json:"command"`
			Args    string `json:"utilCmdArgs"`
		}
		_ = json.Unmarshal(body, &cmd)
		if s.hsm.group == "" || cmd.Command != "run" || cmd.Args != "config-sync to-group "+s.hsm.group {
			http.Error(w, `{"message":"invalid command"}`, http.StatusBadRequest)
			return true
		}
		s.syncToPeer()
		s.ok(w, map[string]any{})
	case r.Method == http.MethodGet && path == "/mgmt/tm/sys/crypto/fips/external-hsm":
		if s.hsm.net == nil {
			s.ok(w, items())
			return true
		}
		s.ok(w, items(map[string]any{"vendor": s.hsm.net.Vendor}))
	case r.Method == http.MethodGet && path == "/mgmt/tm/sys/crypto/fips/nethsm-partition":
		var found []map[string]any
		if s.hsm.net != nil {
			for _, p := range s.hsm.net.Partitions {
				found = append(found, map[string]any{"name": p})
			}
		}
		s.ok(w, items(found...))
	case r.Method == http.MethodPost && path == "/mgmt/tm/util/bash":
		var cmd struct {
			Command string `json:"command"`
			Args    string `json:"utilCmdArgs"`
		}
		_ = json.Unmarshal(body, &cmd)
		line, ok := strings.CutPrefix(cmd.Args, "-c '")
		if s.hsm.denyBash {
			http.Error(w, `{"message":"user is not authorized"}`, http.StatusUnauthorized)
			return true
		}
		if !ok || cmd.Command != "run" || !strings.HasSuffix(line, "'") || strings.Count(cmd.Args, "'") != 2 {
			http.Error(w, `{"message":"invalid command"}`, http.StatusBadRequest)
			return true
		}
		out := s.bash(strings.TrimSuffix(line, "'"))
		if out == "" {
			s.ok(w, map[string]any{"command": "run"})
			return true
		}
		s.ok(w, map[string]any{"command": "run", "commandResult": out})
	case r.Method == http.MethodGet && (path == "/mgmt/tm/ltm/profile/client-ssl" || path == "/mgmt/tm/ltm/profile/server-ssl" || path == "/mgmt/tm/ltm/monitor/https"):
		var found []map[string]any
		if strings.HasSuffix(path, "client-ssl") {
			for name, chains := range s.profiles {
				entries := []map[string]string{}
				for _, c := range chains {
					entries = append(entries, map[string]string{"name": c.Name, "cert": c.Cert, "key": c.Key, "chain": c.Chain})
				}
				found = append(found, map[string]any{"name": name, "certKeyChain": entries})
			}
		}
		if strings.HasSuffix(path, "https") {
			for name, key := range s.monitors {
				found = append(found, map[string]any{"name": name, "key": "/Common/" + key})
			}
		}
		s.ok(w, items(found...))
	default:
		return false
	}
	return true
}

// SetKeyType sets the key type of a key object, as "rsa-private" or
// "ec-private".
func (s *Server) SetKeyType(key, keyType string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys[key].keyType = keyType
}

// UseKeyInMonitor names a key in an HTTPS monitor.
func (s *Server) UseKeyInMonitor(monitor, key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.monitors == nil {
		s.monitors = map[string]string{}
	}
	s.monitors[monitor] = key
}
