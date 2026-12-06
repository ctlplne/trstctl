// SPDX-License-Identifier: BUSL-1.1

// Package sessionobserve is the host TLS session observer (X5). An agent that
// holds the session-observer role attaches probes to the host's OpenSSL 3
// libraries and reads, for each TLS handshake a process on the host makes or
// accepts, what it negotiated — the TLS version, cipher suite and
// key-exchange group — and the peer's certificate, which TLS 1.3 encrypts on
// the wire where the passive observer (X1) cannot see it. The probes
// (bpf/sessionobserve.bpf.c) copy only the plaintext handshake records an SSL
// exchanges with its own BIOs, each direction stopping at its first record
// that is not a handshake record, and the certificates the library parses
// during a handshake call: no application data and no encrypted byte leaves
// the kernel, and nothing here keeps a certificate, only its facts. Attaching
// needs Linux and BPF privileges (observer_linux.go); everything else here is
// portable and tested without them.
package sessionobserve

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/agent/observe"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// The event types and directions the probes send.
const (
	eventHandshake   = 1
	eventRecord      = 2
	eventCertificate = 3
	eventStreamEnd   = 4
	eventRelease     = 5

	dirRead  = 1
	dirWrite = 2

	// streamEndOutOfStep is a direction the probes stopped following because
	// a record header was split across reads.
	streamEndOutOfStep = 2
)

// Bounds the assembler holds to, matching the probes'.
const (
	streamMax = 16 << 10
	certsMax  = 4
	// idleAfter drops an SSL whose handshake neither finished nor moved.
	idleAfter = 30 * time.Second
	// maxPendingLife drops an SSL still unfinished this long after its first
	// event, whatever trickles in, so partial records cannot hold a slot.
	maxPendingLife = 60 * time.Second
	// settleAfter finishes an SSL whose handshake happened inside a read or a
	// write, with no handshake call to say it ended: both directions stopped.
	settleAfter = 2 * time.Second
)

// eventHeaderSize is struct event_head; data follows.
const eventHeaderSize = 80

// Event is one record from the probes' ring buffer.
type Event struct {
	Type   uint32
	PID    uint32
	TID    uint32
	SSL    uint64
	Ret    int64
	Offset uint64
	Comm   string
	// Start, Cgroup and UID are the process as the kernel knew it when the
	// probe made the event: when it started (nanoseconds since boot), the
	// cgroup its thread was in, and its user (C0272).
	Start  uint64
	Cgroup uint64
	UID    uint32
	Data   []byte
}

// DecodeEvent reads one ring-buffer sample (struct event, little-endian).
// Data aliases raw.
func DecodeEvent(raw []byte) (Event, error) {
	if len(raw) < eventHeaderSize {
		return Event{}, fmt.Errorf("session observer event of %d bytes is shorter than its header", len(raw))
	}
	le := binary.LittleEndian
	e := Event{
		Type: le.Uint32(raw[0:]), PID: le.Uint32(raw[4:]), TID: le.Uint32(raw[8:]),
		SSL: le.Uint64(raw[16:]), Ret: int64(le.Uint64(raw[24:])), Offset: le.Uint64(raw[32:]), // #nosec G115 -- a signed C field read back as signed (CWE-190)
	}
	comm := raw[40:56]
	if i := strings.IndexByte(string(comm), 0); i >= 0 {
		comm = comm[:i]
	}
	e.Comm = string(comm)
	e.Start, e.Cgroup, e.UID = le.Uint64(raw[56:]), le.Uint64(raw[64:]), le.Uint32(raw[72:])
	n := int(le.Uint32(raw[12:]))
	if n > len(raw)-eventHeaderSize {
		return Event{}, errors.New("session observer event claims more data than it carries")
	}
	e.Data = raw[eventHeaderSize : eventHeaderSize+n]
	return e, nil
}

// Session is one TLS handshake a process on the host completed.
type Session struct {
	PID        uint32
	Process    string // the command name the kernel records for the thread
	Executable string // the process's executable, where it could be read
	// UID is the user the process ran as and Cgroup the cgroup it was in
	// (CgroupPath its name, where the agent could resolve it), both as the
	// kernel reported them with the session's first event.
	UID        uint32
	Cgroup     uint64
	CgroupPath string
	Side       string // client or server
	Obs        observe.Observation
	// Peer is the other side's certificate: the server's for a client, the
	// client's (mutual TLS) for a server.
	Peer       *observe.CertificateFacts
	HelloRetry bool
	At         time.Time
}

// Stats counts what the assembler did and did not turn into sessions.
type Stats struct {
	Events    uint64 `json:"events"`
	Sessions  uint64 `json:"sessions"`
	Unparsed  uint64 `json:"unparsed"`
	OutOfStep uint64 `json:"out_of_step"`
	Gaps      uint64 `json:"gaps"`
	Truncated uint64 `json:"truncated_certificates"`
	TableFull uint64 `json:"table_full"`
	Idle      uint64 `json:"idle_dropped"`
	RingDrops uint64 `json:"ring_drops"`
	// IdentityChanged counts sessions not reported because the process was
	// not the same one from first event to finish: another executable, or
	// another process under the same PID.
	IdentityChanged uint64 `json:"identity_changed"`
	// ProbeTableDrops counts entries a probe table would not take, and
	// RateLimited events a process sent beyond its room in the ring.
	ProbeTableDrops uint64 `json:"probe_table_drops"`
	RateLimited     uint64 `json:"rate_limited"`
}

// Lost is everything the observer did not turn into a session for want of
// room, order or budget.
func (s Stats) Lost() uint64 {
	return s.RingDrops + s.Gaps + s.TableFull + s.OutOfStep + s.ProbeTableDrops + s.RateLimited
}

type sslKey struct {
	pid uint32
	ssl uint64
}

type pendingSSL struct {
	read, write []byte
	readEnded   bool
	writeEnded  bool
	broken      bool
	certs       [][]byte
	comm        string
	lastSeen    time.Time
	first       time.Time
	// exe is the process's executable when its first event arrived, and
	// start, cgroup and uid what the probe saw of the process then (C0272).
	exe        string
	start      uint64
	cgroup     uint64
	uid        uint32
	cgroupPath string
	// stranger is set when the process the agent found under the PID was not
	// the one that made the event.
	stranger bool
}

// Process is what the agent reads about a PID from the host.
type Process struct {
	Executable string
	// StartTicks is when the process started, in the clock ticks
	// /proc/<pid>/stat counts in; zero when it could not be read.
	StartTicks uint64
	CgroupPath string
	// CgroupID is the ID of CgroupPath, zero when it could not be read.
	CgroupID uint64
}

// startTicks turns a probe's start time (nanoseconds since boot) into the
// clock ticks /proc/<pid>/stat counts in: the kernel reports 100 a second
// to every program, whatever its own timer rate.
func startTicks(ns uint64) uint64 { return ns / 10_000_000 }

// Assembler turns probe events into sessions. It is safe for concurrent use.
type Assembler struct {
	mu         sync.Mutex
	open       map[sslKey]*pendingSSL
	perPID     map[uint32]int
	maxOpen    int
	maxPerPID  int
	emit       func(Session)
	executable func(pid uint32) string
	process    func(pid uint32) Process
	stats      Stats
}

// look reads the process under pid. Tests set executable alone; the observer
// sets process.
func (a *Assembler) look(pid uint32) Process {
	if a.process != nil {
		return a.process(pid)
	}
	return Process{Executable: a.executable(pid)}
}

// sameProcess reports whether what the agent read under a PID is the process
// the probe saw. A start time that cannot be compared does not decide it.
func sameProcess(seen Process, start uint64) bool {
	return seen.StartTicks == 0 || start == 0 || seen.StartTicks == startTicks(start)
}

// NewAssembler follows at most maxOpen handshakes at once and calls emit
// with each completed session.
func NewAssembler(maxOpen int, emit func(Session)) *Assembler {
	return &Assembler{open: map[sslKey]*pendingSSL{}, perPID: map[uint32]int{}, maxOpen: maxOpen, maxPerPID: max(1, maxOpen/16), emit: emit, executable: func(uint32) string { return "" }}
}

// Stats returns the counters so far.
func (a *Assembler) Stats() Stats {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.stats
}

// Add applies one event.
func (a *Assembler) Add(e Event, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stats.Events++
	key := sslKey{pid: e.PID, ssl: e.SSL}
	p := a.open[key]
	if p != nil && p.start != 0 && e.Start != 0 && p.start != e.Start {
		// Another process now runs under this PID: what it sends is not the
		// rest of the first one's handshake.
		a.stats.IdentityChanged++
		a.remove(key)
		p = nil
	}
	switch e.Type {
	case eventRecord, eventCertificate, eventStreamEnd:
		if p == nil {
			// A full table, or one process holding its share, gives up its
			// oldest entry (counted) instead of refusing every other process.
			if a.perPID[e.PID] >= a.maxPerPID {
				a.stats.TableFull++
				a.evictOldest(func(k sslKey) bool { return k.pid == e.PID })
			} else if len(a.open) >= a.maxOpen {
				a.stats.TableFull++
				a.evictOldest(func(sslKey) bool { return true })
			}
			seen := a.look(e.PID)
			p = &pendingSSL{comm: e.Comm, first: now, exe: seen.Executable, start: e.Start, cgroup: e.Cgroup, uid: e.UID}
			if !sameProcess(seen, e.Start) {
				// The process that made the event is gone and its PID reused:
				// the path read belongs to someone else.
				p.exe, p.stranger = "", true
			} else if seen.CgroupID == e.Cgroup {
				p.cgroupPath = seen.CgroupPath
			}
			a.open[key] = p
			a.perPID[e.PID]++
		}
		p.lastSeen = now
	case eventHandshake:
		if p != nil && e.Ret == 1 {
			a.finish(key, p, now)
		}
		return
	case eventRelease:
		if p != nil {
			if p.readEnded && p.writeEnded {
				a.finish(key, p, now)
			} else {
				a.remove(key)
			}
		}
		return
	default:
		return
	}
	switch e.Type {
	case eventRecord:
		stream := &p.read
		if e.Ret == dirWrite {
			stream = &p.write
		}
		if p.broken || uint64(len(*stream)) != e.Offset || len(*stream)+len(e.Data) > streamMax {
			if !p.broken {
				a.stats.Gaps++
			}
			p.broken = true
			return
		}
		*stream = append(*stream, e.Data...)
	case eventCertificate:
		if len(p.certs) >= certsMax {
			return
		}
		if uint64(len(e.Data)) < e.Offset {
			a.stats.Truncated++
			p.certs = append(p.certs, nil)
			return
		}
		p.certs = append(p.certs, append([]byte(nil), e.Data...))
	case eventStreamEnd:
		if e.Ret == dirWrite {
			p.writeEnded = true
		} else {
			p.readEnded = true
		}
		if e.Offset == streamEndOutOfStep {
			a.stats.OutOfStep++
		}
	}
}

func (a *Assembler) remove(key sslKey) {
	if _, ok := a.open[key]; !ok {
		return
	}
	delete(a.open, key)
	if a.perPID[key.pid]--; a.perPID[key.pid] <= 0 {
		delete(a.perPID, key.pid)
	}
}

// evictOldest forgets the entry matching keep that has gone longest unseen.
func (a *Assembler) evictOldest(match func(sslKey) bool) {
	var oldest sslKey
	var at time.Time
	found := false
	for k, p := range a.open {
		if match(k) && (!found || p.lastSeen.Before(at)) {
			oldest, at, found = k, p.lastSeen, true
		}
	}
	if found {
		a.remove(oldest)
	}
}

// Sweep finishes handshakes that ended without a handshake call to say so
// and drops ones that stopped moving.
func (a *Assembler) Sweep(now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for key, p := range a.open {
		idle := now.Sub(p.lastSeen)
		switch {
		case p.readEnded && p.writeEnded && idle >= settleAfter:
			a.finish(key, p, now)
		case idle >= idleAfter || now.Sub(p.first) >= maxPendingLife:
			a.stats.Idle++
			a.remove(key)
		}
	}
}

// clientHello reports whether b starts with a TLS record holding a
// ClientHello.
func clientHello(b []byte) bool {
	return len(b) >= 6 && b[0] == 0x16 && b[1] == 0x03 && b[5] == 0x01
}

func (a *Assembler) finish(key sslKey, p *pendingSSL, now time.Time) {
	a.remove(key)
	if p.broken {
		a.stats.Unparsed++
		return
	}
	// C0272: the executable is read when the session starts and again now. A
	// process that exec'd another binary in between is not the one that made
	// the session, so the session is not reported under either path.
	exe := p.exe
	seen := a.look(key.pid)
	switch {
	case p.stranger || !sameProcess(seen, p.start):
		// Not the same process at one end or the other (C0272).
		a.stats.IdentityChanged++
		a.stats.Unparsed++
		return
	case exe == "":
		exe = seen.Executable
	case seen.Executable != "" && seen.Executable != exe:
		a.stats.IdentityChanged++
		a.stats.Unparsed++
		return
	}
	client, server, side := p.write, p.read, "client"
	switch {
	case clientHello(p.write):
	case clientHello(p.read):
		client, server, side = p.read, p.write, "server"
	default:
		a.stats.Unparsed++
		return
	}
	obs, retry, ok := observe.ParseSession(client, server)
	if !ok {
		a.stats.Unparsed++
		return
	}
	// The certificate a TLS 1.2 server sends in the clear is the server's,
	// which for a server is its own; the peer's certificate is the first one
	// the library parsed during the handshake.
	obs.CertificateDER = nil
	var peer *observe.CertificateFacts
	if len(p.certs) > 0 && p.certs[0] != nil {
		if info, err := certinfo.Inspect(p.certs[0]); err == nil {
			peer = &observe.CertificateFacts{SHA256: info.SHA256Fingerprint, KeyAlgorithm: info.KeyAlgorithm,
				PublicKeyBits: info.PublicKeyBits, NotAfter: info.NotAfter.UTC()}
		}
	}
	a.stats.Sessions++
	if a.emit != nil {
		a.emit(Session{PID: key.pid, Process: p.comm, Executable: exe, UID: p.uid, Cgroup: p.cgroup, CgroupPath: p.cgroupPath,
			Side: side, Obs: obs, Peer: peer, HelloRetry: retry, At: now})
	}
}

// Item is one process's TLS sessions with the same facts, with how often
// they were seen: a busy client is one item, not one per connection.
type Item struct {
	Ref        string
	Process    string
	Executable string
	UID        uint32
	Cgroup     uint64
	CgroupPath string
	Side       string
	Obs        observe.Observation
	Peer       *observe.CertificateFacts
	HelloRetry bool
	Sessions   uint64
	FirstSeen  time.Time
	LastSeen   time.Time
	dirty      bool
}

// Aggregate folds sessions into items. It is safe for concurrent use.
//
// It is a reporting window, not a lifetime table: when it is full, or one
// process and side holds its share, the least recently seen item that was
// already reported makes room, so a peer that sends many distinct server names
// cannot keep every later session out. Only an item not yet reported is never
// evicted; a new item is refused (and counted) when all of them are.
type Aggregate struct {
	mu       sync.Mutex
	groups   map[string]map[string]*Item
	total    int
	maxItems int
	maxGroup int
	dropped  uint64
}

// NewAggregate keeps at most maxItems distinct items, and at most a sixteenth
// of them for one process and side.
func NewAggregate(maxItems int) *Aggregate {
	return &Aggregate{groups: map[string]map[string]*Item{}, maxItems: maxItems, maxGroup: max(1, maxItems/16)}
}

// sessionServerNameMax bounds a server name in an item's key: a DNS name is at
// most 253 bytes, and the name a client sends is not otherwise checked.
const sessionServerNameMax = 253

func sessionWho(s Session) string {
	if s.Executable != "" {
		return s.Executable
	}
	return s.Process
}

// sessionWhere is who ran the process and in which cgroup, so the same path
// run by another user, or in another container or unit, is another item.
func sessionWhere(s Session) string {
	where := s.CgroupPath
	if where == "" && s.Cgroup != 0 {
		where = "cgroup:" + strconv.FormatUint(s.Cgroup, 10)
	}
	return "uid:" + strconv.FormatUint(uint64(s.UID), 10) + "," + where
}

func itemRef(s Session) string {
	who := sessionWho(s)
	peer := "-"
	if s.Peer != nil {
		peer = s.Peer.SHA256
	}
	name := s.Obs.ServerName
	if len(name) > sessionServerNameMax {
		name = name[:sessionServerNameMax]
	}
	return strings.Join([]string{"tls-session", who, sessionWhere(s), s.Side, name, s.Obs.TLSVersion, s.Obs.CipherSuite, s.Obs.Group, peer}, "|")
}

// Add records one session.
func (g *Aggregate) Add(s Session) {
	ref := itemRef(s)
	group := sessionWho(s) + "|" + sessionWhere(s) + "|" + s.Side
	g.mu.Lock()
	defer g.mu.Unlock()
	items := g.groups[group]
	item := items[ref]
	if item == nil {
		if len(items) >= g.maxGroup && !g.evict(items) {
			g.dropped++
			return
		}
		if g.total >= g.maxItems && !g.evictAny() {
			g.dropped++
			return
		}
		if g.groups[group] == nil {
			g.groups[group] = map[string]*Item{}
		}
		item = &Item{Ref: ref, Process: s.Process, Executable: s.Executable, UID: s.UID, Cgroup: s.Cgroup, CgroupPath: s.CgroupPath,
			Side: s.Side, Obs: s.Obs, Peer: s.Peer,
			HelloRetry: s.HelloRetry, FirstSeen: s.At}
		g.groups[group][ref] = item
		g.total++
	}
	item.Sessions++
	item.LastSeen = s.At
	item.dirty = true
}

// evict removes the least recently seen reported item of items.
func (g *Aggregate) evict(items map[string]*Item) bool {
	var oldest *Item
	for _, it := range items {
		if !it.dirty && (oldest == nil || it.LastSeen.Before(oldest.LastSeen)) {
			oldest = it
		}
	}
	if oldest == nil {
		return false
	}
	delete(items, oldest.Ref)
	g.total--
	return true
}

// evictAny removes the least recently seen reported item of any group.
func (g *Aggregate) evictAny() bool {
	var oldest *Item
	var from map[string]*Item
	for _, items := range g.groups {
		for _, it := range items {
			if !it.dirty && (oldest == nil || it.LastSeen.Before(oldest.LastSeen)) {
				oldest, from = it, items
			}
		}
	}
	if oldest == nil {
		return false
	}
	delete(from, oldest.Ref)
	g.total--
	return true
}

// Changed returns a copy of every item seen since the last call, in
// reference order, and how many distinct items were refused for room.
func (g *Aggregate) Changed() ([]Item, uint64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []Item
	for group, items := range g.groups {
		for _, item := range items {
			if item.dirty {
				item.dirty = false
				out = append(out, *item)
			}
		}
		if len(items) == 0 {
			delete(g.groups, group)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Ref < out[j].Ref })
	return out, g.dropped
}
