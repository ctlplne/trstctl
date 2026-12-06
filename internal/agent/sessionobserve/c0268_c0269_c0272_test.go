// SPDX-License-Identifier: BUSL-1.1

package sessionobserve

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func sessionAt(who, name string, at time.Time) Session {
	s := Session{PID: 1, Process: who, Executable: who, Side: "server", At: at}
	s.Obs.ServerName = name
	return s
}

// C0268: distinct client-chosen server names cannot fill the table for good:
// reported items are evicted, one process and side keeps to its share, and a
// long name is cut in the key.
func TestC0268AggregateEvictsReportedItems(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	agg := NewAggregate(64) // a process and side may hold 4
	for i := 0; i < 40; i++ {
		agg.Add(sessionAt("/usr/sbin/flood", fmt.Sprintf("n%d.test", i), now.Add(time.Duration(i)*time.Second)))
		agg.Changed()
	}
	agg.Add(sessionAt("/usr/sbin/other", "real.test", now.Add(time.Hour)))
	items, _ := agg.Changed()
	if len(items) != 1 || items[0].Executable != "/usr/sbin/other" {
		t.Fatalf("a later session was not recorded: %+v", items)
	}
	agg.mu.Lock()
	flood := len(agg.groups["/usr/sbin/flood|uid:0,|server"])
	agg.mu.Unlock()
	agg.mu.Lock()
	_, newest := agg.groups["/usr/sbin/flood|uid:0,|server"][itemRef(sessionAt("/usr/sbin/flood", "n39.test", now))]
	agg.mu.Unlock()
	if !newest {
		t.Fatal("the newest session of a process at its share was refused instead of evicting its oldest reported item")
	}
	if flood > 4 {
		t.Fatalf("one process held %d items, more than its share of 4", flood)
	}
	long := make([]byte, 5000)
	for i := range long {
		long[i] = 'a'
	}
	if ref := itemRef(sessionAt("x", string(long), now)); len(ref) > 400 {
		t.Fatalf("an item reference holds a %d byte server name", len(ref))
	}
}

// C0269: a process that leaves handshakes open cannot take the whole table, and
// a handshake kept alive by trickled events still ends.
func TestC0269PendingTableIsFairAndBounded(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var emitted []Session
	asm := NewAssembler(64, func(s Session) { emitted = append(emitted, s) }) // 4 per process
	add := func(pid uint32, ssl uint64, at time.Time) {
		e, err := DecodeEvent(rawEvent(eventRecord, pid, pid, ssl, dirWrite, 0, "x", clientHelloRecord("a.test", 0x001d)))
		if err != nil {
			t.Fatal(err)
		}
		asm.Add(e, at)
	}
	for i := uint64(1); i <= 200; i++ {
		add(500, i, now)
	}
	add(600, 1, now)
	asm.mu.Lock()
	n500, other := asm.perPID[500], asm.open[sslKey{pid: 600, ssl: 1}] != nil
	asm.mu.Unlock()
	if n500 > 4 || !other {
		t.Fatalf("flooding process holds %d entries (max 4); another process's entry kept: %v", n500, other)
	}
	// Events that keep arriving do not extend an entry's life past maxPendingLife.
	for at := now; at.Before(now.Add(maxPendingLife)); at = at.Add(10 * time.Second) {
		add(700, 1, at)
	}
	asm.Sweep(now.Add(maxPendingLife))
	asm.mu.Lock()
	_, alive := asm.open[sslKey{pid: 700, ssl: 1}]
	asm.mu.Unlock()
	if alive {
		t.Fatal("a handshake kept alive by trickled events was never dropped")
	}
}

// C0272: a session whose process changed executable between its first event and
// its end is dropped, not reported under either path.
func TestC0272ExecutableMustNotChangeDuringASession(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var emitted []Session
	asm := NewAssembler(16, func(s Session) { emitted = append(emitted, s) })
	exe := "/usr/bin/curl"
	asm.executable = func(uint32) string { return exe }
	feed := func(ssl uint64) {
		for _, e := range [][]byte{
			rawEvent(eventRecord, 100, 101, ssl, dirWrite, 0, "curl", clientHelloRecord("a.test", 0x001d)),
			rawEvent(eventRecord, 100, 101, ssl, dirRead, 0, "curl", serverHelloRecord(0x1301, 0x001d, nil)),
			rawEvent(eventHandshake, 100, 101, ssl, 1, 0, "curl", nil),
		} {
			ev, err := DecodeEvent(e)
			if err != nil {
				t.Fatal(err)
			}
			if ev.Type == eventHandshake {
				exe = "/usr/sbin/sshd" // exec'd before the handshake returned
			}
			asm.Add(ev, now)
		}
	}
	feed(1)
	if len(emitted) != 0 || asm.Stats().Unparsed != 1 {
		t.Fatalf("a session across an exec was reported: %+v", emitted)
	}
	exe = "/usr/bin/curl"
	asm.executable = func(uint32) string { return exe }
	for _, e := range [][]byte{
		rawEvent(eventRecord, 100, 101, 2, dirWrite, 0, "curl", clientHelloRecord("a.test", 0x001d)),
		rawEvent(eventRecord, 100, 101, 2, dirRead, 0, "curl", serverHelloRecord(0x1301, 0x001d, nil)),
		rawEvent(eventHandshake, 100, 101, 2, 1, 0, "curl", nil),
	} {
		ev, _ := DecodeEvent(e)
		asm.Add(ev, now)
	}
	if len(emitted) != 1 || emitted[0].Executable != "/usr/bin/curl" {
		t.Fatalf("a normal session: %+v", emitted)
	}
}

// C0272: a PID that another process takes over mid-handshake does not finish
// the first process's session, and a session is not reported when the process
// the agent finds under the PID started at another time than the probe saw.
func TestC0272PIDReuseDoesNotFinishAnotherProcessSession(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var emitted []Session
	asm := NewAssembler(16, func(s Session) { emitted = append(emitted, s) })
	first, second := uint64(50_000_000_000), uint64(90_000_000_000) // nanoseconds since boot
	seen := Process{Executable: "/usr/bin/curl", StartTicks: startTicks(first), CgroupPath: "/system.slice/a.service", CgroupID: 7}
	asm.process = func(uint32) Process { return seen }
	add := func(start uint64, typ uint32, ssl uint64, ret int64, data []byte) {
		t.Helper()
		ev, err := DecodeEvent(rawEventOf(start, 7, 1000, typ, 100, ssl, ret, 0, data))
		if err != nil {
			t.Fatal(err)
		}
		asm.Add(ev, now)
	}
	// The first process starts a handshake; the PID is reused and the new
	// process, with the same SSL address, returns from a handshake call.
	add(first, eventRecord, 1, dirWrite, clientHelloRecord("a.test", 0x001d))
	add(first, eventRecord, 1, dirRead, serverHelloRecord(0x1301, 0x001d, nil))
	seen.StartTicks = startTicks(second)
	add(second, eventHandshake, 1, 1, nil)
	if len(emitted) != 0 {
		t.Fatalf("another process under the same PID finished a session: %+v", emitted)
	}
	// The probe saw one process, the agent reads another under the PID.
	seen.StartTicks = startTicks(second)
	add(first, eventRecord, 2, dirWrite, clientHelloRecord("a.test", 0x001d))
	add(first, eventRecord, 2, dirRead, serverHelloRecord(0x1301, 0x001d, nil))
	add(first, eventHandshake, 2, 1, nil)
	if len(emitted) != 0 || asm.Stats().IdentityChanged == 0 {
		t.Fatalf("a session whose process the agent could not match was reported: %+v, stats %+v", emitted, asm.Stats())
	}
	// The same process from first event to finish is reported with who ran
	// it and where, and those are part of the item it folds into.
	seen.StartTicks = startTicks(first)
	add(first, eventRecord, 3, dirWrite, clientHelloRecord("a.test", 0x001d))
	add(first, eventRecord, 3, dirRead, serverHelloRecord(0x1301, 0x001d, nil))
	add(first, eventHandshake, 3, 1, nil)
	if len(emitted) != 1 || emitted[0].UID != 1000 || emitted[0].Cgroup != 7 || emitted[0].CgroupPath != "/system.slice/a.service" {
		t.Fatalf("a normal session: %+v", emitted)
	}
	other := emitted[0]
	other.UID = 0
	if ref := itemRef(emitted[0]); ref == itemRef(other) || !strings.Contains(ref, "|uid:1000,/system.slice/a.service|") {
		t.Fatalf("an item reference does not say who ran the process and where: %q", ref)
	}
}
