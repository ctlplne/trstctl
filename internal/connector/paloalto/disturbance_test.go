// SPDX-License-Identifier: BUSL-1.1

package paloalto_test

import (
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"trstctl.com/trstctl/internal/connector/paloalto/paloaltotest"
	"trstctl.com/trstctl/internal/orderedrollout"
)

// once runs act before the first request that match selects.
func once(s *site, match func(url.Values) bool, act func()) {
	var one sync.Once
	s.fw.Before(func(q url.Values) bool {
		if match(q) {
			one.Do(act)
		}
		return false
	})
}

func writesTheRule(q url.Values) bool {
	return q.Get("type") == "config" && q.Get("action") == "set"
}

func (s *site) asBefore(object string) bool {
	return s.fw.Candidate(siteRulePath) == s.fw.Active(siteRulePath) && !strings.Contains(s.fw.Active(siteRulePath), object)
}

// Another administrator may write between trstctl's reading and its writing.
func TestInspectionNoticesAChangeBetweenReadingAndWriting(t *testing.T) {
	const other = "alex"
	for name, tc := range map[string]struct {
		change func(*site) error
		kept   string
	}{
		"of the rule's destination": {
			change: func(s *site) error {
				return s.fw.Change(other, "set", siteRulePath+"/destination", "<member>198.51.100.7</member>")
			},
			kept: "198.51.100.7",
		},
		"of the rule's certificates": {
			change: func(s *site) error {
				chain, key := serverCertificate("theirs.example.test")
				if err := deploy(s.t, s.fw, testAPIKey, deploymentOf("theirs", chain, key)); err != nil {
					return err
				}
				return s.fw.Change(other, "set", siteRulePath+"/type/ssl-inbound-inspection/certificates", "<member>theirs</member>")
			},
			kept: "<member>theirs</member>",
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSite(t, paloaltotest.Options{})
			s.fw.AddAdministrator(other, []byte("other-key"))
			r := s.next()
			active, commits := s.fw.Active(siteRulePath), s.fw.Commits()
			once(s, writesTheRule, func() {
				if err := tc.change(s); err != nil {
					t.Error(err)
				}
			})
			s.want(r.request(orderedrollout.PhaseAdd), orderedrollout.UnitRefused)
			candidate := s.fw.Candidate(siteRulePath)
			if s.fw.Active(siteRulePath) != active || s.fw.Commits() != commits {
				t.Fatal("something was committed")
			}
			if !strings.Contains(candidate, tc.kept) || strings.Contains(candidate, "<member>trstctl-") {
				t.Fatalf("their change must stay and ours must be taken back:\n%s", candidate)
			}
		})
	}
}

// A change that arrives after our write stays out of our commit and does not
// make the finished step look failed.
func TestInspectionIsDoneThoughSomebodyWritesDuringItsCommit(t *testing.T) {
	s := newSite(t, paloaltotest.Options{})
	s.fw.AddAdministrator("alex", []byte("other-key"))
	r := s.next()
	once(s, func(q url.Values) bool { return q.Get("type") == "commit" }, func() {
		if err := s.fw.Change("alex", "set", siteRulePath+"/destination", "<member>198.51.100.7</member>"); err != nil {
			t.Error(err)
		}
	})
	s.want(r.request(orderedrollout.PhaseAdd), orderedrollout.UnitDone)
	if strings.Contains(s.fw.Active(siteRulePath), "198.51.100.7") {
		t.Fatal("their change was committed")
	}
}

func TestInspectionWaitsForALockTakenAtThatMoment(t *testing.T) {
	for name, at := range map[string]func(url.Values) bool{
		"at the import": func(q url.Values) bool { return q.Get("type") == "import" },
		"at the write":  writesTheRule,
		"at the commit": func(q url.Values) bool { return q.Get("type") == "commit" },
	} {
		t.Run(name, func(t *testing.T) {
			s := newSite(t, paloaltotest.Options{})
			r := s.next()
			active := s.fw.Active(siteRulePath)
			once(s, at, func() {
				s.fw.LockConfig("alex", true)
				s.fw.LockCommit("alex", true)
			})
			unit := s.want(r.request(orderedrollout.PhaseAdd), orderedrollout.UnitWaiting)
			if !strings.Contains(unit.Why, "alex") || s.fw.Active(siteRulePath) != active {
				t.Fatalf("%+v", unit)
			}
			s.fw.LockConfig("alex", false)
			s.fw.LockCommit("alex", false)
			s.want(r.request(orderedrollout.PhaseAdd), orderedrollout.UnitDone)
		})
	}
}

func TestInspectionRefusedCommitAndUnreadableAnswers(t *testing.T) {
	s := newSite(t, paloaltotest.Options{})
	r := s.next()
	s.fw.FailCommits(1)
	unit := s.want(r.request(orderedrollout.PhaseAdd), orderedrollout.UnitFailed)
	if !s.asBefore("trstctl-") || s.fw.ObjectCount() != 1 {
		t.Fatalf("a refused commit left a change behind: %+v", unit)
	}
	for name, match := range map[string]func(url.Values) bool{
		"configuration": func(q url.Values) bool { return q.Get("type") == "config" },
		"op":            func(q url.Values) bool { return q.Get("type") == "op" },
		"commit":        func(q url.Values) bool { return q.Get("type") == "commit" },
	} {
		s.fw.Answer(match, []byte("<html>gateway timeout</html>"))
		unit := s.ask(r.request(orderedrollout.PhaseAdd))
		if unit.State != orderedrollout.UnitFailed && unit.State != orderedrollout.UnitWaiting {
			t.Errorf("%s: %s %s", name, unit.State, unit.Why)
		}
		if strings.Contains(s.fw.Active(siteRulePath), "trstctl-") {
			t.Errorf("%s: committed despite the answer", name)
		}
		s.fw.Answer(nil, nil)
	}
	s.want(r.request(orderedrollout.PhaseAdd), orderedrollout.UnitDone)
}

func TestInspectionRefusesARuleWhoseKeyIsInAnHSM(t *testing.T) {
	s := newSite(t, paloaltotest.Options{})
	if err := s.fw.MarkKeyInHSM("by-hand"); err != nil {
		t.Fatal(err)
	}
	r := s.next()
	imports := len(s.fw.Imports())
	for _, phase := range []orderedrollout.Phase{orderedrollout.PhaseCheck, orderedrollout.PhaseAdd} {
		unit := s.want(r.request(phase), orderedrollout.UnitRefused)
		if !strings.Contains(unit.Why, "hardware security module") {
			t.Fatal(unit.Why)
		}
	}
	if len(s.fw.Imports()) != imports {
		t.Fatal("something was imported")
	}
}

// The relay may stop at any request. Whatever it was doing, the next call goes
// on, the rule ends as it should, and no client loses a connection.
func TestInspectionSurvivesBeingStoppedAtEveryRequest(t *testing.T) {
	for _, phase := range []orderedrollout.Phase{orderedrollout.PhaseAdd, orderedrollout.PhaseRemove, orderedrollout.PhaseUndo} {
		t.Run(string(phase), func(t *testing.T) {
			stopped := 0
			for at := 0; ; at++ {
				s := newSite(t, paloaltotest.Options{})
				// A certificate that trstctl put there, so that remove deletes an object.
				s.renew(s.next())
				r := s.next()
				if phase != orderedrollout.PhaseAdd {
					s.want(r.request(orderedrollout.PhaseAdd), orderedrollout.UnitDone)
				}
				if phase == orderedrollout.PhaseRemove {
					s.switchServer(r)
				}
				var mu sync.Mutex
				seen, hit := 0, false
				s.fw.Before(func(url.Values) bool {
					mu.Lock()
					defer mu.Unlock()
					seen++
					hit = hit || seen > at
					return seen > at
				})
				request := r.request(phase)
				request.Units, request.AllUnits = nil, true
				s.tryOnce(request)
				s.fw.Before(nil)
				mu.Lock()
				reached := hit
				mu.Unlock()
				if _, _, err := s.connect(); err != nil {
					t.Fatalf("stopped at request %d: a client lost its connection: %v", at, err)
				}
				s.want(r.request(phase), orderedrollout.UnitDone)
				want, objects := r.new.Fingerprint, 2
				switch phase {
				case orderedrollout.PhaseAdd:
					want, objects = "", 3
				case orderedrollout.PhaseUndo:
					want = r.old.Fingerprint
				}
				unit := s.want(r.request(phase), orderedrollout.UnitDone)
				if want != "" && (len(unit.Active) != 1 || unit.Active[0] != want) || want == "" && len(unit.Active) != 2 {
					t.Fatalf("stopped at request %d: the rule holds %v", at, unit.Active)
				}
				if got := s.fw.ObjectCount(); got != objects {
					t.Fatalf("stopped at request %d: %d certificate objects, want %d", at, got, objects)
				}
				if s.fw.Candidate(siteRulePath) != s.fw.Active(siteRulePath) {
					t.Fatalf("stopped at request %d: the rule is left uncommitted", at)
				}
				if !reached {
					break
				}
				stopped++
			}
			if stopped < 10 {
				t.Fatalf("stopped only %d times", stopped)
			}
			t.Log(strconv.Itoa(stopped) + " places")
		})
	}
}

// Before 10.2 the rule's one certificate is written as one value, so a change
// made between trstctl's reading and writing is overwritten. The configuration
// log shows it: trstctl says who and takes its own value back.
func TestInspectionOnAnOldVersionFindsAnOverwrittenChange(t *testing.T) {
	s := newSite(t, paloaltotest.Options{Version: "10.1.9"})
	s.fw.AddAdministrator("alex", []byte("other-key"))
	chain, key := serverCertificate("theirs.example.test")
	if err := deploy(t, s.fw, testAPIKey, deploymentOf("theirs", chain, key)); err != nil {
		t.Fatal(err)
	}
	if err := s.fw.Commit(paloaltotest.Administrator); err != nil {
		t.Fatal(err)
	}
	r := s.next()
	commits := s.fw.Commits()
	once(s, func(q url.Values) bool { return q.Get("action") == "edit" }, func() {
		if err := s.fw.Change("alex", "edit", siteRulePath+"/type/ssl-inbound-inspection",
			"<ssl-inbound-inspection>theirs</ssl-inbound-inspection>"); err != nil {
			t.Error(err)
		}
	})
	request := r.request(orderedrollout.PhaseAdd)
	request.WindowOpen = true
	unit := s.want(request, orderedrollout.UnitRefused)
	if !strings.Contains(unit.Why, "alex") || s.fw.Commits() != commits || !strings.Contains(s.fw.Candidate(siteRulePath), ">by-hand<") {
		t.Fatalf("%s\n%s", unit.Why, s.fw.Candidate(siteRulePath))
	}
}
