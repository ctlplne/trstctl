// SPDX-License-Identifier: LicenseRef-trstctl-EE

package cmdbsync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
)

const (
	// passTime keeps one pass within the deadline of one outbox delivery; the
	// next pass goes on with what is left.
	passTime = 12 * time.Second
	// checkBatch is how many records one request of the check for edits reads.
	checkBatch = 100
	// itemRetry is how long a record that ServiceNow refused waits.
	itemRetry = time.Hour
	// refusalsInARow pauses the instance: the write right or the class is wrong
	// for every record, not for one.
	refusalsInARow = 5
	backoffFirst   = 30 * time.Second
	backoffMost    = 15 * time.Minute
)

func correlation(tenantID, itemID string) string { return "trstctl:" + tenantID + ":" + itemID }

func same(a, b string) bool { return strings.TrimSpace(a) == strings.TrimSpace(b) }

// records returns every record of an instance by item ID.
func (s *Service) records(ctx context.Context, tenantID, instanceID string) (map[string]Item, error) {
	out := map[string]Item{}
	after := ""
	for {
		page, err := (Reader{s.Store}).Items(ctx, tenantID, instanceID, "", after, 1000)
		if err != nil {
			return nil, err
		}
		for _, item := range page {
			out[item.ItemID] = item
			after = item.ItemID
		}
		if len(page) < 1000 {
			return out, nil
		}
	}
}

// due returns the records whose ServiceNow side is behind, oldest change first,
// and everything that is wanted.
func (s *Service) due(ctx context.Context, tenantID string, i Instance) (due []wanted, all []wanted, have map[string]Item, err error) {
	have, err = s.records(ctx, tenantID, i.ID)
	if err != nil {
		return nil, nil, nil, err
	}
	estate, err := (Reader{s.Store}).estate(ctx, tenantID)
	if err != nil {
		return nil, nil, nil, err
	}
	known := make(map[string]bool, len(have))
	for id := range have {
		known[id] = true
	}
	all = i.Settings.desired(estate, known)
	for _, w := range all {
		if item, ok := have[w.ItemID]; !ok || item.needs(w, s.now()) {
			due = append(due, w)
		}
	}
	return due, all, have, nil
}

// needs says whether the record is to be written or looked at again.
func (i Item) needs(w wanted, now time.Time) bool {
	switch i.Status {
	case StatusMissing:
		// Only a person says that a deleted record is made again.
		return false
	case StatusFailed, StatusDuplicate:
		return i.RetryAt == nil || !i.RetryAt.After(now)
	}
	return i.Digest != w.Digest
}

// Pass writes what is behind for one instance, in the order the changes
// happened, within the limits that the instance states. It does nothing for an
// instance that is off or paused, and nothing without a license.
func (s *Service) Pass(ctx context.Context, tenantID, instanceID string) error {
	i, err := (Reader{s.Store}).Instance(ctx, tenantID, instanceID)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if !s.mayWrite(i) {
		return nil
	}
	c, err := s.client(ctx, tenantID, i)
	if err != nil {
		var said refusal
		if errors.As(err, &said) {
			return s.pause(ctx, tenantID, i, &callError{words: said.sentence, instance: true})
		}
		return err
	}
	defer c.close()
	due, all, have, err := s.due(ctx, tenantID, i)
	if err != nil {
		return err
	}
	// Writing comes before looking for edits, unless the check is far behind.
	if i.checkDue(s.now()) && (len(due) == 0 || i.checkLate(s.now())) {
		return s.check(ctx, tenantID, i, c.client, have)
	}
	started, refused, wrote := time.Now(), 0, false
	recent, err := s.writtenLastMinute(ctx, tenantID, instanceID)
	if err != nil {
		return err
	}
	for n, w := range due {
		if n+recent >= i.Settings.MaxWritesPerMinutes || time.Since(started) > passTime || ctx.Err() != nil {
			break
		}
		// Switching off and a lapsed license stop before the next record.
		if i, err = (Reader{s.Store}).Instance(ctx, tenantID, instanceID); err != nil || !s.mayWrite(i) {
			return err
		}
		previous, existed := have[w.ItemID]
		item, err := s.syncItem(ctx, tenantID, i, c.client, w, previous, all, have)
		var ce *callError
		if errors.As(err, &ce) {
			if ce.instance {
				return s.pause(ctx, tenantID, i, ce)
			}
			item.Status, item.Error, item.Digest = StatusFailed, ce.words, w.Digest
			item.RetryAt = ptr(s.now().Add(itemRetry))
			refused++
		} else if err != nil {
			var said refusal
			if !errors.As(err, &said) {
				return err
			}
			item.Status, item.Error, item.Digest = StatusFailed, said.sentence, w.Digest
			item.RetryAt = ptr(s.now().Add(itemRetry))
		} else {
			refused, wrote = 0, true
		}
		have[w.ItemID] = item
		if err := s.record(ctx, tenantID, EventItemRecorded, item); err != nil {
			return err
		}
		if err := s.tell(ctx, tenantID, i, previous, existed, item); err != nil {
			return err
		}
		if refused >= refusalsInARow {
			return s.pause(ctx, tenantID, i, &callError{words: item.Error, instance: true})
		}
	}
	if wrote {
		return s.record(ctx, tenantID, EventInstanceState, InstanceStateRecorded{InstanceID: i.ID, LastSuccessAt: ptr(s.now()),
			CheckedAt: i.CheckedAt, CheckCursor: i.checkCursor})
	}
	return nil
}

func ptr[T any](v T) *T { return &v }

// mayWrite holds while the instance is on, not paused and licensed.
func (s *Service) mayWrite(i Instance) bool {
	return i.State == StateEnabled && s.licensed() && (i.PausedUntil == nil || !i.PausedUntil.After(s.now()))
}

func (i Instance) checkDue(now time.Time) bool {
	return i.checkCursor != "" || i.CheckedAt == nil || now.Sub(*i.CheckedAt) >= time.Duration(i.Settings.CheckMinutes)*time.Minute
}

// checkLate holds once a check is a whole interval overdue, so that a steady
// stream of changes cannot put it off for ever.
func (i Instance) checkLate(now time.Time) bool {
	return i.CheckedAt != nil && now.Sub(*i.CheckedAt) >= 2*time.Duration(i.Settings.CheckMinutes)*time.Minute
}

func (s *Service) writtenLastMinute(ctx context.Context, tenantID, instanceID string) (int, error) {
	var n int
	err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM cmdb_sync_items WHERE tenant_id = $1 AND instance_id = $2 AND updated_at > $3`,
			tenantID, instanceID, s.now().Add(-time.Minute)).Scan(&n)
	})
	return n, err
}

// pause stops the writing to an instance that would refuse or miss every
// record, for as long as it asks or for longer each time.
func (s *Service) pause(ctx context.Context, tenantID string, i Instance, cause *callError) error {
	wait := cause.retryAfter
	step := i.backoffStep
	if wait == 0 {
		wait = min(backoffFirst<<min(step, 10), backoffMost)
		step++
	}
	return s.record(ctx, tenantID, EventInstanceState, InstanceStateRecorded{InstanceID: i.ID, PausedUntil: ptr(s.now().Add(wait)),
		LastError: cause.words, BackoffStep: step, LastSuccessAt: i.LastSuccessAt, CheckedAt: i.CheckedAt, CheckCursor: i.checkCursor})
}

// syncItem brings one record up to date and reads it back. It returns the record
// to keep, also when it returns an error.
func (s *Service) syncItem(ctx context.Context, tenantID string, i Instance, c *client, w wanted, item Item, all []wanted, have map[string]Item) (Item, error) {
	item.InstanceID, item.ItemID, item.CertificateID, item.Fingerprint, item.Name = i.ID, w.ItemID, w.CertificateID, w.Fingerprint, w.Name
	item.Error, item.Note, item.RetryAt, item.Decision = "", "", nil, nil
	if item.Status == "" {
		item.Status = StatusFailed
	}
	values, err := (Reader{s.Store}).columns(ctx, tenantID, i.Settings, w)
	if err != nil {
		return item, err
	}
	key := correlation(tenantID, w.ItemID)
	values[correlationField] = key
	fields := append([]string{"sys_id", "sys_mod_count", correlationField}, i.Settings.owned()...)

	byKey, err := c.find(ctx, correlationField+"="+key, fields, 3)
	if err != nil {
		return item, err
	}
	if len(byKey) > 1 || (len(byKey) == 1 && item.SysID != "" && byKey[0]["sys_id"] != item.SysID) {
		return s.duplicate(item, w, "More than one record carries trstctl's key "+key+": "+names(byKey, item.SysID)+
			". Remove the copies or clear their correlation_id."), nil
	}
	var remote map[string]string
	switch {
	case item.SysID != "":
		record, found, err := c.get(ctx, item.SysID, fields)
		if err != nil {
			return item, err
		}
		if !found {
			item.Status, item.Digest, item.Conflicts = StatusMissing, w.Digest, nil
			item.Error = "The record " + item.SysID + " is not there any more, or the integration user may not read it."
			return item, nil
		}
		remote = record
	case len(byKey) == 1:
		remote, item.SysID = byKey[0], byKey[0]["sys_id"]
	default:
		existing, err := c.byFingerprint(ctx, w.Lineage, w.Fingerprint, fields)
		if err != nil {
			return item, err
		}
		if len(existing) > 1 {
			return s.duplicate(item, w, "ServiceNow holds several records of this certificate: "+names(existing, "")+
				". Merge or remove the extra ones; trstctl does not add another."), nil
		}
		if len(existing) == 1 {
			if other := existing[0][correlationField]; other != "" && other != key {
				return s.duplicate(item, w, "The record "+existing[0]["sys_id"]+" of this certificate belongs to another key ("+other+")."), nil
			}
			remote, item.SysID = existing[0], existing[0]["sys_id"]
		}
	}
	if remote == nil {
		id, err := c.write(ctx, "", values)
		if err != nil {
			return item, err
		}
		item.SysID = id
		return s.verify(ctx, c, w, item, values, values, nil, fields, -1, all, have)
	}
	if !sysIDValue.MatchString(item.SysID) {
		return item, &callError{words: "ServiceNow's answer names no usable sys_id."}
	}
	changes, conflicts := item.compare(i.Settings, key, values, remote, s.now())
	item.Conflicts = conflicts
	before, err := strconv.Atoi(remote["sys_mod_count"])
	if err != nil {
		before = -1
	}
	if len(changes) > 0 {
		if _, err := c.write(ctx, item.SysID, changes); err != nil {
			return item, err
		}
	} else {
		before = -1
	}
	return s.verify(ctx, c, w, item, values, changes, remote, fields, before, all, have)
}

// compare decides, field by field, what may be written. A field that somebody
// changed since trstctl last wrote it is a conflict and is left as it is.
func (item *Item) compare(settings Settings, key string, values, remote map[string]string, now time.Time) (map[string]string, []Conflict) {
	changes := map[string]string{}
	var conflicts []Conflict
	for _, column := range append(settings.owned(), correlationField) {
		if _, kept := item.Kept[column]; kept {
			continue
		}
		have, want := remote[column], values[column]
		if same(have, want) {
			continue
		}
		base, written := item.Written[column]
		edited := written && !same(have, base)
		// A record that trstctl did not make: an empty field is free to fill,
		// a value that somebody else put there is theirs until a person says so.
		edited = edited || (!written && have != "")
		if edited {
			conflicts = append(conflicts, Conflict{Field: column, Ours: want, Theirs: have, SeenAt: now})
			continue
		}
		changes[column] = want
	}
	return changes, conflicts
}

// verify reads the record back and keeps what it says.
func (s *Service) verify(ctx context.Context, c *client, w wanted, item Item, values, changes, remote map[string]string,
	fields []string, modBefore int, all []wanted, have map[string]Item) (Item, error) {
	record := remote
	if len(changes) > 0 {
		read, found, err := c.get(ctx, item.SysID, fields)
		if err != nil {
			return item, err
		}
		if !found {
			return item, &callError{words: "ServiceNow accepted the write, but the integration user cannot read the record back. Give it the right to read this class."}
		}
		record = read
		if after, err := strconv.Atoi(record["sys_mod_count"]); err == nil && modBefore >= 0 && after > modBefore+1 {
			item.Note = "Somebody else changed this record while trstctl wrote it. Check its history in ServiceNow."
		}
	}
	conflicted := map[string]bool{}
	for _, conflict := range item.Conflicts {
		conflicted[conflict.Field] = true
	}
	if item.Written == nil {
		item.Written = map[string]string{}
	} else {
		item.Written = maps.Clone(item.Written)
	}
	var differs []string
	for column, want := range values {
		if _, kept := item.Kept[column]; kept || conflicted[column] {
			continue
		}
		item.Written[column] = record[column]
		if !same(record[column], want) {
			differs = append(differs, fmt.Sprintf("%s is %q, not %q", column, record[column], want))
		}
	}
	item.Digest = w.Digest
	if len(differs) > 0 {
		sort.Strings(differs)
		return item, &callError{words: "ServiceNow accepted the write but kept something else: " + bounded(strings.Join(differs, "; "), saidLimit) +
			". A rule of the instance or a missing field right changed it."}
	}
	item.SyncedAt = ptr(s.now())
	item.Status = StatusSynced
	if len(item.Conflicts) > 0 {
		item.Status = StatusConflict
	}
	return s.link(ctx, c, w, item, have)
}

// link joins a renewed certificate's record to the record of the one it replaced.
func (s *Service) link(ctx context.Context, c *client, w wanted, item Item, have map[string]Item) (Item, error) {
	older, ok := have[w.Predecessor]
	if c.settings.RelationType == "" || !ok || older.SysID == "" || item.RelatedTo == older.SysID {
		return item, nil
	}
	if err := c.relate(ctx, item.SysID, older.SysID); err != nil {
		return item, err
	}
	item.RelatedTo = older.SysID
	return item, nil
}

// byFingerprint looks for records of the certificate that trstctl has not
// marked, such as one that the certificate export or a discovery made. The
// current certificate is looked for first, then what it replaced.
func (c *client) byFingerprint(ctx context.Context, lineage []string, current string, fields []string) ([]map[string]string, error) {
	column := ""
	for _, f := range c.settings.Fields {
		if f.Value == "fingerprint" {
			column = f.Column
		}
	}
	if column == "" {
		return nil, nil
	}
	found, err := c.find(ctx, column+"="+current, fields, 3)
	if err != nil || len(found) > 0 {
		return found, err
	}
	older := slices.DeleteFunc(slices.Clone(lineage), func(f string) bool { return f == current })
	if len(older) == 0 {
		return nil, nil
	}
	return c.find(ctx, column+"IN"+strings.Join(older[max(0, len(older)-20):], ","), fields, 3)
}

func names(records []map[string]string, more string) string {
	var ids []string
	if more != "" {
		ids = append(ids, more)
	}
	for _, r := range records {
		if r["sys_id"] != more {
			ids = append(ids, r["sys_id"])
		}
	}
	return strings.Join(ids, ", ")
}

func (s *Service) duplicate(item Item, w wanted, why string) Item {
	item.Status, item.Digest, item.Error = StatusDuplicate, w.Digest, why
	item.RetryAt = ptr(s.now().Add(itemRetry))
	return item
}

// check reads the records that are up to date and reports what somebody changed
// or deleted since. It writes nothing to ServiceNow. It reads in batches and goes
// on in the next pass from where this one stopped.
func (s *Service) check(ctx context.Context, tenantID string, i Instance, c *client, have map[string]Item) error {
	var ids []string
	for id, item := range have {
		followed := item.Status == StatusSynced || item.Status == StatusConflict || item.Status == StatusMissing
		if followed && item.SysID != "" && id > i.checkCursor {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	started, cursor := time.Now(), ""
	for len(ids) > 0 {
		batch := ids[:min(len(ids), checkBatch)]
		ids = ids[len(batch):]
		if err := s.checkRecords(ctx, tenantID, i, c, have, batch); err != nil {
			var ce *callError
			if errors.As(err, &ce) {
				return s.pause(ctx, tenantID, i, ce)
			}
			return err
		}
		if len(ids) > 0 && (time.Since(started) > passTime || ctx.Err() != nil) {
			cursor = batch[len(batch)-1]
			break
		}
	}
	state := InstanceStateRecorded{InstanceID: i.ID, LastSuccessAt: i.LastSuccessAt, CheckedAt: i.CheckedAt, CheckCursor: cursor}
	if cursor == "" {
		state.CheckedAt = ptr(s.now())
	}
	return s.record(ctx, tenantID, EventInstanceState, state)
}

func (s *Service) checkRecords(ctx context.Context, tenantID string, i Instance, c *client, have map[string]Item, ids []string) error {
	sysIDs := make([]string, 0, len(ids))
	for _, id := range ids {
		sysIDs = append(sysIDs, have[id].SysID)
	}
	found, err := c.find(ctx, "sys_idIN"+strings.Join(sysIDs, ","), append([]string{"sys_id", correlationField}, i.Settings.owned()...), len(sysIDs))
	if err != nil {
		return err
	}
	bySys := map[string]map[string]string{}
	for _, r := range found {
		bySys[r["sys_id"]] = r
	}
	for _, id := range ids {
		previous := have[id]
		if previous.Status == StatusMissing && bySys[previous.SysID] == nil {
			continue
		}
		item, changed := previous.observe(bySys[previous.SysID], s.now())
		if !changed {
			continue
		}
		if err := s.record(ctx, tenantID, EventItemRecorded, item); err != nil {
			return err
		}
		if err := s.tell(ctx, tenantID, i, previous, true, item); err != nil {
			return err
		}
	}
	return nil
}

// observe compares a record with what trstctl last read back. A nil record is
// one that is gone.
func (item Item) observe(remote map[string]string, now time.Time) (Item, bool) {
	item.Decision = nil
	if remote == nil {
		item.Status, item.Conflicts = StatusMissing, nil
		item.Error = "The record " + item.SysID + " is not there any more, or the integration user may not read it."
		return item, true
	}
	// A record that was restored, or that may be read again, is followed again.
	returned := item.Status == StatusMissing
	if returned {
		item.Error = ""
	}
	open := map[string]Conflict{}
	for _, c := range item.Conflicts {
		open[c.Field] = c
	}
	var conflicts []Conflict
	changed := returned
	for column, base := range item.Written {
		if _, kept := item.Kept[column]; kept {
			continue
		}
		before, was := open[column]
		delete(open, column)
		if same(remote[column], base) {
			changed = changed || was
			continue
		}
		if was && before.Theirs == remote[column] {
			conflicts = append(conflicts, before)
			continue
		}
		changed = true
		conflicts = append(conflicts, Conflict{Field: column, Ours: base, Theirs: remote[column], SeenAt: now})
	}
	// A conflict on a field that trstctl never wrote ends when somebody sets
	// trstctl's value there.
	for column, c := range open {
		if same(remote[column], c.Ours) {
			item.Written = maps.Clone(item.Written)
			if item.Written == nil {
				item.Written = map[string]string{}
			}
			item.Written[column], changed = remote[column], true
			continue
		}
		conflicts = append(conflicts, c)
	}
	sort.Slice(conflicts, func(a, b int) bool { return conflicts[a].Field < conflicts[b].Field })
	item.Conflicts = conflicts
	item.Status = StatusSynced
	if len(conflicts) > 0 {
		item.Status = StatusConflict
	}
	return item, changed
}

// tell sends a notification when a record starts to need a person.
func (s *Service) tell(ctx context.Context, tenantID string, i Instance, previous Item, existed bool, item Item) error {
	var what []string
	switch item.Status {
	case StatusConflict:
		for _, c := range item.Conflicts {
			what = append(what, c.Field+"="+c.Theirs)
		}
	case StatusDuplicate, StatusMissing:
		what = []string{item.Status}
	default:
		return nil
	}
	if existed && previous.Status == item.Status && slices.EqualFunc(previous.Conflicts, item.Conflicts, func(a, b Conflict) bool {
		return a.Field == b.Field && a.Theirs == b.Theirs
	}) {
		return nil
	}
	detail := item.Error
	if item.Status == StatusConflict {
		fields := make([]string, 0, len(item.Conflicts))
		for _, c := range item.Conflicts {
			fields = append(fields, c.Field)
		}
		detail = "Somebody changed " + strings.Join(fields, ", ") + " in ServiceNow. trstctl left the change in place."
	}
	key := "cmdb-sync:" + crypto.SHA256Hex([]byte(i.ID+"\x00"+item.ItemID+"\x00"+strings.Join(what, "\x00")))
	payload, err := json.Marshal(notify.Alert{Kind: notify.KindCMDBConflict, TenantID: tenantID, OperationID: key,
		CertificateID: item.CertificateID, Subject: item.Name, Severity: notify.AlertSeverityWarning,
		Detail: "ServiceNow " + i.Settings.Name + ": " + detail + " Open ServiceNow sync to decide."})
	if err != nil {
		return err
	}
	return s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := s.Outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{TenantID: tenantID,
			Destination: notify.DestinationResponse, IdempotencyKey: key, Payload: payload})
		return err
	})
}

// Destination is the outbox destination of a pass.
const Destination = "cmdb_sync.pass"

// passCommand is the outbox payload: which instance to bring up to date. What
// is written is decided when it runs.
type passCommand struct {
	InstanceID string `json:"instance_id"`
}

// Schedule queues a pass for an instance that has something to do and none
// waiting. Writes to one instance are one queue; instances do not wait for each
// other.
func (s *Service) Schedule(ctx context.Context, tenantID string, i Instance) error {
	if !s.mayWrite(i) {
		return nil
	}
	if !i.checkDue(s.now()) {
		due, _, _, err := s.due(ctx, tenantID, i)
		if err != nil || len(due) == 0 {
			return err
		}
		recent, err := s.writtenLastMinute(ctx, tenantID, i.ID)
		if err != nil || recent >= i.Settings.MaxWritesPerMinutes {
			return err
		}
	}
	payload, err := json.Marshal(passCommand{InstanceID: i.ID})
	if err != nil {
		return err
	}
	lane := Destination + ":" + i.ID
	return s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "cmdb-sync\x1f"+tenantID+"\x1f"+i.ID); err != nil {
			return err
		}
		var waiting bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM outbox WHERE tenant_id = $1 AND destination = $2 AND effect_lane = $3
			AND status IN ('pending', 'processing'))`, tenantID, Destination, lane).Scan(&waiting); err != nil || waiting {
			return err
		}
		_, err := s.Outbox.Enqueue(ctx, tx, orchestrator.Entry{TenantID: tenantID, Destination: Destination, EffectLane: lane,
			IdempotencyKey: "cmdb-sync-pass:" + uuid.NewString(), Payload: payload})
		return err
	})
}
