// SPDX-License-Identifier: BUSL-1.1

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
		// An uncertain create without a sys_id can be looked up again.
		// A known, deleted record needs an explicit recreate decision.
		return i.SysID == "" && (i.RetryAt == nil || !i.RetryAt.After(now))
	case StatusFailed, StatusDuplicate:
		return i.RetryAt == nil || !i.RetryAt.After(now)
	}
	return i.Digest != w.Digest
}

// Pass writes what is behind for one instance, in the order the changes
// happened, within the limits that the instance states. It does nothing for an
// instance that is off or paused.
func (s *Service) Pass(ctx context.Context, tenantID, instanceID string) error {
	return s.pass(ctx, tenantID, instanceID, "")
}

func (s *Service) pass(ctx context.Context, tenantID, instanceID, queuedApproval string) error {
	i, err := (Reader{s.Store}).Instance(ctx, tenantID, instanceID)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	authority, err := s.writeAuthority(ctx, tenantID, i)
	if err != nil || authority == "" || !s.mayWrite(i) || (queuedApproval != "" && authority != queuedApproval) {
		return err
	}
	d := delivery{Service: s, tenantID: tenantID, approved: i, approvalID: authority}
	err = d.run(ctx)
	if errors.Is(err, errDeliveryStopped) {
		return nil
	}
	return err
}

func (d *delivery) run(ctx context.Context) error {
	tenantID, instanceID, i := d.tenantID, d.approved.ID, d.approved
	enabledAt := *i.EnabledAt
	c, err := d.client(ctx, tenantID, i)
	if err != nil {
		var said refusal
		if errors.As(err, &said) {
			return d.pause(ctx, i, &callError{words: said.sentence, instance: true})
		}
		return err
	}
	defer c.close()
	due, _, have, err := d.due(ctx, tenantID, i)
	if err != nil {
		return err
	}
	// Writing comes before looking for edits, unless the check is far behind.
	if i.checkDue(d.now()) && (len(due) == 0 || i.checkLate(d.now())) {
		return d.check(ctx, i, c.client, have)
	}
	approved := i.Settings.digest()
	started, refused, wrote := time.Now(), 0, false
	recent, err := d.writtenLastMinute(ctx, tenantID, instanceID)
	if err != nil {
		return err
	}
	for n, w := range due {
		if n+recent >= i.Settings.MaxWritesPerMinutes || time.Since(started) > passTime || ctx.Err() != nil {
			break
		}
		// Check the original approval again before every record.
		if i, err = (Reader{d.Store}).Instance(ctx, tenantID, instanceID); err != nil || !d.mayWrite(i) || i.EnabledAt == nil || !i.EnabledAt.Equal(enabledAt) || i.Settings.digest() != approved {
			return err
		}
		previous, existed := have[w.ItemID]
		item, err := d.syncItem(ctx, i, c.client, w, previous, have)
		var ce *callError
		if errors.As(err, &ce) {
			if ce.instance {
				return d.pause(ctx, i, ce)
			}
			item.Status, item.Error, item.Digest = StatusFailed, ce.words, w.Digest
			item.RetryAt = ptr(d.now().Add(itemRetry))
			refused++
		} else if err != nil {
			var said refusal
			if !errors.As(err, &said) {
				return err
			}
			item.Status, item.Error, item.Digest = StatusFailed, said.sentence, w.Digest
			item.RetryAt = ptr(d.now().Add(itemRetry))
		} else {
			refused, wrote = 0, true
		}
		have[w.ItemID] = item
		if err := d.recordItem(ctx, previous, existed, item); err != nil {
			return err
		}
		if refused >= refusalsInARow {
			return d.pause(ctx, i, &callError{words: item.Error, instance: true})
		}
	}
	if wrote {
		return d.recordState(ctx, InstanceStateRecorded{InstanceID: i.ID, LastSuccessAt: ptr(d.now()),
			CheckedAt: i.CheckedAt, CheckCursor: i.checkCursor})
	}
	return nil
}

func ptr[T any](v T) *T { return &v }

// mayWrite holds while the approved settings are current and the instance is active.
func (s *Service) mayWrite(i Instance) bool {
	return i.State == StateEnabled && i.Previewed && (i.PausedUntil == nil || !i.PausedUntil.After(s.now()))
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
func (d *delivery) pause(ctx context.Context, i Instance, cause *callError) error {
	wait := cause.retryAfter
	step := i.backoffStep
	if wait == 0 {
		wait = min(backoffFirst<<min(step, 10), backoffMost)
		step++
	}
	return d.recordState(ctx, InstanceStateRecorded{InstanceID: i.ID, PausedUntil: ptr(d.now().Add(wait)),
		LastError: cause.words, BackoffStep: step, LastSuccessAt: i.LastSuccessAt, CheckedAt: i.CheckedAt, CheckCursor: i.checkCursor})
}

// syncItem brings one record up to date and reads it back. It returns the record
// to keep, also when it returns an error.
func (d *delivery) syncItem(ctx context.Context, i Instance, c *client, w wanted, item Item, have map[string]Item) (Item, error) {
	item.InstanceID, item.ItemID, item.CertificateID, item.Fingerprint, item.Name = i.ID, w.ItemID, w.CertificateID, w.Fingerprint, w.Name
	item.Error, item.Note, item.RetryAt, item.Decision = "", "", nil, nil
	if item.Status == "" {
		item.Status = StatusFailed
	}
	values, err := (Reader{d.Store}).columns(ctx, d.tenantID, i.Settings, w)
	if err != nil {
		return item, err
	}
	key := correlation(d.tenantID, w.ItemID)
	values[correlationField] = key
	fields := i.Settings.recordFields()
	match, err := c.lookup(ctx, key, item.SysID, w, fields, pendingCreate(i, w, item))
	if err != nil {
		return item, err
	}
	switch match.status {
	case StatusDuplicate:
		return d.duplicate(item, w, match.note), nil
	case StatusMissing:
		item.Status, item.Digest, item.Conflicts, item.Error = StatusMissing, w.Digest, nil, match.note
		if item.SysID == "" {
			item.RetryAt = ptr(d.now().Add(itemRetry))
		}
		return item, nil
	}
	remote := match.record
	if remote == nil {
		err := d.create(ctx, w.ItemID, func() error {
			var err error
			item.SysID, err = c.write(ctx, "", values)
			if ce, ok := err.(*callError); err != nil && (!ok || !ce.refusedCreate()) {
				item.Status, item.Error = StatusMissing, uncertainCreate(key)
			}
			return err
		})
		if err != nil {
			return item, err
		}
		return d.verify(ctx, c, w, item, values, values, nil, fields, -1, have)
	}
	item.SysID = remote["sys_id"]
	if !sysIDValue.MatchString(item.SysID) {
		return item, &callError{words: "ServiceNow's answer names no usable sys_id."}
	}
	changes, conflicts := item.compare(i.Settings, key, values, remote, d.now())
	item.Conflicts = conflicts
	before, err := strconv.Atoi(remote["sys_mod_count"])
	if err != nil {
		before = -1
	}
	if len(changes) > 0 {
		if err := d.apply(ctx, func(Instance) error {
			_, err := c.write(ctx, item.SysID, changes)
			return err
		}); err != nil {
			return item, err
		}
	} else {
		before = -1
	}
	return d.verify(ctx, c, w, item, values, changes, remote, fields, before, have)
}

// Preview and delivery use the same identity checks. An empty record
// permits creation only when no hold (missing or duplicate) was returned.
type recordMatch struct {
	record       map[string]string
	status, note string
}

func pendingCreate(i Instance, w wanted, item Item) bool {
	return slices.Contains(i.pendingCreates, w.ItemID) || (item.SysID == "" && item.Status == StatusMissing)
}

func uncertainCreate(key string) string {
	return "ServiceNow may have created this record. Check the class and read permissions. If the record exists, verify its owner, restore correlation_id to " + key + " and sync again. Choose recreate only after confirming no record exists."
}

func (c *client) lookup(ctx context.Context, key, sysID string, w wanted, fields []string, pending bool) (recordMatch, error) {
	byKey, err := c.find(ctx, correlationField+"="+key, fields, 3)
	if err != nil {
		return recordMatch{}, err
	}
	if len(byKey) > 1 || len(byKey) == 1 && sysID != "" && byKey[0]["sys_id"] != sysID {
		return recordMatch{status: StatusDuplicate, note: "More than one record claims trstctl's key " + key + ": " + names(byKey, sysID) + ". Remove the copies or clear their correlation_id."}, nil
	}
	if sysID != "" {
		record, found, err := c.get(ctx, sysID, fields)
		if err != nil {
			return recordMatch{}, err
		}
		if !found {
			return recordMatch{status: StatusMissing, note: "The record " + sysID + " is not there any more, or the integration user may not read it."}, nil
		}
		// A stored sys_id alone is never permission to modify a reassigned
		// record, even if a previous field decision allowed an overwrite.
		if record[correlationField] != key {
			return recordMatch{status: StatusDuplicate, note: changedKey(sysID)}, nil
		}
		if len(byKey) == 0 {
			return recordMatch{}, &callError{words: "ServiceNow could not find the known record by correlation_id. Verify the field length and the integration user's read access."}
		}
		return recordMatch{record: record}, nil
	}
	if len(byKey) == 1 {
		return recordMatch{record: byKey[0]}, nil
	}
	if pending {
		return recordMatch{status: StatusMissing, note: uncertainCreate(key)}, nil
	}
	existing, err := c.byFingerprint(ctx, w.Lineage, w.Fingerprint, fields)
	if err != nil || len(existing) == 0 {
		return recordMatch{}, err
	}
	if len(existing) > 1 {
		return recordMatch{status: StatusDuplicate, note: "ServiceNow holds several records of this certificate: " + names(existing, "") + ". Merge or remove the extra ones before retrying."}, nil
	}
	if existing[0][correlationField] != "" {
		return recordMatch{status: StatusDuplicate, note: "The record " + existing[0]["sys_id"] + " of this certificate already has a correlation_id. Verify the owner in ServiceNow."}, nil
	}
	return recordMatch{record: existing[0]}, nil
}

func changedKey(id string) string {
	return "The correlation_id of record " + id + " no longer matches. Verify the owner in ServiceNow and restore the original key before syncing."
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
func (d *delivery) verify(ctx context.Context, c *client, w wanted, item Item, values, changes, remote map[string]string,
	fields []string, modBefore int, have map[string]Item) (Item, error) {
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
	if record[correlationField] != values[correlationField] {
		return item, &callError{words: "ServiceNow kept a different correlation_id. Check the field length, write permissions and business rules before retrying."}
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
		if !same(record[column], want) {
			differs = append(differs, fmt.Sprintf("%s is %q, not %q", column, record[column], want))
			continue
		}
		item.Written[column] = record[column]
	}
	item.Digest = w.Digest
	if len(differs) > 0 {
		sort.Strings(differs)
		return item, &callError{words: "ServiceNow accepted the write but kept something else: " + bounded(strings.Join(differs, "; "), saidLimit) +
			". A rule of the instance or a missing field right changed it."}
	}
	item, err := d.link(ctx, c, w, item, have)
	if err != nil {
		return item, err
	}
	item.SyncedAt = ptr(d.now())
	item.Status = StatusSynced
	if len(item.Conflicts) > 0 {
		item.Status = StatusConflict
	}
	return item, nil
}

// link joins a renewed certificate's record to the record of the one it replaced.
func (d *delivery) link(ctx context.Context, c *client, w wanted, item Item, have map[string]Item) (Item, error) {
	item.RelatedTo = ""
	older, ok := have[w.Predecessor]
	if c.settings.RelationType == "" || !ok {
		return item, nil
	}
	if older.SysID == "" || older.Status == StatusMissing {
		return item, &callError{words: "The previous certificate's record is unavailable. Restore that record or check read access before retrying the link."}
	}
	// A saved predecessor ID can outlive its owner. Read the target again
	// before linking, including when retrying a previously lost relationship.
	match, err := c.lookup(ctx, correlation(d.tenantID, w.Predecessor), older.SysID, w, c.settings.recordFields(), false)
	if err != nil {
		return item, err
	}
	if match.status != "" {
		return item, &callError{words: "Cannot link the previous certificate. " + match.note}
	}
	if err := c.relate(ctx, item.SysID, older.SysID, func(send func() error) error {
		return d.apply(ctx, func(Instance) error { return send() })
	}); err != nil {
		return item, err
	}
	item.RelatedTo = older.SysID
	return item, nil
}

// byFingerprint looks for records of the certificate that trstctl has not
// marked, such as one that the certificate export or a discovery made. The
// current certificate is looked for first, then what it replaced.
func (c *client) byFingerprint(ctx context.Context, lineage []string, current string, fields []string) ([]map[string]string, error) {
	column := c.settings.fingerprintColumn()
	if column == "" {
		return nil, nil
	}
	found, err := c.find(ctx, column+"="+current, fields, 3)
	if err != nil || len(found) > 1 {
		return found, err
	}
	// Keep each encoded URL short without losing the oldest renewals.
	// Stop only once we can already prove that adoption is ambiguous.
	older := slices.DeleteFunc(slices.Clone(lineage), func(f string) bool { return f == current })
	for batch := range slices.Chunk(older, 20) {
		rows, err := c.find(ctx, column+"IN"+strings.Join(batch, ","), fields, 3)
		if err != nil {
			return nil, err
		}
		found = append(found, rows...)
		if len(found) > 1 {
			break
		}
	}
	return found, nil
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
	item.Decision, item.Conflicts = nil, nil
	item.RetryAt = ptr(s.now().Add(itemRetry))
	return item
}

// check reads the records that are up to date and reports what somebody changed
// or deleted since. It writes nothing to ServiceNow. It reads in batches and goes
// on in the next pass from where this one stopped.
func (d *delivery) check(ctx context.Context, i Instance, c *client, have map[string]Item) error {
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
		// Each linked item needs a separate detail request. Check the time
		// budget after each such request while keeping other reads batched.
		if i.Settings.RelationType != "" {
			if n := slices.IndexFunc(batch, func(id string) bool { return have[id].RelatedTo != "" }); n >= 0 {
				batch = batch[:n+1]
			}
		}
		ids = ids[len(batch):]
		if err := d.checkRecords(ctx, i, c, have, batch); err != nil {
			var ce *callError
			if errors.As(err, &ce) {
				return d.pause(ctx, i, ce)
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
		state.CheckedAt = ptr(d.now())
	}
	return d.recordState(ctx, state)
}

func (d *delivery) checkRecords(ctx context.Context, i Instance, c *client, have map[string]Item, ids []string) error {
	sysIDs := make([]string, 0, len(ids))
	for _, id := range ids {
		sysIDs = append(sysIDs, have[id].SysID)
	}
	found, err := c.find(ctx, "sys_idIN"+strings.Join(sysIDs, ","), i.Settings.recordFields(), len(sysIDs))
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
		item, changed := previous.observe(bySys[previous.SysID], d.now())
		if remote := bySys[previous.SysID]; remote != nil && remote[correlationField] != correlation(d.tenantID, id) {
			item = d.duplicate(previous, wanted{Digest: previous.Digest}, changedKey(previous.SysID))
			changed = true
		} else if item.Status != StatusMissing && i.Settings.RelationType != "" && item.RelatedTo != "" {
			linked, err := c.hasRelation(ctx, item.SysID, item.RelatedTo)
			if err != nil {
				return err
			}
			if !linked {
				item.Status, item.RelatedTo = StatusFailed, ""
				item.Error = "The replacement link is missing in ServiceNow. The next retry will check again before writing."
				item.RetryAt = ptr(d.now().Add(itemRetry))
				changed = true
			}
		}
		if !changed {
			continue
		}
		if err := d.recordItem(ctx, previous, true, item); err != nil {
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
	ApprovalID string `json:"approval_id"`
}

// Schedule queues a pass for an instance that has something to do and none
// waiting. Writes to one instance are one queue; instances do not wait for each
// other.
func (s *Service) Schedule(ctx context.Context, tenantID string, i Instance) error {
	authority, err := s.writeAuthority(ctx, tenantID, i)
	if err != nil {
		return err
	}
	if authority == "" && i.State == StateEnabled {
		return s.suspendUnapproved(ctx, tenantID, i)
	}
	if authority == "" || !s.mayWrite(i) {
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
	payload, err := json.Marshal(passCommand{InstanceID: i.ID, ApprovalID: authority})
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
