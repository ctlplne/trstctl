// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/google/uuid"
)

// Host workers can use different profiles for the same files. Reject overlaps
// instead of letting a second deploy save a still-unverified predecessor.
var activatingPaths sync.Map

type localActivation struct {
	family string
	*localOps
	files     []*activationFile
	published bool
	failed    *failedAction
}

// failedAction is the host action that failed after the new files were in place.
type failedAction struct {
	name string
	args []string
}

type activationFile struct {
	root           *os.Root
	clean, rel     string
	staged, backup string
	next, prior    os.FileInfo
	installed      bool
}

func (o *localOps) activate(ctx context.Context, c Connector, sb *sandbox, dep Deployment) (err error) {
	batch := &localActivation{localOps: o, family: c.Name()}
	sb.ops = batch
	commit := false
	defer func() {
		cleanup := batch.finish(commit)
		if cleanup != nil {
			err = errors.Join(err, cleanup)
		}
		// A files destination can restart its service, so a failed action may
		// have left it down. With the previous files back, run it once more.
		if cleanup == nil && batch.family == "files" && batch.failed != nil {
			if again := o.ExecContext(context.WithoutCancel(ctx), batch.failed.name, batch.failed.args); again != nil {
				err = fmt.Errorf("%w (the previous files are back, and the action failed again with them: %v)", err, again)
			} else {
				err = fmt.Errorf("%w (the previous files are back, and the action succeeded with them)", err)
			}
		}
	}()
	if err := c.Deploy(ctx, sb, dep); err != nil {
		return err
	}
	// A watched Elasticsearch pair has no activation command. Stage both
	// files before the first rename. The host owns rollback even when the
	// connector exits early. Zero writes means an unchanged pair. A files
	// destination without actions is watched by its service in the same way.
	if batch.family == "elasticsearch" || batch.family == "files" && !batch.published {
		if len(batch.files) == 0 {
			return nil
		}
		if err := batch.publish(ctx); err != nil {
			return err
		}
	}
	if !batch.published {
		return errors.New("connector: missing local configuration check")
	}
	commit = true
	if o.written != nil {
		paths := make([]string, len(batch.files))
		for i, f := range batch.files {
			paths[i] = f.clean
		}
		o.written(paths)
	}
	return nil
}

func (a *localActivation) WriteFile(path string, data []byte) error {
	return atPath(path, a.stage(path, data))
}

// WriteFiles stages each file like WriteFile; publish installs the whole set.
func (a *localActivation) WriteFiles(files []FileWrite) error {
	for _, f := range files {
		if err := a.WriteFile(f.Path, f.Data); err != nil {
			return err
		}
	}
	return nil
}

func (a *localActivation) stage(path string, data []byte) error {
	if a.published {
		return errors.New("connector: unexpected write after configuration check")
	}
	clean, err := a.allowedPath(path)
	if err != nil {
		return err
	}
	root, rel, err := a.openConfined(clean)
	if err != nil {
		return err
	}
	if _, busy := activatingPaths.LoadOrStore(clean, struct{}{}); busy {
		_ = root.Close()
		return fmt.Errorf("connector: activation already in progress for %q", clean)
	}
	f := &activationFile{root: root, clean: clean, rel: rel}
	a.files = append(a.files, f)
	// A same-directory link retains the exact previous inode, permissions
	// and owner without reading private key bytes into the connector.
	f.prior, err = root.Lstat(rel)
	if err == nil {
		if !f.prior.Mode().IsRegular() {
			return refusedPath("connector: cannot replace non-regular file %q", clean)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	} else {
		f.prior = nil
	}
	// Decided before the first link or rename: the agent either can keep the
	// owner of every file it replaces, or it replaces none.
	access, err := a.stagedAccess(root, rel, clean, data, f.prior)
	if err != nil {
		return err
	}
	if f.prior != nil {
		backup := filepath.Join(filepath.Dir(rel), ".trstctl-previous-"+uuid.NewString())
		if err := root.Link(rel, backup); err != nil {
			return fmt.Errorf("connector: preserve previous file: %w", err)
		}
		f.backup = backup
		if err := f.check(backup, f.prior); err != nil {
			return err
		}
	}
	f.staged, err = stageCredential(root, rel, data, access)
	if err != nil {
		return err
	}
	f.next, err = root.Lstat(f.staged)
	return err
}

// check refuses to clobber an operator's intervening replacement. A nil
// expected file means the path was absent before the first install.
func (f *activationFile) check(path string, expected os.FileInfo) error {
	found, err := f.root.Lstat(path)
	if expected == nil && errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if expected == nil || !found.Mode().IsRegular() || !os.SameFile(found, expected) ||
		found.Mode() != expected.Mode() || !sameFileOwner(found, expected) || found.Size() != expected.Size() || !found.ModTime().Equal(expected.ModTime()) {
		return fmt.Errorf("connector: file %q changed during activation", path)
	}
	return nil
}

func (a *localActivation) ExecContext(ctx context.Context, name string, args []string) error {
	if err := a.publish(ctx); err != nil {
		return err
	}
	err := a.localOps.ExecContext(ctx, name, args)
	if err != nil {
		a.failed = &failedAction{name: name, args: append([]string(nil), args...)}
	}
	return err
}

func (a *localActivation) publish(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !a.published {
		if len(a.files) == 0 {
			return errors.New("connector: missing staged credentials")
		}
		for _, f := range a.files {
			if err := errors.Join(f.check(f.rel, f.prior), f.check(f.staged, f.next)); err != nil {
				return err
			}
		}
		// Nothing slow between two renames: a service may read the files at any
		// moment, and they are only valid together.
		for _, f := range a.files {
			if err := f.root.Rename(f.staged, f.rel); err != nil {
				return atPath(f.clean, err)
			}
			f.staged, f.installed = "", true
		}
		for _, f := range a.files {
			if err := syncLocalDirectory(filepath.Dir(f.clean)); err != nil {
				return err
			}
		}
		a.published = true
	}
	return nil
}

func (a *localActivation) finish(commit bool) error {
	var result error
	for i := len(a.files) - 1; i >= 0; i-- {
		f := a.files[i]
		err := errors.Join(f.finish(commit), syncLocalDirectory(filepath.Dir(f.clean)), f.root.Close())
		if err != nil {
			result = errors.Join(result, fmt.Errorf("connector: activation cleanup for %q: %w", f.clean, err))
		}
	}
	for _, f := range a.files {
		activatingPaths.Delete(f.clean)
	}
	return result
}

func (f *activationFile) finish(commit bool) error {
	if f.installed && !commit {
		// Keep the recovery link if restoration fails. Do not hide that
		// failure behind the original validation or reload error.
		if err := f.check(f.rel, f.next); err != nil {
			return err
		}
		if f.backup == "" {
			return f.root.Remove(f.rel)
		}
		if err := f.check(f.backup, f.prior); err != nil {
			return err
		}
		return f.root.Rename(f.backup, f.rel)
	}
	var err error
	if f.staged != "" {
		err = f.root.Remove(f.staged)
	}
	if f.backup != "" {
		err = errors.Join(err, f.root.Remove(f.backup))
	}
	return err
}
