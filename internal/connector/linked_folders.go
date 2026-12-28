// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"trstctl.com/trstctl/internal/crypto/fsatomic"
)

// The agent may run as root and serve several services below one approved root.
// An account that can change a folder on the way to its own certificate can put a
// link to another service's folder there. The host therefore remembers where each
// folder that it was given led, and refuses a link that was not there before.

// FolderMemory is where each delivered folder led when the host last used it.
type FolderMemory struct {
	mu   sync.Mutex
	path string // empty keeps the memory for this process only
	led  map[string]string
}

// OpenFolderMemory reads the memory that path holds. An empty path keeps it in
// memory only.
func OpenFolderMemory(path string) (*FolderMemory, error) {
	m := &FolderMemory{path: path, led: map[string]string{}}
	if path == "" {
		return m, nil
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- a fixed name inside the agent's own state folder (CWE-22)
	if errors.Is(err, fs.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &m.led); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *FolderMemory) lookup(folder string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	to, ok := m.led[folder]
	return to, ok
}

func (m *FolderMemory) remember(folder, to string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.led[folder] == to {
		return nil
	}
	m.led[folder] = to
	if m.path == "" {
		return nil
	}
	raw, err := json.Marshal(m.led)
	if err != nil {
		return err
	}
	return replaceFile(m.path, raw)
}

// replaceFile writes a file of the agent's own state folder in one step.
func replaceFile(path string, data []byte) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".linked-folders-*") // #nosec G304 -- the agent's own state folder (CWE-22)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(tmp.Name()))
		}
	}()
	_, err = tmp.Write(data)
	if err = errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return fsatomic.SyncDirectory(filepath.Dir(path))
}

// folderLink is a link on the way to a folder, by the real name of the folder
// that holds it.
type folderLink struct{ path, to string }

// linksOnTheWay lists the links that lead to folder, without those on the way to
// an approved root itself: those are how the machine or the profile names it.
func linksOnTheWay(folder string, roots []string) ([]folderLink, error) {
	volume := filepath.VolumeName(folder)
	at := volume + string(filepath.Separator)
	var links []folderLink
	for _, part := range strings.Split(strings.TrimPrefix(folder, at), string(filepath.Separator)) {
		if part == "" {
			continue
		}
		next := filepath.Join(at, part)
		info, err := os.Lstat(next)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			at = next
			continue
		}
		to, err := filepath.EvalSymlinks(next)
		if err != nil {
			return nil, err
		}
		above := func(root string) bool { return at != root && within(root, at) }
		if !slices.ContainsFunc(roots, above) || !slices.ContainsFunc(roots, func(root string) bool { return within(root, to) }) {
			links = append(links, folderLink{path: next, to: to})
		}
		at = to
	}
	return links, nil
}

// within says whether path is folder or lies below it.
func within(path, folder string) bool {
	rel, err := filepath.Rel(folder, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// checkLinks refuses a named folder that is reached through a link which was not
// there before. named is the folder as the destination names it, resolved where
// it leads now. A link that the host profile names may lead anywhere inside the
// approved roots.
func (o *localOps) checkLinks(named, resolved string) error {
	links, err := linksOnTheWay(named, o.roots)
	if err != nil {
		return err
	}
	links = slices.DeleteFunc(links, func(link folderLink) bool {
		return slices.ContainsFunc(o.allowedLinks, func(allowed string) bool { return within(link.path, allowed) })
	})
	if len(links) > 0 {
		before, known := o.folders.lookup(named)
		switch {
		case known && before != resolved:
			return refusedPath("connector: %q is reached through a link that was not there before: %s now leads to %s, and it led to %s. "+
				"Nothing was read or written. Put the folder back, or, when the link is meant to be there, name it in allowed_links in the host profile",
				named, links[0].path, links[0].to, before)
		case !known && !o.delivered && slices.ContainsFunc(links, func(link folderLink) bool { return !administratorOnly(link.path) }):
			return refusedPath("connector: %q is reached through a link that an account other than root can change: %s leads to %s. "+
				"Nothing was read or written. Name the real folder in the destination, or name the link in allowed_links in the host profile",
				named, links[0].path, links[0].to)
		}
		o.tellLink(named, links[0])
	}
	return o.folders.remember(named, resolved)
}

// tellLink says once for each run of the program, and to the job's report, that
// a destination is reached through a link that the profile does not name.
func (o *localOps) tellLink(named string, link folderLink) {
	note := "The folder " + named + " is reached through the link " + link.path + ", which leads to " + link.to +
		". The agent keeps to that folder and refuses another one. Name the link in allowed_links in the host profile, or name the real folder in the destination."
	if _, seen := toldLinks.LoadOrStore(note, true); !seen {
		log.Printf("trstctl-agent: %q", note)
	}
	o.notes.add(note)
}

var toldLinks sync.Map

// LinkNotes collects what one job has to tell its operator about linked folders.
type LinkNotes struct {
	mu    sync.Mutex
	notes []string
}

func (n *LinkNotes) add(note string) {
	if n == nil {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if !slices.Contains(n.notes, note) {
		n.notes = append(n.notes, note)
	}
}

// AppendTo adds the notes to the detail of a job's report.
func (n *LinkNotes) AppendTo(detail string) string {
	if n == nil {
		return detail
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return strings.TrimSpace(strings.Join(append([]string{detail}, n.notes...), " "))
}
