// SPDX-License-Identifier: BUSL-1.1

// Package servicelog keeps what the agent says when it runs with no console:
// as a Windows service it has no standard output, so its lines go to a file of
// bounded size and the events that matter go to the Windows event log.
package servicelog

import (
	"bufio"
	"errors"
	"io"
	"log"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// DefaultMaxBytes bounds the log file. One older file is kept beside it.
const DefaultMaxBytes = 10 << 20

// File is a log file of bounded size. When it is full, its content moves to
// the same name with ".1" and it starts again.
type File struct {
	mu   sync.Mutex
	path string
	max  int64
	f    *os.File
	size int64
}

// OpenFile opens or continues the log at path.
func OpenFile(path string, maxBytes int64) (*File, error) {
	// Not O_APPEND: on Windows such a handle cannot be truncated.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 G703 -- fixed name in the agent's own log folder (CWE-22)
	if err != nil {
		return nil, err
	}
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &File{path: path, max: maxBytes, f: f, size: size}, nil
}

// Path is where the log is.
func (l *File) Path() string { return l.path }

// Write appends p, after making room for it.
func (l *File) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.size > 0 && l.size+int64(len(p)) > l.max {
		if err := l.rotate(); err != nil {
			return 0, err
		}
	}
	n, err := l.f.Write(p)
	l.size += int64(n)
	return n, err
}

// rotate copies rather than renames: Windows refuses to rename a file that
// somebody has open, and the log has to stay bounded all the same.
func (l *File) rotate() error {
	copyErr := copyTo(l.path, l.path+".1")
	if err := l.f.Truncate(0); err != nil {
		return errors.Join(copyErr, err)
	}
	if _, err := l.f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	l.size = 0
	return nil
}

func copyTo(src, dst string) error {
	in, err := os.Open(src) // #nosec G304 -- the log itself (CWE-22)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- the older log beside it (CWE-22)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	return errors.Join(err, out.Close())
}

// Close closes the file.
func (l *File) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}

var (
	urlUser  = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^/\s"'@]+@`)
	urlQuery = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://[^\s"'?#]+)[?#][^\s"']*`)
)

// Scrub removes what an address in a line may carry as a secret: the user part
// and the query.
func Scrub(line string) string {
	return urlQuery.ReplaceAllString(urlUser.ReplaceAllString(line, "$1"), "$1?…")
}

// Capture takes over the process's standard output and standard error.
type Capture struct {
	r, w           *os.File
	stdout, stderr *os.File
	done           chan struct{}
	mu             sync.Mutex
	last           string
}

// maxLine bounds one line; a longer one is written in parts.
const maxLine = 32 << 10

// Redirect sends every further line of standard output and standard error to
// dst, each with the time in front, until Close.
func Redirect(dst io.Writer, now func() time.Time) (*Capture, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	c := &Capture{r: r, w: w, stdout: os.Stdout, stderr: os.Stderr, done: make(chan struct{})}
	os.Stdout, os.Stderr = w, w
	log.SetOutput(w)
	go c.copy(dst, now)
	return c, nil
}

func (c *Capture) copy(dst io.Writer, now func() time.Time) {
	defer close(c.done)
	in := bufio.NewReaderSize(c.r, maxLine)
	for {
		raw, err := in.ReadSlice('\n')
		if line := strings.TrimRight(string(raw), "\r\n"); line != "" {
			line = Scrub(line)
			c.mu.Lock()
			c.last = line
			c.mu.Unlock()
			// A line that the disk does not take is lost; the agent goes on.
			_, _ = io.WriteString(dst, now().UTC().Format(time.RFC3339)+" "+line+"\n")
		}
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return
		}
	}
}

// LastLine is the newest line, which names the reason when the program is
// about to end with an error.
func (c *Capture) LastLine() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.last
}

// Close writes what is still under way and gives the streams back.
func (c *Capture) Close() {
	os.Stdout, os.Stderr = c.stdout, c.stderr
	log.SetOutput(c.stderr)
	_ = c.w.Close()
	select {
	case <-c.done:
	case <-time.After(5 * time.Second): // a child process still holds the pipe
	}
	_ = c.r.Close()
}
