// SPDX-License-Identifier: LicenseRef-trstctl-EE

package pamsearch

import (
	"encoding/json"

	"trstctl.com/trstctl/internal/agent/accessgateway"
)

// Line is one line of a recording as an operator reads it, masked. Source is
// command, sql, request, index, output or result.
type Line struct {
	AtMillis     int64
	Source, Kind string
	Text         string
}

// Lines reads recordings page by page into lines. Its zero value is ready; one
// value reads one recording. It never reads the typed-input stream.
type Lines struct {
	partial map[string]*recordingPartialLine
}

// Read calls emit for each line of a page until emit returns false.
func (l *Lines) Read(frames []json.RawMessage, emit func(Line) bool) bool {
	if l.partial == nil {
		l.partial = map[string]*recordingPartialLine{}
	}
	return recordingSearchLines(frames, l.partial, masked(emit))
}

// Flush emits the lines still open at the recording's end.
func (l *Lines) Flush(emit func(Line) bool) bool { return flushRecordingLines(l.partial, masked(emit)) }

func masked(emit func(Line) bool) func(recordingSearchLine) bool {
	return func(line recordingSearchLine) bool {
		return emit(Line{AtMillis: line.atMillis, Source: line.source, Kind: line.kind, Text: accessgateway.MaskText(line.text)})
	}
}
