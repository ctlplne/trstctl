// SPDX-License-Identifier: BUSL-1.1

package secretmigrate

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/secretjson"
)

func TestDotenvQuotedValueAllocatesOnlyForItsDecodedLength(t *testing.T) {
	value, consumed, err := doubleQuoted([]byte("v\"" + strings.Repeat("x", 1<<20)))
	if err != nil || consumed != 2 || string(value) != "v" {
		t.Fatalf("quoted value boundary: length=%d consumed=%d err=%v", len(value), consumed, err)
	}
	if cap(value) > 256 {
		t.Fatalf("quoted value retained excessive capacity: %d", cap(value))
	}
}

func TestDotenvLimitsEntriesBeforeBuildingTheMigration(t *testing.T) {
	content := []byte(strings.Repeat("A=\"\"\n", MaxObjects*2+1))
	if _, err := parseDotenv(content); err == nil || !strings.Contains(err.Error(), "entries") {
		t.Fatalf("dotenv entry bound was not applied: %v", err)
	}
}

func TestDotenvReportsLargeValuesWithoutRetainingThem(t *testing.T) {
	content := "LARGE=\"" + strings.Repeat("v", MaxValueBytes+1) + "\"\nSMALL=ok\n"
	bundle := &Bundle{Project: "project", Sources: []Source{{Environment: "dev", Format: FormatDotenv,
		Content: secretjson.StringBytes(content)}}}
	defer bundle.Wipe()
	parsed, err := Parse(bundle)
	if err != nil {
		t.Fatal(err)
	}
	defer parsed.Wipe()
	if len(parsed.Objects) != 1 || parsed.Objects[0].Key != "SMALL" || len(parsed.Unsupported) != 1 {
		t.Fatalf("large value handling: objects=%d unsupported=%d", len(parsed.Objects), len(parsed.Unsupported))
	}
	entries, err := parseDotenv([]byte(content))
	if err != nil {
		t.Fatal(err)
	}
	defer wipeEntries(entries)
	retained := -1
	if len(entries) > 0 {
		retained = len(entries[0].value)
	}
	if len(entries) != 2 || len(entries[0].value) != 0 || entries[0].unsupported == "" {
		t.Fatalf("large value remained in parser output: entries=%d length=%d", len(entries), retained)
	}
}

func TestDotenvCommentMetadataStaysWithinParserBounds(t *testing.T) {
	meta := entry{exportable: true}
	for i := 0; i < 2_000; i++ {
		applyComment(&meta, "description")
	}
	applyComment(&meta, "@tags:"+strings.Repeat("tag,", 1_000))
	applyComment(&meta, "@owner:"+strings.Repeat("o", 1<<16))
	if len(meta.description) > maxMetaBytes || len(meta.tags) > maxTags || len(meta.owner) > maxMetaBytes || meta.unsupported == "" {
		t.Fatalf("dotenv metadata grew past parser bounds: description=%d tags=%d owner=%d",
			len(meta.description), len(meta.tags), len(meta.owner))
	}
}

func FuzzDotenvBounds(f *testing.F) {
	for _, seed := range []string{
		"KEY=value\n", "KEY=\"first\\nsecond\"\n", "# @tags: a, b\nKEY='value'\n", "KEY=\"unterminated",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<20 {
			t.Skip()
		}
		entries, err := parseDotenv(raw)
		if err == nil {
			wipeEntries(entries)
		}
	})
}
