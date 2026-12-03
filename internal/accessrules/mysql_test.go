// SPDX-License-Identifier: BUSL-1.1
package accessrules

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

func TestMySQLRulesInspectExecutableCommentsAndKeepValuesOut(t *testing.T) {
	for _, tc := range []struct {
		sql     string
		deleted bool
	}{
		{"DELETE FROM notes", true}, {"/* ordinary */ dElEtE FROM notes", true},
		{"/*!80000 DELETE FROM notes */", true}, {"/*! DELETE FROM notes */", true},
		{"# DELETE hidden\nSELECT 1", false}, {"-- DELETE hidden\nSELECT 1", false},
		{"SELECT 'DELETE credential-shaped-value'", false}, {"SELECT `DELETE` FROM notes", false},
		{"CALL clear_notes()", false}, {"SELECT 1; DELETE FROM notes", true},
		{"SELECT 'escaped \\' DELETE hidden'", false},
	} {
		got, err := MySQLOperations([]byte(tc.sql))
		if err != nil || slices.Contains(got, "DELETE") != tc.deleted {
			t.Fatalf("%q = %v %v; DELETE %v", tc.sql, got, err, tc.deleted)
		}
	}
	for variant := 0; variant < 64; variant++ {
		word := []byte("DELETE")
		for i := range word {
			if variant>>i&1 != 0 {
				word[i] += 'a' - 'A'
			}
		}
		got, err := MySQLOperations(append(append([]byte("/*!80000 "), word...), []byte(" FROM notes */")...))
		if err != nil || !slices.Contains(got, "DELETE") {
			t.Fatal("executable comment hid a direct operation")
		}
	}
	for _, raw := range [][]byte{[]byte("SELECT 'unterminated"), []byte("/* unterminated"), {0xff}, []byte("SELECT\x00 1"), bytes.Repeat([]byte{'x'}, MaxStatementBytes+1)} {
		if _, err := MySQLOperations(raw); err == nil {
			t.Fatal("uninspectable MySQL accepted")
		}
	}
	for _, sql := range []string{"PREPARE a FROM 'DELETE FROM notes'", "EXECUTE a", "DEALLOCATE PREPARE a", "LOAD DATA LOCAL INFILE 'owned' INTO TABLE notes"} {
		ops, err := MySQLOperations([]byte(sql))
		if err != nil || !UnsupportedMySQLControl(ops) {
			t.Fatalf("unsupported execution control escaped: %v %v", ops, err)
		}
	}
}

func TestMySQLRuleClassifierRejectsUnsupportedControls(t *testing.T) {
	for _, control := range []byte{1, 31, 127} {
		sql := append([]byte("GRANT SELECT ON orders TO app"), control)
		if _, err := MySQLOperations(sql); err != ErrUninspectable {
			t.Fatalf("control %d: operation classifier err=%v", control, err)
		}
		if _, err := MySQLRuleOperations(sql); err != ErrUninspectable {
			t.Fatalf("control %d: rule classifier err=%v", control, err)
		}
		if got := MySQLRiskCategories(sql); len(got) != 0 {
			t.Fatalf("control %d: risk categories=%v", control, got)
		}
	}
	for _, separator := range []byte{'\t', '\n', '\r'} {
		sql := []byte{'S', 'E', 'L', 'E', 'C', 'T', separator, '1'}
		if _, err := MySQLRuleOperations(sql); err != nil {
			t.Fatalf("separator %d: err=%v", separator, err)
		}
	}
}

func TestCR005MySQLCommentEndsOnlyAtLF(t *testing.T) {
	for _, sql := range []string{
		"# note\r'\nDELETE FROM victim -- '",
		"--\r'\nDELETE FROM victim -- '",
	} {
		ops, err := MySQLRuleOperations([]byte(sql))
		if err != nil || !slices.Contains(ops, "DELETE") {
			t.Errorf("MySQL executes DELETE after LF in %q; classifier returned %v, %v", sql, ops, err)
		}
	}
}

func TestCR005CharsetChangingSetIsUnsupportedInGuardedSession(t *testing.T) {
	for _, sql := range []string{"SET NAMES gbk", "SET CHARACTER SET gbk", "SET @@character_set_client = gbk"} {
		ops, err := MySQLRuleOperations([]byte(sql))
		if err != nil || !UnsupportedMySQLControl(ops) {
			t.Errorf("charset switch %q = %v, %v; want unsupported control", sql, ops, err)
		}
	}
}

func TestMySQLClassifierAllocationBoundDependsOnFacts(t *testing.T) {
	for _, sql := range []string{"DELETE FROM notes", strings.Repeat("DELETE ", MaxStatementBytes/7), strings.Repeat("/*! DELETE */ ", MaxStatementBytes/14)} {
		raw := []byte(sql)
		allocations := testing.AllocsPerRun(3, func() {
			ops, err := MySQLOperations(raw)
			if err != nil || !slices.Contains(ops, "DELETE") {
				panic("classifier lost operation")
			}
		})
		if allocations > 8 {
			t.Fatalf("allocation count grew with traffic: %v", allocations)
		}
	}
}

func FuzzMySQLOperationMetadata(f *testing.F) {
	for _, raw := range []string{"DELETE FROM notes", "/*!80000 DELETE FROM notes */", "SELECT 'DELETE value'", "PREPARE a FROM 'DELETE FROM notes'", "SELECT `DELETE`", strings.Repeat("/*! DELETE */ ", 50)} {
		f.Add([]byte(raw))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		before := bytes.Clone(raw)
		ops, err := MySQLOperations(raw)
		if !bytes.Equal(before, raw) {
			t.Fatal("classifier changed held traffic")
		}
		if err != nil {
			return
		}
		if !slices.IsSorted(ops) || len(ops) > len(mysqlClassifierNames) {
			t.Fatal("unbounded operation facts")
		}
		for i, op := range ops {
			if !slices.Contains(mysqlClassifierNames, op) || i > 0 && op == ops[i-1] {
				t.Fatal("value escaped public vocabulary")
			}
		}
	})
}

// C0041: on an ANSI_QUOTES target a double quote opens an identifier with no
// backslash escape, so this statement runs a DELETE the two older readings hid.
func TestC0041MySQLAnsiQuotesReadingShowsHiddenDelete(t *testing.T) {
	sql := []byte("WITH c AS (SELECT 1 AS \"\\\" , '\\'' AS b) DELETE FROM t -- ' \"\n")
	ops, err := MySQLOperations(sql)
	if err != nil || !slices.Contains(ops, "DELETE") {
		t.Fatalf("operations = %v, %v; want DELETE", ops, err)
	}
	risky := []byte("SELECT 1 AS \"\\\" , '\\'' AS b; GRANT ALL ON *.* TO x -- ' \"\n")
	if cats := MySQLRiskCategories(risky); !slices.Contains(cats, RiskPrivilegeChange) {
		t.Fatalf("risk categories = %v; want %s", cats, RiskPrivilegeChange)
	}
}

// C0043: MariaDB runs /*M! ... */ and /*M!NNNNNN ... */ bodies.
func TestC0043MySQLMariaDBExecutableComments(t *testing.T) {
	for _, sql := range []string{"/*M! DELETE FROM t */", "/*M!100100 DELETE FROM t */"} {
		ops, err := MySQLOperations([]byte(sql))
		if err != nil || !slices.Contains(ops, "DELETE") {
			t.Fatalf("%q operations = %v, %v", sql, ops, err)
		}
	}
	if cats := MySQLRiskCategories([]byte("/*M!100100 GRANT ALL ON *.* TO x */")); !slices.Contains(cats, RiskPrivilegeChange) {
		t.Fatalf("risk categories = %v", cats)
	}
	if ops, _ := MySQLOperations([]byte("/*Mx DELETE FROM t */")); slices.Contains(ops, "DELETE") {
		t.Fatalf("plain comment must stay inert: %v", ops)
	}
}
