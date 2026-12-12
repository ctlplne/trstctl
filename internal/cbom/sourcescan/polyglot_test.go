// SPDX-License-Identifier: BUSL-1.1

package sourcescan_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/cbom/sourcescan"
	"trstctl.com/trstctl/internal/crypto"
)

func TestScanSourceCallOrigins(t *testing.T) {
	root := t.TempDir()
	type sample struct {
		language, library, symbol string
		line                      int
		source                    string
	}
	files := map[string]sample{
		"receipt.go":   {"go", "Go standard library", "crypto/sha256.Sum256", 4, "package shop\nimport hash \"crypto/sha256\"\n//line other.go:500\nfunc receipt(b []byte) [32]byte { return hash.Sum256(b) }"},
		"Receipt.java": {"java", "JCA", "MessageDigest.getInstance", 4, "import java.security.MessageDigest;\n/*\nMessageDigest.getInstance(\"SHA1\"); */\nclass Receipt { Object receipt() throws Exception { return MessageDigest.getInstance(\"SHA-256\"); } }"},
		"receipt.py":   {"python", "hashlib", "hashlib.sha256", 5, "import hashlib\n# hashlib.md5(x)\nexample = 'hashlib.sha1(x)'\ndef receipt(x):\n    return hashlib.sha256(x).digest()"},
		"receipt.c":    {"c", "OpenSSL", "SHA256", 2, "#include <openssl/sha.h>\nvoid receipt(const unsigned char *d, size_t n, unsigned char *out) { SHA256(d,n,out); }"},
		"receipt.cpp":  {"cpp", "OpenSSL", "EVP_sha256", 2, "#include <openssl/evp.h>\nauto receipt() {return EVP_sha256();}"},
		"Receipt.cs":   {"csharp", "System.Security.Cryptography", "SHA256.HashData", 2, "using System.Security.Cryptography;\nclass Receipt { public static byte[] Hash(byte[] data) => SHA256.HashData(data); }"},
		"receipt.js":   {"javascript", "node:crypto", "createHash", 3, "const c = require('node:crypto');\n// c.createHash('sha1');\nfunction receipt(data) { return c.createHash('sha256').update(data).digest(); }"},
		"receipt.ts":   {"typescript", "node:crypto", "createHash", 3, "import {createHash as sum} from 'node:crypto';\n/* sum('md5') */\nexport const receipt = (data: string) => sum('sha256').update(data).digest();"},
		"receipt.dart": {"dart", "package:crypto", "sha256.convert", 2, "import 'package:crypto/crypto.dart';\nDigest receipt(List<int> b) => sha256.convert(b);"},
	}
	for name, sample := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(sample.source), 0600); err != nil {
			t.Fatal(err)
		}
	}
	uses, err := sourcescan.Scan(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(uses) != len(files) {
		t.Fatalf("want one SHA-256 call per source, got %d in %+v", len(uses), uses)
	}
	bill, err := sourcescan.CBOM(uses, "0a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components []struct {
			Name     string
			Evidence struct {
				Occurrences []struct {
					Location, Symbol, AdditionalContext string
					Line                                int
				}
			}
		}
	}
	if err := json.Unmarshal(bill, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 1 || doc.Components[0].Name != "SHA256" || len(doc.Components[0].Evidence.Occurrences) != len(files) {
		t.Fatalf("unexpected inventory %s", bill)
	}
	for _, o := range doc.Components[0].Evidence.Occurrences {
		f, ok := files[o.Location]
		var context struct{ Language, Library, Basis, Digest string }
		if !ok || o.Line != f.line || o.Symbol != f.symbol || json.Unmarshal([]byte(o.AdditionalContext), &context) != nil ||
			context.Basis != "source_call" || context.Language != f.language || context.Library != f.library || context.Digest != "sha256:"+crypto.SHA256Hex([]byte(f.source)) {
			t.Errorf("wrong source evidence at %s: %+v", o.Location, o)
		}
		delete(files, o.Location)
	}
	imported, err := cbom.ParseCycloneDXImport(bill, "source:shop", cbom.DefaultPolicy())
	if err != nil || len(imported.Findings) != len(uses) {
		t.Fatalf("lost calls on import %d: %v", len(imported.Findings), err)
	}
}

func TestScanIgnoresExamplesAndUnusedPackages(t *testing.T) {
	root := t.TempDir()
	for name, body := range map[string]string{
		"declared.js":  "import { createHash } from 'node:crypto';\nconst sample = \"createHash('sha256')\";",
		"lookalike.ts": "import { createHash } from 'other';\ncreateHash('sha256');",
		"other.cs":     "class Util { void Sample() { SHA256.HashData(example); } }",
		"fake.cpp":     "void SHA256(int i);",
		"unused.dart":  "import 'package:crypto/crypto.dart';\n// sha256.convert(data)",
		"README.py":    "import hashlib\n\"\"\"\nhashlib.md5(data)\n\"\"\"\n# hashlib.sha1(data)\nprint(\"hashlib.sha256(data)\")\n",
		"unused.go":    "package shop\nimport s \"crypto/sha256\"\nvar _=s.Sum256\n",
		"package.json": "{\"dependencies\":{\"crypto-js\":\"4.2.0\"}}",
		"Sample.java":  "class Sample { String report = \"Cipher.getInstance(\\\"AES\\\")\"; }",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	uses, err := sourcescan.Scan(t.Context(), root)
	if err != nil || len(uses) != 0 {
		t.Fatalf("examples or imports counted as calls: %+v %v", uses, err)
	}
}

func TestScanGeneratedAndRepeatedCalls(t *testing.T) {
	root := t.TempDir()
	source := "// Code generated by example. DO NOT EDIT.\nimport * as crypto from 'crypto';\nconst a=crypto.createHash('sha384'), b=crypto.createHash('sha512');"
	if err := os.WriteFile(filepath.Join(root, "generated.ts"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	uses, err := sourcescan.Scan(t.Context(), root)
	if err != nil || len(uses) != 2 || uses[0].Algorithm != "SHA384" || uses[1].Algorithm != "SHA512" {
		t.Fatalf("distinct calls on a single line: %+v %v", uses, err)
	}
	raw, err := sourcescan.CBOM(uses, "0a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d")
	if err != nil || strings.Count(string(raw), `\"generated\":true`) != 2 {
		t.Fatalf("missing generated source markers: %s %v", raw, err)
	}
}

func TestScanLargeRepositoryImportsEveryLocation(t *testing.T) {
	root := t.TempDir()
	source := "import hashlib\n" + strings.Repeat("receipt = hashlib.sha256(data)\n", 513)
	if err := os.WriteFile(filepath.Join(root, "receipt.py"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	uses, err := sourcescan.Scan(t.Context(), root)
	if err != nil || len(uses) != 513 {
		t.Fatalf("read %d calls: %v", len(uses), err)
	}
	data, err := sourcescan.CBOM(uses, "0a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d")
	if err != nil {
		t.Fatal(err)
	}
	bill, err := cbom.ParseCycloneDXImport(data, "source:payments", cbom.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, f := range bill.Findings {
		seen[f.Location] = true
	}
	if bill.Components != 3 || len(seen) != 513 || !seen["source:payments:receipt.py:514"] {
		t.Fatalf("got %d components, %d locations", bill.Components, len(seen))
	}
}

func TestScanMultilineAndLookalikes(t *testing.T) {
	root := t.TempDir()
	for path, body := range map[string]string{
		"billing.mjs":  "import {createHash as sum} from 'node:crypto';\nconst receipt = sum(\n 'sha256'\n);\nother.sum('sha1');\n",
		"billing.java": "import java.security.MessageDigest;\nclass Test {void f() throws Exception { MessageDigest.getInstance(\n  \"SHA-256\"\n); }}",
		"billing.py":   "import hashlib\nresult = hashlib.sha256(\n data\n)\notherhashlib.md5(data)\n",
	} {
		if err := os.WriteFile(filepath.Join(root, path), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	uses, err := sourcescan.Scan(t.Context(), root)
	if err != nil || len(uses) != 3 {
		t.Fatalf("expected three calls, got %+v %v", uses, err)
	}
	for _, u := range uses {
		if u.Line != 2 || u.Algorithm != "SHA256" {
			t.Fatalf("wrong call: %+v", u)
		}
	}
}
