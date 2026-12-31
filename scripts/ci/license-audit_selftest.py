#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Offline module-scope/exit controls; Go and scanner replies are explicit doubles."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCOPES = {
    "root": ("", "trstctl.com/trstctl"),
    "sdk": ("clients/sdk/go", "trstctl.com/sdk/go"),
    "signing": ("clients/signing", "trstctl.com/clients/signing"),
    "terraform": ("clients/terraform", "trstctl.com/terraform-provider"),
}
SCAN_ORDER = list(SCOPES)



def imported(path):
    spec = importlib.util.spec_from_file_location('license_audit', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class LicenseScopeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='go-license-scope-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        for path in ['scripts/ci/license-audit.py', 'LICENSE']:
            dest = self.root / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, dest)
        for relative, _ in SCOPES.values():
            (self.root / relative).mkdir(parents=True, exist_ok=True)
        self.dep = self.root / 'dependency'
        self.dep.mkdir()
        (self.dep / 'LICENSE').write_text('Permission is hereby granted, free of charge, to any person obtaining a copy.\n')
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        go = self.bin / 'go'
        go.write_text('''#!/usr/bin/env python3
import os,sys,pathlib
cwd=pathlib.Path.cwd()
root=pathlib.Path(os.environ['FIXTURE_ROOT'])
scopes={root:('root','trstctl.com/trstctl'),root/'clients/sdk/go':('sdk','trstctl.com/sdk/go'),root/'clients/signing':('signing','trstctl.com/clients/signing'),root/'clients/terraform':('terraform','trstctl.com/terraform-provider')}
if cwd not in scopes: raise SystemExit(89)
scope,own=scopes[cwd]
if scope in ['sdk','signing'] and sys.argv[5:]!=['./...']: raise SystemExit(87)
if sys.argv[1:3] != ['list','-deps']: raise SystemExit(88)
if '.Module.Path' not in sys.argv[4]:
 print(own+'/package')
 raise SystemExit(0)
root=pathlib.Path(os.environ['FIXTURE_ROOT'])
if os.environ.get('NO_MAIN') != '1':
 if os.environ.get('WRONG_IDENTITY')=='1': own='trstctl.com/unreviewed'
 print(own+'\\t'+str(root/'wrong' if os.environ.get('WRONG_MAIN')=='1' else cwd))
if os.environ.get('NO_DEPS')!='1': print('example.invalid/dependency\\t'+str(root/'dependency'))
if os.environ.get('EXTRA_MAIN')=='1': print('trstctl.com/unreviewed\\t'+str(root/'unreviewed'))
''')
        go.chmod(0o755)
        self.env = dict(os.environ, PATH=str(self.bin)+os.pathsep+os.environ['PATH'], FIXTURE_ROOT=str(self.root))

    def invoke(self, module='terraform', **extra):
        receipt = self.root / 'receipt.json'
        if receipt.exists():
            receipt.unlink()
        result = subprocess.run([sys.executable, str(self.root/'scripts/ci/license-audit.py'), '--module', module,
                                 '--json', str(receipt)], cwd=self.root, env=dict(self.env, **extra),
                                text=True, capture_output=True, timeout=10)
        return result, json.loads(receipt.read_text()) if receipt.exists() else None

    def test_exact_four_main_modules_keep_dependency_checks(self):
        for scope, (_, expected) in SCOPES.items():
            with self.subTest(scope=scope):
                result, report = self.invoke(scope)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(report['own_module'], expected)
                self.assertEqual(report['repository_module'], scope)
                self.assertEqual(report['counts'], {'MIT': 1})
                self.assertEqual(report['denied'], [])
                self.assertEqual(report['unlicensed'], [])

    def test_denied_dependency_fails_in_all_modules(self):
        (self.dep/'LICENSE').write_text('GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3\n')
        for scope in SCOPES:
            with self.subTest(scope=scope):
                result, report = self.invoke(scope)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(len(report['denied']), 1)

    def test_missing_dependency_license_fails_in_all_modules(self):
        (self.dep/'LICENSE').unlink()
        for scope in SCOPES:
            with self.subTest(scope=scope):
                result, report = self.invoke(scope)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(report['unlicensed'], ['example.invalid/dependency'])

    def test_unknown_dependency_license_fails_in_all_modules(self):
        (self.dep/'LICENSE').write_text('Unknown terms: no recognizable grant.\n')
        for scope in SCOPES:
            with self.subTest(scope=scope):
                result, report = self.invoke(scope)
                self.assertEqual(result.returncode, 1)
                self.assertIn('unrecognized license text', report['unlicensed'][0])

    def test_other_main_like_names_are_not_exempt(self):
        for scope in SCOPES:
            with self.subTest(scope=scope):
                result, report = self.invoke(scope, EXTRA_MAIN='1')
                self.assertEqual(result.returncode, 1)
                self.assertEqual(report['unlicensed'], ['trstctl.com/unreviewed'])

    def test_missing_selected_main_cannot_pass_as_empty_coverage(self):
        for scope in SCOPES:
            with self.subTest(scope=scope):
                result, report = self.invoke(scope, NO_MAIN='1')
                self.assertEqual(result.returncode, 1)
                self.assertIsNone(report)

    def test_matching_module_name_at_wrong_directory_is_refused(self):
        for scope in SCOPES:
            with self.subTest(scope=scope):
                result, report = self.invoke(scope, WRONG_MAIN='1')
                self.assertEqual(result.returncode, 1)
                self.assertIsNone(report)

    def test_standard_library_only_clients_have_valid_zero_dependency_receipts(self):
        for scope in ['sdk', 'signing']:
            with self.subTest(scope=scope):
                result, report = self.invoke(scope, NO_DEPS='1')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(report['packages'], ['./...'])
                self.assertEqual(report['modules'], [])
                self.assertEqual(report['counts'], {})
                self.assertEqual(report['denied'], [])
                self.assertEqual(report['unlicensed'], [])

    def test_empty_metadata_is_not_a_zero_dependency_success(self):
        for scope in SCOPES:
            with self.subTest(scope=scope):
                result, report = self.invoke(scope, NO_MAIN='1', NO_DEPS='1')
                self.assertEqual(result.returncode, 1)
                self.assertIsNone(report)

    def test_wrong_main_identity_is_refused_in_every_scope(self):
        for scope in SCOPES:
            with self.subTest(scope=scope):
                result, report = self.invoke(scope, WRONG_IDENTITY='1')
                self.assertEqual(result.returncode, 1)
                self.assertIsNone(report)

    def test_arbitrary_module_scope_is_refused(self):
        result, report = self.invoke('../external')
        self.assertEqual(result.returncode, 2)
        self.assertIsNone(report)

    def test_mpl_dependency_remains_mpl_despite_gpl_exhibit(self):
        terms = (ROOT/'LICENSE').read_text()
        mpl = terms[terms.index('\nMozilla Public License Version 2.0\n=====')+1:]
        (self.dep/'LICENSE').write_text(mpl)
        result, report = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(report['counts'], {'MPL-2.0': 1})


class VulnerabilityScopeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='go-vuln-scope-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        shutil.copyfile(ROOT/'Makefile', self.root/'Makefile')
        for relative, _ in SCOPES.values():
            (self.root/relative).mkdir(parents=True, exist_ok=True)
        self.bin=self.root/'bin'
        self.bin.mkdir()
        self.tools=self.root/'not-on-path'
        self.tools.mkdir()
        scanner=self.root/'scanner.py'
        scanner.write_text('''#!/usr/bin/env python3
import json,pathlib,os,sys
cwd=pathlib.Path.cwd();root=pathlib.Path(os.environ['FIXTURE_ROOT'])
scopes={root:'root',root/'clients/sdk/go':'sdk',root/'clients/signing':'signing',root/'clients/terraform':'terraform'}
if cwd not in scopes: raise SystemExit(89)
scope=scopes[cwd]
with open(root/'scanner.jsonl','a') as handle: handle.write(json.dumps({'scope':scope,'args':sys.argv[1:]})+'\\n')
# Native govulncheck JSON reporting exits zero even when it emits findings.
if os.environ.get('ERROR_SCOPE')==scope: raise SystemExit(1)
if '-json' in sys.argv[1:]:
 print(json.dumps({'finding':{'scope':scope}}) if os.environ.get('FAIL_SCOPE')==scope else '{}')
 raise SystemExit(0)
if sys.argv[1:]!=['./...']: raise SystemExit(87)
raise SystemExit(3 if os.environ.get('FAIL_SCOPE')==scope else 0)
''')
        go=self.bin/'go'
        go.write_text('''#!/usr/bin/env python3
import os,pathlib,sys,shutil
args=sys.argv[1:];root=pathlib.Path(os.environ['FIXTURE_ROOT'])
if args[:1]==['env']:
 print(os.environ['GOBIN'] if args[1]=='GOBIN' else str(root/'gopath'))
elif args[:1]==['install']:
 (root/'install.txt').write_text(args[1])
 if os.environ.get('INSTALL_FAIL')=='1': raise SystemExit(23)
 target=pathlib.Path(os.environ['GOBIN'])/'govulncheck';shutil.copyfile(root/'scanner.py',target);target.chmod(0o755)
else: raise SystemExit(88)
''')
        go.chmod(0o755)
        self.env=dict(os.environ, PATH=str(self.bin)+os.pathsep+os.environ['PATH'], GO=str(go),
                      GOBIN=str(self.tools), GO_TOOL_BIN=str(self.tools), FIXTURE_ROOT=str(self.root))
        # A parent make can export command-line overrides in MAKEFLAGS. The
        # nested fixture must use only its owned Go/scanner doubles.
        for variable in ['MAKEFLAGS', 'MAKEOVERRIDES', 'MFLAGS', 'GNUMAKEFLAGS']:
            self.env.pop(variable, None)

    def invoke(self, **extra):
        log=self.root/'scanner.jsonl'
        if log.exists():
            log.unlink()
        result=subprocess.run(['make','--no-print-directory','vuln'],cwd=self.root,env=dict(self.env,**extra),
                              text=True,capture_output=True,timeout=10)
        log=self.root/'scanner.jsonl'
        rows=[json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        return result,rows

    def test_same_resolved_pinned_scanner_runs_all_four_modules(self):
        result,rows=self.invoke()
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(rows,[{'scope':scope,'args':['./...']} for scope in SCAN_ORDER])
        self.assertEqual((self.root/'install.txt').read_text(),'golang.org/x/vuln/cmd/govulncheck@v1.11.0')
        self.assertNotIn(str(self.tools),self.env['PATH'].split(os.pathsep))

    def test_terraform_finding_fails_overall_gate(self):
        result,rows=self.invoke(FAIL_SCOPE='terraform')
        self.assertNotEqual(result.returncode,0)
        self.assertEqual([r['scope'] for r in rows],SCAN_ORDER)

    def test_sdk_finding_fails_overall_gate(self):
        result,rows=self.invoke(FAIL_SCOPE='sdk')
        self.assertNotEqual(result.returncode,0)
        self.assertEqual([r['scope'] for r in rows],SCAN_ORDER[:2])

    def test_signing_finding_fails_overall_gate(self):
        result,rows=self.invoke(FAIL_SCOPE='signing')
        self.assertNotEqual(result.returncode,0)
        self.assertEqual([r['scope'] for r in rows],SCAN_ORDER[:3])

    def test_client_scan_failure_is_not_a_clean_result(self):
        result,rows=self.invoke(ERROR_SCOPE='sdk')
        self.assertNotEqual(result.returncode,0)
        self.assertEqual([r['scope'] for r in rows],SCAN_ORDER[:2])

    def test_root_finding_still_fails_without_silent_continuation(self):
        result,rows=self.invoke(FAIL_SCOPE='root')
        self.assertNotEqual(result.returncode,0)
        self.assertEqual([r['scope'] for r in rows],['root'])

    def test_install_failure_prevents_all_scans(self):
        result,rows=self.invoke(INSTALL_FAIL='1')
        self.assertNotEqual(result.returncode,0)
        self.assertEqual(rows,[])


class SourceCoverageTests(unittest.TestCase):
    def test_one_scanner_pin_drives_both_install_sites_and_current_docs(self):
        make=(ROOT/'Makefile').read_text()
        pins=re.findall(r'^GOVULNCHECK_VERSION \?= (v[0-9.]+)$',make,re.M)
        self.assertEqual(pins,['v1.11.0'])
        self.assertEqual(make.count('install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)'),2)
        for relative in ['docs/supply-chain.md','deploy/supply-chain/README.md']:
            self.assertIn('`@v1.11.0`',(ROOT/relative).read_text())
        self.assertNotIn('govulncheck@v',(ROOT/'.github/workflows/ci.yml').read_text())

    def test_reviewed_module_identities_and_default_patterns_match_source(self):
        audit=imported(ROOT/'scripts/ci/license-audit.py')
        self.assertEqual(set(audit.MODULES),set(SCOPES))
        for scope,(relative,expected_module) in SCOPES.items():
            with self.subTest(scope=scope):
                path,identity,patterns=audit.MODULES[scope]
                self.assertEqual(Path(path).resolve(),(ROOT/relative).resolve())
                self.assertEqual(identity,expected_module)
                declaration=re.search(r'^module (.+)$',(ROOT/relative/'go.mod').read_text(),re.M)
                self.assertEqual(declaration.group(1),identity)
                self.assertEqual(patterns,audit.DEFAULT_PACKAGES if scope=='root' else ['.'] if scope=='terraform' else ['./...'])

    def test_license_gate_checks_all_modules_and_retains_receipts(self):
        make=(ROOT/'Makefile').read_text()
        block=make.split('license-audit: ##',1)[1].split('\n.PHONY:',1)[0]
        self.assertIn('scripts/ci/license-audit_selftest.py',block)
        self.assertIn('scripts/ci/license-audit.py --json dist/release-evidence/license-audit.json',block)
        for scope in ['sdk', 'signing', 'terraform']:
            self.assertIn(f'--module {scope} --json dist/release-evidence/license-audit-{scope}.json',block)
        self.assertIn('dist/release-evidence/license-audit*.json',(ROOT/'.github/workflows/ci.yml').read_text())


if __name__=='__main__':
    unittest.main(verbosity=2)
