#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Offline positive/negative controls for npm license policy and source reviews."""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = Path('scripts/ci/npm-license-audit.py')
spec = importlib.util.spec_from_file_location('npm_license_audit', ROOT / SCRIPT)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)
REVIEWS = json.loads((ROOT / audit.REVIEW_FILE).read_text())


class ExpressionTests(unittest.TestCase):
    def test_all_floor_licenses_still_work(self):
        for expr in audit.ALLOWED:
            with self.subTest(expr=expr):
                self.assertTrue(audit.on_floor(expr))

    def test_alternatives_and_nested_obligations(self):
        for expr in ['MIT OR ISC', '(MIT AND ISC) OR LicenseRef-Unknown',
                     'MIT AND (BSD-3-Clause OR LicenseRef-Unknown)',
                     'LicenseRef-Unknown OR (MIT AND Apache-2.0)']:
            with self.subTest(expr=expr):
                self.assertTrue(audit.on_floor(expr))

    def test_unknown_and_obligations_fail(self):
        for expr in ['MIT AND CC-BY-3.0', 'MIT AND LicenseRef-Proprietary',
                     '(MIT OR ISC) AND CC-BY-3.0',
                     'MIT AND (ISC AND LicenseRef-Unknown)',
                     'SEE LICENSE IN LICENSE', 'CC-BY-3.0']:
            with self.subTest(expr=expr):
                self.assertFalse(audit.on_floor(expr))

    def test_malformed_and_unsupported_syntax_fails(self):
        for expr in ['', 'MIT AND', 'OR MIT', '(MIT', 'MIT)', '()',
                     'MIT ISC', 'MIT OR', 'MIT AND OR ISC',
                     'MIT WITH LLVM-exception', 'MIT + ISC', '(MIT)garbage',
                     'MIT OR (ISC AND)', 'MIT OR ()']:
            with self.subTest(expr=expr):
                self.assertFalse(audit.on_floor(expr))

    def test_denied_policy_is_unchanged(self):
        for expr in ['GPL-3.0', 'AGPL-3.0', 'LGPL-2.1', 'SSPL-1.0',
                     'BUSL-1.1', 'Elastic-2.0', 'Confluent Community',
                     'RSAL', 'CC-BY-NC-3.0', 'UNLICENSED', 'MIT OR GPL-3.0']:
            with self.subTest(expr=expr):
                self.assertIsNotNone(audit.deny_reason(expr))


class CommandTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='npm-license-policy-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        paths = {str(SCRIPT), audit.REVIEW_FILE}
        for review in REVIEWS['reviews']:
            paths.update([review['evidence']['path'], review['notice']['path']])
        for relative in paths:
            dest = self.root / relative
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / relative, dest)
        self.lock = {'lockfileVersion': 3, 'packages': {'': {'name': 'trstctl-pulumi-resources'}}}
        self.pulumi_reviews = [r for r in REVIEWS['reviews'] if r['lock'] == audit.PULUMI_LOCK]
        for record in self.pulumi_reviews:
            self.lock['packages'][record['package']] = {
                key: record[key] for key in ['version', 'resolved', 'integrity', 'license']}

    def run_audit(self, lock=None, relative=audit.PULUMI_LOCK, strict=True):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(lock or self.lock))
        receipt = self.root / 'receipt.json'
        result = subprocess.run([sys.executable, str(self.root / SCRIPT),
                                 '--lock', relative, '--json', str(receipt),
                                 *(['--strict-dev'] if strict else [])],
                                cwd=self.root, text=True, capture_output=True, timeout=10)
        report = json.loads(receipt.read_text()) if receipt.exists() else None
        return result, report

    def test_exact_original_metadata_resolves_with_attribution(self):
        result, report = self.run_audit()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(report['evidence_reviews']), 2)
        self.assertEqual({r['reviewed_license'] for r in report['evidence_reviews']}, {'MIT', 'CC-BY-3.0'})
        self.assertEqual(report['unknown_runtime'], [])
        self.assertEqual(report['denied_runtime'], [])

    def test_exact_caniuse_build_data_review(self):
        record = next(r for r in REVIEWS['reviews'] if r['package'] == 'node_modules/caniuse-lite')
        meta = {key: record[key] for key in ['version', 'resolved', 'integrity', 'license', 'dev']}
        lock = {'packages': {record['package']: meta}}
        result, report = self.run_audit(lock, relative='web/package-lock.json')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(report['evidence_reviews']), 1)
        self.assertEqual(report['evidence_reviews'][0]['reviewed_license'], 'CC-BY-4.0')

    def test_build_data_identity_drift_fails(self):
        record = next(r for r in REVIEWS['reviews'] if r['package'] == 'node_modules/caniuse-lite')
        for field, replacement in [('version', '1.0.30001811'),
                                   ('resolved', 'https://example.invalid/other.tgz'),
                                   ('integrity', 'sha512-other'),
                                   ('license', 'CC-BY-3.0'), ('dev', 'false')]:
            with self.subTest(field=field):
                meta = {key: record[key] for key in ['version', 'resolved', 'integrity', 'license', 'dev']}
                meta[field] = replacement
                result, report = self.run_audit({'packages': {record['package']: meta}},
                                                relative='web/package-lock.json')
                self.assertEqual(result.returncode, 1)
                self.assertEqual(report['evidence_reviews'], [])
                self.assertEqual(len(report['unknown_dev']), 1)


    def test_build_data_review_does_not_allow_a_runtime_payload(self):
        record = next(r for r in REVIEWS['reviews'] if r['package'] == 'node_modules/caniuse-lite')
        meta = {key: record[key] for key in ['version', 'resolved', 'integrity', 'license']}
        lock = {'packages': {record['package']: meta}}
        result, report = self.run_audit(lock, relative='web/package-lock.json')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(len(report['unknown_runtime']), 1)
        self.assertEqual(report['evidence_reviews'], [])


    def test_version_url_integrity_and_original_metadata_drift_fail(self):
        for field, replacement in [('version', '2.5.1'),
                                   ('resolved', 'https://example.invalid/unreviewed.tgz'),
                                   ('integrity', 'sha512-unreviewed'),
                                   ('license', 'SEE LICENSE IN OTHER')]:
            for record in self.pulumi_reviews:
                with self.subTest(field=field, package=record['package']):
                    lock = copy.deepcopy(self.lock)
                    lock['packages'][record['package']][field] = replacement
                    result, report = self.run_audit(lock)
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(len(report['evidence_reviews']), 1)
                    self.assertEqual(len(report['unknown_runtime']), 1)

    def test_review_does_not_follow_package_path(self):
        lock = copy.deepcopy(self.lock)
        lock['packages']['node_modules/unreviewed'] = lock['packages'].pop('node_modules/spdx-exceptions')
        result, report = self.run_audit(lock)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(len(report['unknown_runtime']), 1)

    def test_review_does_not_follow_another_surface(self):
        result, report = self.run_audit(relative='web/package-lock.json')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(len(report['unknown_runtime']), 2)
        self.assertEqual(report['evidence_reviews'], [])

    def test_arbitrary_pointer_or_cc_license_still_fails(self):
        for expr in ['SEE LICENSE IN LICENSE', 'CC-BY-3.0', 'MIT AND CC-BY-3.0']:
            with self.subTest(expr=expr):
                lock = {'packages': {'node_modules/unreviewed': {'license': expr}}}
                result, report = self.run_audit(lock)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(len(report['unknown_runtime']), 1)

    def test_denied_metadata_cannot_be_reviewed_away(self):
        for expr in ['GPL-3.0', 'MIT OR GPL-3.0', 'CC-BY-NC-3.0']:
            with self.subTest(expr=expr):
                lock = copy.deepcopy(self.lock)
                lock['packages']['node_modules/spdx-exceptions']['license'] = expr
                result, report = self.run_audit(lock)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(len(report['denied_runtime']), 1)
                self.assertEqual(len(report['evidence_reviews']), 1)

    def test_matching_review_never_overrides_denied_metadata(self):
        manifest = copy.deepcopy(REVIEWS)
        manifest['reviews'][0]['license'] = 'GPL-3.0'
        (self.root / audit.REVIEW_FILE).write_text(json.dumps(manifest))
        lock = copy.deepcopy(self.lock)
        lock['packages'][manifest['reviews'][0]['package']]['license'] = 'GPL-3.0'
        result, report = self.run_audit(lock)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(len(report['denied_runtime']), 1)
        self.assertEqual(len(report['evidence_reviews']), 1)
        self.assertEqual(report['evidence_reviews'][0]['package'], 'spdx-exceptions')


    def test_strict_build_dependencies_require_known_licenses(self):
        for expr in ['CC-BY-3.0', 'SEE LICENSE IN LICENSE', '', 'GPL-3.0']:
            with self.subTest(expr=expr):
                lock = {'packages': {'node_modules/build-tool': {'license': expr, 'dev': True}}}
                result, report = self.run_audit(lock)
                self.assertEqual(result.returncode, 1)
                self.assertTrue(report['unknown_dev'] or report['denied_dev'])
                result, _ = self.run_audit(lock, strict=False)
                self.assertEqual(result.returncode, 0)

    def test_changed_license_evidence_fails(self):
        for record in REVIEWS['reviews']:
            path = self.root / record['evidence']['path']
            original = path.read_bytes()
            path.write_bytes(original + b'changed\n')
            result, report = self.run_audit()
            self.assertEqual(result.returncode, 1)
            self.assertIn('evidence or notice has changed', result.stderr)
            self.assertIsNone(report)
            path.write_bytes(original)

    def test_missing_license_evidence_fails(self):
        path = self.root / REVIEWS['reviews'][0]['evidence']['path']
        path.unlink()
        result, _ = self.run_audit()
        self.assertEqual(result.returncode, 1)
        self.assertIn('evidence or notice is missing', result.stderr)

    def test_changed_attribution_notice_fails(self):
        path = self.root / REVIEWS['reviews'][0]['notice']['path']
        path.write_text('No attribution supplied.\n')
        result, _ = self.run_audit()
        self.assertEqual(result.returncode, 1)
        self.assertIn('evidence or notice has changed', result.stderr)

    def test_review_manifest_cannot_add_generic_cc_permission(self):
        manifest = copy.deepcopy(REVIEWS)
        manifest['reviews'][1]['package'] = 'node_modules/unreviewed'
        (self.root / audit.REVIEW_FILE).write_text(json.dumps(manifest))
        result, _ = self.run_audit()
        self.assertEqual(result.returncode, 1)
        self.assertIn('unsupported npm license review classification', result.stderr)

    def test_missing_or_malformed_review_manifest_fails(self):
        path = self.root / audit.REVIEW_FILE
        path.write_text('invalid json')
        result, _ = self.run_audit()
        self.assertEqual(result.returncode, 1)
        path.unlink()
        result, _ = self.run_audit()
        self.assertEqual(result.returncode, 1)

    def test_duplicate_review_identity_fails(self):
        manifest = copy.deepcopy(REVIEWS)
        manifest['reviews'].append(copy.deepcopy(manifest['reviews'][0]))
        (self.root / audit.REVIEW_FILE).write_text(json.dumps(manifest))
        result, _ = self.run_audit()
        self.assertEqual(result.returncode, 1)
        self.assertIn('duplicate npm license review identity', result.stderr)

    def test_evidence_path_escape_fails(self):
        manifest = copy.deepcopy(REVIEWS)
        manifest['reviews'][0]['evidence']['path'] = '../license'
        (self.root / audit.REVIEW_FILE).write_text(json.dumps(manifest))
        result, _ = self.run_audit()
        self.assertEqual(result.returncode, 1)
        self.assertIn('invalid evidence path', result.stderr)

    def test_floor_runtime_and_build_dependencies_still_pass(self):
        lock = {'packages': {'node_modules/runtime': {'license': '(MIT OR ISC) AND Apache-2.0'},
                             'node_modules/build': {'license': 'BSD-3-Clause', 'dev': True}}}
        result, report = self.run_audit(lock)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(report['evidence_reviews'], [])


class CoverageTests(unittest.TestCase):
    def test_all_three_npm_surfaces_have_strict_receipt_commands(self):
        make = (ROOT / 'Makefile').read_text()
        block = make.split('license-audit: ##', 1)[1].split('\n.PHONY:', 1)[0]
        lines = [line for line in block.splitlines() if 'scripts/ci/npm-license-audit.py ' in line]
        self.assertEqual(len(lines), 3)
        for line in lines:
            self.assertIn('--strict-dev', line)
            self.assertIn('--json dist/release-evidence/npm-license-audit', line)
        self.assertTrue(any('--lock clients/sdk/typescript/package-lock.json' in line for line in lines))
        self.assertTrue(any('--lock ' + audit.PULUMI_LOCK in line for line in lines))
        self.assertIn('npm-license-audit_selftest.py', block)
        self.assertIn('dist/release-evidence/npm-license-audit*.json',
                      (ROOT / '.github/workflows/ci.yml').read_text())

    def test_approval_authority_is_audited_vendor_helper_is_not_shipped(self):
        go_spec = importlib.util.spec_from_file_location('go_license_audit', ROOT / 'scripts/ci/license-audit.py')
        go_audit = importlib.util.module_from_spec(go_spec)
        go_spec.loader.exec_module(go_audit)
        self.assertIn('./cmd/trstctl-authority', go_audit.DEFAULT_PACKAGES)
        self.assertNotIn('./cmd/trstctl-license', go_audit.DEFAULT_PACKAGES)
        self.assertEqual(len(go_audit.DEFAULT_PACKAGES), 7)


if __name__ == '__main__':
    unittest.main(verbosity=2)
