from __future__ import annotations

import copy
import io
import unittest
from unittest.mock import patch
from vex_statement_check import InputError, check_document, main, parse_json_strict, parse_products_data, parse_rfc3339_ns
from vex_statement_check.loader import load_file


def ov():
    return load_file('samples/openvex-clean.json')


def cs():
    return load_file('samples/csaf-vex-clean.json')


def csaf_restated(title, doc_id, products, vulnerabilities, product_groups=None, version='2.0'):
    tree = {'full_product_names': [{'name': name, 'product_id': pid} for pid, name in products]}
    if product_groups is not None:
        tree['product_groups'] = product_groups
    return {
        'document': {
            'category': 'csaf_vex',
            'csaf_version': version,
            'publisher': {
                'category': 'vendor',
                'name': 'Example Security Team',
                'namespace': 'https://example.invalid',
            },
            'title': title,
            'tracking': {
                'current_release_date': '2024-01-01T00:00:00Z',
                'id': doc_id,
                'initial_release_date': '2024-01-01T00:00:00Z',
                'revision_history': [
                    {
                        'date': '2024-01-01T00:00:00Z',
                        'number': '1',
                        'summary': 'Initial VEX release.',
                    }
                ],
                'status': 'final',
                'version': '1',
            },
        },
        'product_tree': tree,
        'vulnerabilities': vulnerabilities,
    }


def ids(data, **kwargs):
    return [f.check_id for f in check_document(data, **kwargs)]


class Tests(unittest.TestCase):
    def test_spec_examples_restated_pass(self):
        self.assertEqual(ids(ov()), [])
        self.assertEqual(ids(cs()), [])
        restated_openvex = {
            '@context': 'https://openvex.dev/ns/v0.2.0',
            '@id': 'https://example.invalid/vex/2024/restated-multi-status',
            'author': 'Example Security Team',
            'role': 'Document Creator',
            'timestamp': '2024-01-01T00:00:00.123456789Z',
            'version': 1,
            'statements': [
                {
                    'vulnerability': {'name': 'CVE-0000-0001'},
                    'products': [{'@id': 'pkg:generic/example-app@1.0.0', 'subcomponents': [{'@id': 'pkg:generic/example-lib@1.0.0'}]}],
                    'status': 'not_affected',
                    'justification': 'vulnerable_code_not_in_execute_path',
                },
                {
                    'vulnerability': {'name': 'CVE-0000-0002'},
                    'products': [{'@id': 'pkg:generic/example-app@1.1.0'}],
                    'status': 'affected',
                    'action_statement': 'Upgrade example-app to 1.1.1.',
                    'action_statement_timestamp': '2024-01-01T00:00:00Z',
                },
                {
                    'vulnerability': {'name': 'CVE-0000-0003'},
                    'products': [{'@id': 'pkg:generic/example-app@1.1.1'}],
                    'status': 'fixed',
                },
                {
                    'vulnerability': {'name': 'CVE-0000-0004'},
                    'products': [{'@id': 'pkg:generic/example-app@1.2.0'}],
                    'status': 'under_investigation',
                },
            ],
        }
        self.assertEqual(ids(restated_openvex), [])
        restated_csaf = csaf_restated(
            'Restated Synthetic CSAF VEX Clean Example',
            'EXAMPLE-VEX-2024-0100',
            [('CSAFPID-9080700', 'Example Product A'), ('CSAFPID-9080701', 'Example Product B')],
            [{
                'cve': 'CVE-0000-0001',
                'notes': [{'category': 'description', 'text': 'Example synthetic vulnerability.'}],
                'product_status': {
                    'known_not_affected': ['CSAFPID-9080700'],
                    'known_affected': ['CSAFPID-9080701'],
                },
                'threats': [{'category': 'impact', 'details': 'Vulnerable code path is disabled.', 'product_ids': ['CSAFPID-9080700']}],
                'remediations': [{'category': 'vendor_fix', 'details': 'Install version 2.0.', 'product_ids': ['CSAFPID-9080701']}],
            }],
        )
        self.assertEqual(ids(restated_csaf), [])
        self.assertEqual(parse_rfc3339_ns('2024-01-01t01:00:00.000000001+01:00'), parse_rfc3339_ns('2024-01-01T00:00:00.000000001z'))

    def test_rfc3339_leap_second_accepted(self):
        leap = parse_rfc3339_ns('2016-12-31T23:59:60Z')
        self.assertEqual(leap, parse_rfc3339_ns('2017-01-01T00:00:00Z'))
        self.assertEqual(leap - 1000000000, parse_rfc3339_ns('2016-12-31T23:59:59Z'))
        self.assertEqual(parse_rfc3339_ns('2016-12-31T23:59:60.5Z'), leap + 500000000)
        self.assertEqual(parse_rfc3339_ns('2015-06-30T23:59:60Z'), parse_rfc3339_ns('2015-07-01T00:00:00Z'))
        # Local time with an offset: 23:59:60 UTC is 18:59:60 at -05:00.
        self.assertEqual(parse_rfc3339_ns('2016-12-31T18:59:60-05:00'), leap)
        d = ov(); d['timestamp'] = '2016-12-31T23:59:60Z'
        d['statements'][0]['timestamp'] = '2016-12-31T23:59:60Z'
        self.assertEqual(ids(d), [])

    def test_rfc3339_leap_second_rejected_outside_month_end(self):
        for value in ('2016-12-30T23:59:60Z', '2016-12-31T23:58:60Z', '2016-12-31T22:59:60Z',
                      '2016-12-31T23:59:60+01:00', '2016-12-31T23:59:61Z'):
            with self.subTest(value=value), self.assertRaises(InputError):
                parse_rfc3339_ns(value)

    def test_rfc3339_leap_second_year_boundaries(self):
        self.assertEqual(parse_rfc3339_ns('9999-12-31T23:59:60Z'), parse_rfc3339_ns('9999-12-31T23:59:59Z') + 1000000000)
        self.assertEqual(parse_rfc3339_ns('0001-01-01T00:00:60+00:01'), parse_rfc3339_ns('0001-01-01T00:00:59+00:01') + 1000000000)
        for value in ('0001-01-01T00:00:60+23:59', '9999-12-31T23:59:60-23:59', '0001-01-01T00:00:60Z'):
            with self.subTest(value=value), self.assertRaises(InputError):
                parse_rfc3339_ns(value)
        d = ov(); d['timestamp'] = '0001-01-01T00:00:60+23:59'
        out, err = io.StringIO(), io.StringIO()
        with patch('vex_statement_check.cli.load_file', return_value=d):
            self.assertEqual(main(['doc.json'], stdout=out, stderr=err), 2)

    def test_context_missing_version_warn_and_unknown_exit_2(self):
        d = ov(); d['@context'] = 'https://openvex.dev/ns/'
        self.assertIn('context-missing-version', ids(d))
        d['@context'] = 'unknown'
        with self.assertRaises(InputError): check_document(d)

    def test_not_affected_needs_reason(self):
        d = ov(); d['statements'][0]['status'] = 'not_affected'
        self.assertIn('not-affected-missing-reason', ids(d))

    def test_invalid_status_and_invalid_justification(self):
        d = ov(); d['statements'][0].update(status='bad', justification='bad')
        self.assertTrue({'invalid-status', 'invalid-justification'} <= set(ids(d)))

    def test_impact_statement_only_is_info(self):
        d = ov(); d['statements'][0].update(status='not_affected', impact_statement='Example')
        self.assertEqual(check_document(d)[0].severity, 'info')

    def test_affected_needs_action_statement(self):
        d = ov(); d['statements'][0]['status'] = 'affected'
        self.assertIn('affected-missing-action', ids(d))

    def test_extra_field_go_vex_error_schema_warn(self):
        d = ov(); d['statements'][0]['justification'] = 'component_not_present'
        self.assertEqual(check_document(d)[0].severity, 'error')
        self.assertEqual(check_document(d, strictness='schema')[0].severity, 'warn')

    def test_products_inheritance_and_missing_products_error(self):
        d = ov(); del d['statements'][0]['products']
        self.assertIn('missing-products', ids(d))
        self.assertEqual(ids(d, products=['pkg:generic/example-a']), [])
        with self.assertRaises(InputError): parse_products_data([])

    def test_latest_statement_wins_and_tie_conflict(self):
        d = ov(); s = copy.deepcopy(d['statements'][0]); s.update(status='affected', action_statement='Update')
        d['statements'].append(s)
        self.assertIn('status-tie-conflict', ids(d))
        s['timestamp'] = '2024-01-02T00:00:00Z'
        self.assertNotIn('status-tie-conflict', ids(d))
        d = ov(); d['last_updated'] = '2024-01-01T00:00:00Z'
        self.assertNotIn('timestamp-after-last-updated', ids(d))
        d['timestamp'] = '2024-01-02T00:00:00Z'
        d['statements'][0]['timestamp'] = '2024-01-03T00:00:00Z'
        warnings = [f for f in check_document(d) if f.check_id == 'timestamp-after-last-updated']
        self.assertEqual([(f.path, f.severity) for f in warnings], [('timestamp', 'warn'), ('statements[0].timestamp', 'warn')])
        d['timestamp'] = '2024-01-01T00:00:00Z'
        d['statements'][0]['timestamp'] = '2024-01-01T00:00:00Z'
        self.assertNotIn('timestamp-after-last-updated', ids(d))

    def test_version_not_bumped_error(self):
        d = ov(); old = copy.deepcopy(d); d['statements'][0]['status'] = 'under_investigation'
        self.assertIn('version-not-bumped', ids(d, previous=old))
        d = ov(); old = copy.deepcopy(d)
        for field in ('@id', 'justification', 'impact_statement', 'action_statement', 'action_statement_timestamp', 'status_notes', 'supplier'):
            d['statements'][0][field] = '   '
        self.assertNotIn('version-not-bumped', ids(d, previous=old))
        for mutate in (
            lambda doc: doc['statements'][0].update(last_updated='2024-01-02T00:00:00Z'),
            lambda doc: doc['statements'][0].update(version=2),
            lambda doc: doc['statements'][0]['vulnerability'].update(description='Updated description'),
            lambda doc: doc['statements'][0]['vulnerability'].update(aliases=['GHSA-0000-0000-0001']),
            lambda doc: doc['statements'][0].update(products=[{'@id': 'pkg:generic/example-a', 'hashes': {'sha-256': '0' * 64}}]),
        ):
            d = ov(); old = copy.deepcopy(d)
            mutate(d)
            self.assertIn('version-not-bumped', ids(d, previous=old))

    def test_inherited_timestamp_moved(self):
        d = ov(); old = copy.deepcopy(d); d['timestamp'] = '2024-01-02T00:00:00Z'; d['version'] = 2
        d['statements'][0]['status_notes'] = '   '
        self.assertIn('inherited-timestamp-moved', ids(d, previous=old))
        old = ov(); explicit = copy.deepcopy(old['statements'][0]); explicit['timestamp'] = '2024-01-02T00:00:00Z'
        old['statements'].append(explicit)
        d = copy.deepcopy(old); d['statements'].reverse(); d['statements'][1]['timestamp'] = d['timestamp']
        del d['statements'][0]['timestamp']; d['timestamp'] = '2024-01-02T00:00:00Z'; d['version'] = 2
        self.assertNotIn('inherited-timestamp-moved', ids(d, previous=old))
        d['timestamp'] = '2024-01-03T00:00:00Z'
        self.assertIn('inherited-timestamp-moved', ids(d, previous=old))

    def test_previous_regression_and_id_change_warn_and_misuse_exit_2(self):
        d = ov(); old = copy.deepcopy(d); d.update({'@id': 'https://example.invalid/other', 'version': 2}); d['statements'][0].update(status='affected', action_statement='Update')
        self.assertTrue({'document-id-changed', 'status-regression-fixed-to-affected'} <= set(ids(d, previous=old)))
        self.assertEqual(main(['--previous', 'samples/openvex-clean.json', 'samples/csaf-vex-clean.json'], stdout=io.StringIO(), stderr=io.StringIO()), 2)

    def test_csaf_example_84_missing_impact(self):
        self.assertIn('csaf-missing-impact', ids(load_file('samples/csaf-vex-bad.json')))
        ex84 = csaf_restated(
            'Restated CSAF Example 84 Missing Impact',
            'EXAMPLE-VEX-2024-0084',
            [('CSAFPID-9080700', 'Example Product A'), ('CSAFPID-9080702', 'Example Product C')],
            [{
                'cve': 'CVE-0000-0084',
                'notes': [{'category': 'description', 'text': 'Synthetic example with missing impact justification.'}],
                'product_status': {'known_not_affected': ['CSAFPID-9080700', 'CSAFPID-9080702']},
                'flags': [{'label': 'component_not_present', 'product_ids': ['CSAFPID-9080700']}],
            }],
        )
        found = check_document(ex84)
        self.assertEqual([f.check_id for f in found], ['csaf-missing-impact'])
        self.assertIn('CSAFPID-9080702', found[0].message)

    def test_csaf_example_85_missing_action(self):
        ex85 = csaf_restated(
            'Restated CSAF Example 85 Missing Action',
            'EXAMPLE-VEX-2024-0085',
            [('CSAFPID-9080700', 'Example Product A')],
            [{
                'cve': 'CVE-0000-0085',
                'notes': [{'category': 'description', 'text': 'Synthetic example with known_affected lacking remediation.'}],
                'product_status': {'known_affected': ['CSAFPID-9080700']},
            }],
        )
        self.assertEqual(ids(ex85), ['csaf-missing-action'])
        ex85['vulnerabilities'][0]['remediations'] = [{'category': 'vendor_fix', 'details': 'Apply patch 1.2.', 'product_ids': ['CSAFPID-9080700']}]
        self.assertEqual(ids(ex85), [])

    def test_csaf_example_54_contradiction(self):
        ex54 = csaf_restated(
            'Restated CSAF Example 54 Contradicting Product Status',
            'EXAMPLE-VEX-2024-0054',
            [('CSAFPID-9080700', 'Example Product A')],
            [{
                'cve': 'CVE-0000-0054',
                'notes': [{'category': 'description', 'text': 'Synthetic example with contradicting product status.'}],
                'product_status': {
                    'known_not_affected': ['CSAFPID-9080700'],
                    'fixed': ['CSAFPID-9080700'],
                },
                'flags': [{'label': 'component_not_present', 'product_ids': ['CSAFPID-9080700']}],
            }],
        )
        self.assertIn('csaf-contradicting-status', ids(ex54))

    def test_csaf_example_92_two_flags_via_group(self):
        ex92 = csaf_restated(
            'Restated CSAF Example 92 Multiple Flags via Group',
            'EXAMPLE-VEX-2024-0092',
            [('CSAFPID-9080700', 'Example Product A'), ('CSAFPID-9080701', 'Example Product B')],
            [{
                'cve': 'CVE-0000-0092',
                'notes': [{'category': 'description', 'text': 'Synthetic example with overlapping flag product and group.'}],
                'product_status': {'known_not_affected': ['CSAFPID-9080700', 'CSAFPID-9080701']},
                'flags': [
                    {'label': 'vulnerable_code_not_present', 'product_ids': ['CSAFPID-9080700']},
                    {'label': 'component_not_present', 'group_ids': ['CSAFGID-0001']},
                ],
            }],
            product_groups=[{'group_id': 'CSAFGID-0001', 'product_ids': ['CSAFPID-9080700', 'CSAFPID-9080701']}],
        )
        found = check_document(ex92)
        self.assertEqual([f.check_id for f in found], ['csaf-multiple-flags'])
        self.assertIn('CSAFPID-9080700', found[0].message)

    def test_csaf_metadata_groups_and_21_info(self):
        d = cs(); d['document']['csaf_version'] = '2.1'; d['document']['title'] = 'Example'
        self.assertEqual(ids(d), ['csaf-version-cs01'])
        d['vulnerabilities'][0]['flags'][0]['group_ids'] = ['unknown']
        self.assertIn('csaf-unknown-group-id', ids(d))
        for category in ('fix_planned', 'optional_patch'):
            d = cs(); vuln = d['vulnerabilities'][0]
            vuln['product_status'] = {'known_affected': ['CSAFPID-9080700']}
            vuln['remediations'] = [{'category': category, 'details': 'Example action', 'product_ids': ['CSAFPID-9080700']}]
            self.assertIn('csaf-missing-action', ids(d))
            d['document']['csaf_version'] = '2.1'
            self.assertNotIn('csaf-missing-action', ids(d))
            vuln['remediations'][0]['details'] = '   '
            self.assertIn('csaf-missing-action', ids(d))
        d = cs()
        d['document']['csaf_version'] = '2.1'
        d['vulnerabilities'][0]['product_status'] = {'fixed': ['CSAFPID-9080700']}
        d['vulnerabilities'][0]['flags'] = [{'label': 'not_a_valid_label', 'product_ids': ['CSAFPID-9080700']}]
        self.assertIn('csaf-invalid-flag-label', ids(d))

    def test_bad_json_exit_2(self):
        for text in ('{"a":1,"a":2}', '{"a":NaN}', '{"a":Infinity}', '{'):
            with self.assertRaises(InputError): parse_json_strict(text)
        d = ov(); d['version'] = True
        with self.assertRaises(InputError): check_document(d)

    def test_cli_missing_and_invalid_options_exit_2(self):
        for args in ([], ['--strictness', 'bad', 'x'], ['--products'], ['--prev', 'samples/openvex-clean.json', 'samples/openvex-clean.json'], ['missing-file'], ['--products', '', 'samples/openvex-clean.json'], ['--previous', '', 'samples/openvex-clean.json']):
            self.assertEqual(main(args, stdout=io.StringIO(), stderr=io.StringIO()), 2)
        real_load = load_file
        def load_with_null(path):
            return None if path == 'null-previous.json' else real_load(path)
        with patch('vex_statement_check.cli.load_file', side_effect=load_with_null):
            out, err = io.StringIO(), io.StringIO()
            self.assertEqual(main(['--previous', 'null-previous.json', 'samples/openvex-clean.json'], stdout=out, stderr=err), 2)
            self.assertEqual(out.getvalue(), '')
            self.assertTrue(err.getvalue())

    def test_cli_clean_sample_exit_0(self):
        out = io.StringIO(); self.assertEqual(main(['samples/openvex-clean.json'], stdout=out, stderr=io.StringIO()), 0); self.assertEqual(out.getvalue(), '')

    def test_cli_bad_sample_exit_1(self):
        out = io.StringIO(); self.assertEqual(main(['--json', 'samples/csaf-vex-bad.json'], stdout=out, stderr=io.StringIO()), 1)
        self.assertIn('csaf-missing-impact', out.getvalue())

    def test_openvex_subcomponent_scopes_preserved(self):
        # Equal-timestamp statements for distinct subcomponents under the same parent do not conflict.
        d = ov()
        d['statements'] = [
            {
                'vulnerability': {'name': 'CVE-0000-0001'},
                'products': [{'@id': 'pkg:generic/example-app@1.0', 'subcomponents': [{'@id': 'pkg:generic/lib-a@1.0'}]}],
                'status': 'fixed',
            },
            {
                'vulnerability': {'name': 'CVE-0000-0001'},
                'products': [{'@id': 'pkg:generic/example-app@1.0', 'subcomponents': [{'@id': 'pkg:generic/lib-b@1.0'}]}],
                'status': 'affected',
                'action_statement': 'Upgrade lib-b.',
            },
        ]
        self.assertEqual(ids(d), [])
        # Conflicting equal-timestamp statements for the same subcomponent still trigger status-tie-conflict.
        tie = copy.deepcopy(d)
        tie['statements'][1]['products'][0]['subcomponents'][0]['@id'] = 'pkg:generic/lib-a@1.0'
        self.assertIn('status-tie-conflict', ids(tie))
        # Different timestamps for distinct subcomponents keep both winners for version comparison.
        prev = copy.deepcopy(d)
        prev['statements'][0]['timestamp'] = '2024-01-01T00:00:00Z'
        prev['statements'][1]['timestamp'] = '2024-01-02T00:00:00Z'
        curr = copy.deepcopy(prev)
        curr['version'] = 2
        curr['statements'].append({
            'vulnerability': {'name': 'CVE-0000-0001'},
            'timestamp': '2024-01-03T00:00:00Z',
            'products': [{'@id': 'pkg:generic/example-app@1.0', 'subcomponents': [{'@id': 'pkg:generic/lib-a@1.0'}]}],
            'status': 'affected',
            'action_statement': 'Mitigate regression in lib-a.',
        })
        self.assertIn('status-regression-fixed-to-affected', ids(curr, previous=prev))
        # Empty subcomponent identifier is reported as empty-product-id.
        empty_sub = ov()
        empty_sub['statements'][0]['products'] = [{'@id': 'pkg:generic/example-app@1.0', 'subcomponents': [{}]}]
        self.assertIn('empty-product-id', ids(empty_sub))

    def test_csaf_product_references_validated_against_product_tree(self):
        # Empty product_tree rejects dangling references in product_status and flags.
        d = cs()
        d['product_tree'] = {}
        found = ids(d)
        self.assertIn('csaf-unknown-product-id', found)
        # Products declared in full_product_names, nested branches, and relationships all validate.
        rich = cs()
        rich['product_tree'] = {
            'full_product_names': [{'name': 'Direct Product', 'product_id': 'PID-DIRECT'}],
            'branches': [
                {
                    'category': 'vendor',
                    'name': 'Example Vendor',
                    'branches': [
                        {
                            'category': 'product_version',
                            'name': '1.0',
                            'product': {'name': 'Branch Product', 'product_id': 'PID-BRANCH'},
                        }
                    ],
                }
            ],
            'relationships': [
                {
                    'category': 'default_component_of',
                    'product_reference': 'PID-BRANCH',
                    'relates_to_product_reference': 'PID-DIRECT',
                    'full_product_name': {'name': 'Combined Product', 'product_id': 'PID-REL'},
                }
            ],
            'product_groups': [{'group_id': 'GID-1', 'product_ids': ['PID-DIRECT', 'PID-BRANCH']}],
        }
        rich['vulnerabilities'] = [{
            'cve': 'CVE-0000-0001',
            'notes': [{'category': 'description', 'text': 'Synthetic test.'}],
            'product_status': {
                'known_not_affected': ['PID-DIRECT', 'PID-BRANCH'],
                'known_affected': ['PID-REL'],
            },
            'flags': [{'label': 'component_not_present', 'group_ids': ['GID-1']}],
            'remediations': [{'category': 'vendor_fix', 'details': 'Patch.', 'product_ids': ['PID-REL']}],
        }]
        self.assertEqual(ids(rich), [])
        # Dangling references in product_groups, relationships, and remediations are caught.
        bad_group = copy.deepcopy(rich)
        bad_group['product_tree']['product_groups'][0]['product_ids'].append('PID-MISSING')
        self.assertIn('csaf-unknown-product-id', ids(bad_group))
        bad_rel = copy.deepcopy(rich)
        bad_rel['product_tree']['relationships'][0]['product_reference'] = 'PID-MISSING'
        self.assertIn('csaf-unknown-product-id', ids(bad_rel))
        bad_rem = copy.deepcopy(rich)
        bad_rem['vulnerabilities'][0]['remediations'][0]['product_ids'] = ['PID-MISSING']
        self.assertIn('csaf-unknown-product-id', ids(bad_rem))
        # Valid and dangling product references in scores[].products and metrics[].products.
        with_scores = copy.deepcopy(rich)
        with_scores['vulnerabilities'][0]['scores'] = [{'products': ['PID-REL']}]
        self.assertEqual(ids(with_scores), [])
        bad_score = copy.deepcopy(rich)
        bad_score['vulnerabilities'][0]['scores'] = [{'products': ['PID-REL', 'PID-MISSING']}]
        score_findings = [f for f in check_document(bad_score) if f.check_id == 'csaf-unknown-product-id']
        self.assertEqual([(f.path, f.severity) for f in score_findings], [('vulnerabilities[0].scores[0].products', 'error')])
        bad_metric = copy.deepcopy(rich)
        bad_metric['vulnerabilities'][0]['metrics'] = [{'products': ['PID-MISSING']}]
        metric_findings = [f for f in check_document(bad_metric) if f.check_id == 'csaf-unknown-product-id']
        self.assertEqual([(f.path, f.severity) for f in metric_findings], [('vulnerabilities[0].metrics[0].products', 'error')])
